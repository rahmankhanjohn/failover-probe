package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// buildQuery must produce a well-formed A query: header + labels + QTYPE/QCLASS.
func TestDNSQuery(t *testing.T) {
	q, err := dnsQuery("example.com", 0x1234)
	if err != nil {
		t.Fatalf("dnsQuery: %v", err)
	}
	if got := binary.BigEndian.Uint16(q[0:]); got != 0x1234 {
		t.Errorf("ID = %#x, want 0x1234", got)
	}
	if q[2]&0x01 != 0x01 {
		t.Errorf("RD flag not set: %#x", q[2])
	}
	if got := binary.BigEndian.Uint16(q[4:]); got != 1 {
		t.Errorf("QDCOUNT = %d, want 1", got)
	}
	// labels: 7 "example" 3 "com" 0, then A(1)/IN(1) = 1+7+1+3+1+4 = 17 bytes
	if len(q) != 12+17 {
		t.Errorf("query length = %d, want %d", len(q), 12+17)
	}
}

func TestDNSQueryRejectsInvalid(t *testing.T) {
	for _, bad := range []string{"", "example.com.", "a..b"} {
		if _, err := dnsQuery(bad, 1); err == nil {
			t.Errorf("dnsQuery(%q) accepted, want error", bad)
		}
	}
}

// Craft a synthetic DNS response: 1 question, 2 answers (A + AAAA) and a
// compressed name in the second answer, to exercise both TTL extraction
// and non-A record skipping.
func TestDNSParse(t *testing.T) {
	buf := make([]byte, 0, 256)
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[4:], 1) // QDCOUNT
	binary.BigEndian.PutUint16(hdr[6:], 2) // ANCOUNT
	buf = append(buf, hdr...)

	// question: example.com A IN
	buf = append(buf, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1)

	// answer 1: same name, A, ttl=42, rdlen=4, ip=203.0.113.10
	buf = append(buf, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0, 1, 0, 1, // TYPE=A CLASS=IN
		0, 0, 0, 42, // TTL
		0, 4, // RDLENGTH
		203, 0, 113, 10,
	)
	// answer 2: pointer to offset 12 (the question name), AAAA, ttl=7, rdlen=16
	buf = append(buf, 0xC0, 12,
		0, 28, 0, 1, // TYPE=AAAA CLASS=IN
		0, 0, 0, 7, // TTL
		0, 16, // RDLENGTH
		// 16 dummy bytes
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
	)

	answers, err := dnsParse(buf)
	if err != nil {
		t.Fatalf("dnsParse: %v", err)
	}
	if len(answers) != 1 {
		t.Fatalf("got %d A answers, want 1 (AAAA must be skipped)", len(answers))
	}
	if answers[0].ttl != 42 {
		t.Errorf("ttl = %d, want 42", answers[0].ttl)
	}
	if answers[0].ip.String() != "203.0.113.10" {
		t.Errorf("ip = %s, want 203.0.113.10", answers[0].ip)
	}
}

func TestDNSParseTruncated(t *testing.T) {
	if _, err := dnsParse([]byte{0, 0}); err == nil {
		t.Error("dnsParse accepted a 2-byte buffer, want error")
	}
	// header claims 1 answer but buffer ends mid-RR
	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[6:], 1)
	if _, err := dnsParse(buf); err == nil {
		t.Error("dnsParse accepted truncated RR, want error")
	}
}

func TestDNSParseErrorCodes(t *testing.T) {
	for code, want := range map[byte]string{2: "servfail", 3: "nxdomain", 5: "refused", 4: "other"} {
		buf := make([]byte, dnsHeaderLen)
		buf[2], buf[3] = 0x81, 0x80|code // Response with recursion available.
		_, err := dnsParse(buf)
		if got := classifyProbeError(err, nil); got != want {
			t.Errorf("RCODE %d: got %q (%v), want %q", code, got, err, want)
		}
	}
}

func TestClassifyProbeError(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code byte
		want string
	}{
		{nil, noRCode, ""},
		{&net.DNSError{IsNotFound: true}, rcodeNXDomain, "nxdomain"},
		{&net.DNSError{IsNotFound: true}, 0, "other"}, // NOERROR with no records
		{errors.New("lookup example.com: no such host"), noRCode, "nxdomain"},
		{&net.DNSError{Err: "server misbehaving"}, noRCode, "servfail"},
		{&net.DNSError{Err: "server misbehaving", IsTemporary: true}, rcodeServFail, "servfail"},
		{&net.DNSError{Err: "server misbehaving"}, rcodeRefused, "refused"},
		{&net.DNSError{Err: "server misbehaving"}, 4, "other"}, // NOTIMP
		{&net.DNSError{IsTimeout: true}, rcodeRefused, "timeout"},
		{fmt.Errorf("ttl lookup: %w", context.DeadlineExceeded), noRCode, "timeout"},
		{errors.New("read udp: i/o timeout"), noRCode, "timeout"},
		{errors.New("connection refused"), noRCode, "refused"},
		{&net.DNSError{Name: "timeout.example", Err: "bad response"}, noRCode, "other"},
		{errors.New("no A records in response"), noRCode, "other"},
	} {
		last := make(map[dnsQuestion]*dnsAttempt)
		if tc.code != noRCode {
			last[dnsQuestion{".", 1, 1}] = &dnsAttempt{code: tc.code}
		}
		if got := classifyProbeError(tc.err, last); got != tc.want {
			t.Errorf("classifyProbeError(%v, %d) = %q, want %q", tc.err, tc.code, got, tc.want)
		}
	}
}

func TestRecordReply(t *testing.T) {
	reply, err := dnsQuery("Example.test", 0x1234)
	if err != nil {
		t.Fatal(err)
	}
	reply[2], reply[3] = 0x81, 0x80|rcodeServFail
	c := probeConn{
		id:       0x1234,
		question: dnsQuestion{"example.test.", 1, 1},
		attempt:  &dnsAttempt{code: noRCode},
	}
	for name, offset := range map[string]int{
		"ID": 0, "QDCOUNT": 5, "QNAME": dnsHeaderLen + 1,
		"QTYPE": len(reply) - 3, "QCLASS": len(reply) - 1,
	} {
		reply[offset] ^= 1
		c.recordReply(reply)
		reply[offset] ^= 1
		if c.attempt.code != noRCode {
			t.Fatalf("recorded SERVFAIL with mismatched %s", name)
		}
	}
	c.recordReply(reply[:len(reply)-1]) // Incomplete QCLASS.
	reply[2] = 0x83
	c.recordReply(reply) // Truncated UDP reply.
	reply[2] = 0x01
	c.recordReply(reply) // Not a response.
	if c.attempt.code != noRCode {
		t.Fatal("recorded an incomplete reply or a query")
	}
	reply[2] = 0x81
	c.recordReply(reply) // QNAME matching is case-insensitive.
	if c.attempt.code != rcodeServFail {
		t.Fatal("missed matching reply")
	}
}

func TestConcurrentQuestions(t *testing.T) {
	last := map[dnsQuestion]*dnsAttempt{
		{"example.test.", 1, 1}:       {server: "ns", code: rcodeServFail},
		{"example.test.", 28, 1}:      {server: "ns", code: rcodeRefused},
		{"example.test.local.", 1, 1}: {server: "ns", code: 4},
	}
	err := &net.DNSError{Err: "server misbehaving", Name: "example.test", Server: "ns"}
	if got := classifyProbeError(err, last); got != "refused" {
		t.Errorf("permanent error: got %q, want refused", got)
	}
	err.IsTemporary = true
	if got := classifyProbeError(err, last); got != "servfail" {
		t.Errorf("temporary error: got %q, want servfail", got)
	}
	err.IsTemporary = false
	last[dnsQuestion{"example.test.", 1, 1}].code = 4 // NOTIMP is permanent too.
	if got := classifyProbeError(err, last); got != "other" {
		t.Errorf("indistinguishable replies: got %q, want other", got)
	}
}

func TestRetryReplacesAttempt(t *testing.T) {
	// Drive both attempts directly, even when the host resolver never retries.
	lookup := probeLookup{last: make(map[dnsQuestion]*dnsAttempt)}
	q := dnsQuestion{"example.test.", 1, 1}
	for i, code := range []byte{rcodeServFail, rcodeRefused} {
		c := probeConn{lookup: &lookup, server: "ns"}
		buf, err := dnsQuery("Example.test", uint16(i+1))
		if err != nil {
			t.Fatal(err)
		}
		c.recordQuery(buf)
		if a := lookup.last[q]; a == nil || a.code != noRCode {
			t.Fatalf("attempt %d: expected a pending query, got %+v", i+1, a)
		}
		buf[2], buf[3] = 0x81, 0x80|code
		c.recordReply(buf)
		if got := lookup.last[q].code; got != code {
			t.Fatalf("attempt %d: RCODE = %d, want %d", i+1, got, code)
		}
	}
	err := &net.DNSError{Err: "server misbehaving", Name: "example.test.", Server: "ns"}
	if got := classifyProbeError(err, lookup.last); got != "refused" {
		t.Fatalf("reason after retry = %q, want refused", got)
	}
}

func TestProbeFailureReasons(t *testing.T) {
	for _, tc := range []struct {
		domain string
		code   byte
		want   string
	}{
		{"example.test.", rcodeRefused, "refused"},
		{".", rcodeServFail, "servfail"},
		{".", rcodeNXDomain, "nxdomain"},
		{".", rcodeRefused, "refused"},
	} {
		t.Run(tc.domain+"/"+tc.want, func(t *testing.T) {
			server, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			go func() {
				buf := make([]byte, 1500)
				for {
					n, peer, err := server.ReadFrom(buf)
					if err != nil {
						return
					}
					end, err := skipDNSName(buf[:n], dnsHeaderLen)
					if err != nil || end+4 > n {
						continue
					}
					reply := buf[:end+4]
					reply[2] = 0x81
					clear(reply[10:12]) // Omit the query's EDNS record.
					if tc.code == rcodeRefused {
						reply[3] = 0x80 | rcodeServFail
						reply[0] ^= 1 // Wrong transaction ID, same question.
						server.WriteTo(reply, peer)
						reply[0] ^= 1
					}
					reply[3] = 0x80 | tc.code
					server.WriteTo(reply, peer)
				}
			}()

			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			got := probe(ctx, server.LocalAddr().String(), tc.domain)
			if got.reason != tc.want {
				t.Fatalf("reason = %q (%v), want %q", got.reason, got.err, tc.want)
			}
		})
	}
}

func TestProbeStatus(t *testing.T) {
	store := newMetricsStore("example.com", 0)
	results := []probeResult{
		{resolver: "a", err: context.DeadlineExceeded, reason: "timeout"},
		{resolver: "b"},
	}
	store.update(results, "", 0)
	metrics := strings.Join(store.lines, "\n")
	for _, want := range []string{
		`failover_probe_up{resolver="a"} 0 `,
		`failover_probe_up{resolver="b"} 1 `,
		`failover_probe_status{resolver="a",reason="timeout"} 1 `,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("missing %q in metrics:\n%s", want, metrics)
		}
	}
	if strings.Count(metrics, "failover_probe_status{") != 1 {
		t.Errorf("expected one status sample:\n%s", metrics)
	}
	results[0] = probeResult{resolver: "a"}
	store.update(results, "", 0)
	if strings.Contains(strings.Join(store.lines, "\n"), "failover_probe_status{") {
		t.Error("status sample persisted after recovery")
	}
}
