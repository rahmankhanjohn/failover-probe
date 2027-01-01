# failover-probe

[![CI](https://github.com/rahmankhanjohn/failover-probe/actions/workflows/ci.yml/badge.svg)](https://github.com/rahmankhanjohn/failover-probe/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-stdlib--only-00ADD8)](go.mod)

**Measure your DNS failover, don't just estimate it.**

[failover-budget](https://github.com/rahmankhanjohn/failover-budget) *calculates* a recovery
budget: probe detection + remaining TTL + cache propagation. But the dominant term —
**remaining TTL in resolver caches** — is a live number that drifts every second.

`failover-probe` measures it. It asks your real resolvers what they serve *right now*,
reads the TTL off the wire, and reports the user-visible recovery window you'd actually
experience if the primary died this second.

```
8.8.8.8          ip=203.0.113.10     ttl=41    s  rtt=65ms
1.1.1.1          ip=203.0.113.10     ttl=41    s  rtt=65ms
recovery budget: probe=30s + worst remaining TTL (41s via 1.1.1.1) ≈ 1m11s user-visible recovery
```

## Why remaining TTL matters

Your DNS provider says `TTL 300`. Fine — but that's the TTL *at the authoritative server*.
Every recursive resolver that answered 4 minutes ago is holding a copy with **41 seconds
left**. Failover right now means users on those resolvers see stale answers for up to 41s,
plus your health-check detection time. The budget is:

```
user-visible recovery ≈ detection interval + worst remaining TTL across resolvers
```

This tool measures the second term per resolver, continuously.

## Quickstart

```bash
# one-shot report (great for cron + alerting)
go install github.com/rahmankhanjohn/failover-probe@latest
failover-probe -domain api.example.com -expected 203.0.113.10 -once

# daemon with Prometheus metrics
failover-probe -domain api.example.com -expected 203.0.113.10 -listen :9155
```

Flags:

| Flag | Default | Meaning |
|------|---------|---------|
| `-domain` | *(required)* | name to probe |
| `-expected` | *(none)* | expected A record; any deviation is flagged **DIVERGENT** (a live failover signal) |
| `-resolvers` | `system,8.8.8.8,1.1.1.1` | resolver IPs to compare |
| `-interval` | `30s` | probe cadence (also your assumed detection time in the budget) |
| `-max-ttl` | `300s` | TTL set at your DNS provider — the budget baseline |
| `-listen` | `:9155` | metrics endpoint |
| `-once` | off | probe once, print, exit |

## Prometheus metrics

| Metric | Labels | Meaning |
|--------|--------|---------|
| `failover_probe_rtt_seconds` | resolver, domain | query round-trip |
| `failover_probe_ttl_seconds` | resolver, domain | remaining TTL served right now |
| `failover_probe_answer_ip` | resolver, domain, ip | current answer (ip label changes on failover) |
| `failover_probe_up` | resolver | resolver reachability |
| `failover_probe_status` | resolver, reason | 1 if the latest probe failed (`nxdomain`, `servfail`, `timeout`, `refused`, or `other`), omitted on success |
| `failover_probe_divergent` | domain | count of resolvers not serving `-expected` |
| `failover_probe_recovery_budget_seconds` | domain | detection interval + worst remaining TTL |

Alert on `failover_probe_divergent > 0` to catch an in-flight failover, and on
`failover_probe_recovery_budget_seconds` crossing your SLO to catch TTL drift
(someone raised TTL to 3600 and nobody noticed).

## Deployment

Run as a DaemonSet or sidecar next to your GSLB health checks:

```yaml
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: failover-probe
spec:
  selector: { matchLabels: { app: failover-probe } }
  template:
    metadata:
      labels: { app: failover-probe }
      annotations:
        prometheus.io/scrape: "true"
        prometheus.io/port: "9155"
    spec:
      containers:
        - name: probe
          image: ghcr.io/rahmankhanjohn/failover-probe:latest
          args: ["-domain", "api.example.com", "-expected", "203.0.113.10"]
```

## Design notes

- **Stdlib only** — the DNS packet is built and parsed by hand (~60 lines) because
  stdlib's `LookupHost` discards TTLs, and adding a DNS library for one record type
  contradicts the point of a small probe.
- **UDP, 5s timeout, parallel probes** — one resolver timing out never blocks the others.
- Pairs with [failover-budget](https://github.com/rahmankhanjohn/failover-budget):
  the calculator for planning, the probe for reality.

## License

[MIT](LICENSE)
