# Benchmarks

Measured on 30 December 2026 with Go 1.27.5, on a shared 4-CPU cloud machine (Intel Xeon, 2.10 GHz). Expect different numbers on yours, and compare the rows rather than relying on the exact values.

## Over HTTP

1 KiB webhooks sent by 32 clients. The clients ran on the same machine and shared its CPU. The handler did nothing, so your own code will be the slow part. Ranges cover three runs.

| Server | Requests per second | Median | 99th percentile |
|---|---|---|---|
| `net/http`, only reads the body | 66,200 to 67,000 | 0.32 ms | 2.1 to 2.2 ms |
| hookeep, verifies and routes | 40,500 to 46,000 | 0.42 to 0.48 ms | 2.7 to 3.1 ms |

## hookeep alone

Time on one CPU to read, verify (HMAC-SHA256), extract and route one webhook.

| Body | Time | Memory allocated |
|---|---|---|
| 1 KiB | 0.008 ms | 6 KB |
| 20 KiB | 0.08 ms | 95 KB |
| 1 MiB | 4.7 to 5.0 ms | 5.4 MB |

`TestNoLeaksUnderMixedLoad` sends 5,000 good, bad and failing requests and checks that no memory, goroutines or limit places are left behind.

## Run them yourself

```bash
go test -run '^$' -bench . -benchtime 2s -count 3 .
```
