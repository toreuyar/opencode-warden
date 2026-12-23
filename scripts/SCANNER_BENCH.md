# Deterministic scanner benchmark

From the repository root with dependencies installed, run on Linux:

```sh
bun scripts/scanner-bench.ts > scanner.jsonl
```

Requires `/proc`, `nice`, `taskset` and `prlimit`. Each JSON line represents
one fresh Bun process, pinned to the first permitted CPU at nice +10. The
parent runs one child at a time with 5 CPU seconds, 6 seconds wall time,
and a 384 MiB RSS watchdog sampled every 20 ms (overshoot possible).
The parent stops launching after 90 seconds. A failure, elapsed time above
900 ms or peak RSS above 192 MiB retires that fixture/mode for larger sizes.
`error` records incomplete samples; `SIGKILL` alone does not prove the cause.
These limits apply only to measurements. A data-segment limit distorted
Bun regex timings in a pilot, hence the RSS watchdog.

`bytes` counts ASCII fixture bytes. After a one-row warmup, `ms` times one
full scan, a sweep of all 65 single-pattern engines (`times` in ms, through
1 MiB), three fresh outbound projections of the same conversation, or three
scans queued together on the same event loop. The latter two modes use logs
and synthetic keys. `matches` sums resolved matches across scans when
available; single-pattern engines resolve independently. `lagMs` measures
lateness of a 1 ms timer scheduled before the workload. `peakKiB` includes
runtime, imports, fixture setup and warmup. Pattern timings include redaction;
memory and lag for that mode cover the entire sweep.

## Example: Bun 1.4.5, Linux x86-64

Single samples comparing `bb80c17` (engine from `9b6eda4`) with forward
assembly. Repeated synthetic rows simplify comparison; rerun on target
hardware for variance. Times are batch totals.

| Dense synthetic keys | Before → after ms | Peak MiB before → after | Timer lag ms before → after |
|---|---:|---:|---:|
| 100 KiB | 44.6 → 10.6 | 79.7 → 39.3 | 43.6 → 9.6 |
| 1 MiB (23,044 matches) | 773.9 → 57.7 | 94.9 → 53.4 | 773.0 → 56.7 |
| 1 MiB outbound ×3 | 2420 → 148 | 137 → 63 | 2419 → 147 |
| 1 MiB queued ×3 | 2557 → 134 | 171 → 61 | 2556 → 133 |

At 1 MiB the two dense single-pattern scans (`openai-api-key`, `github-pat`)
took 427 and 421 ms before, 11 and 8 ms after. The old 5 MiB dense scan
ended with SIGKILL. Forward assembly took 234 ms at 5 MiB and 427 ms at
10 MiB; the 50 MiB dense scan exceeded the RSS watchdog. Match metadata
still scales with detection count.

Zero-match scans at 1 MiB took 33–54 ms before and 33–53 ms after.
At 50 MiB after the change, YAML, JSON, logs, source and base64 took
2.48, 1.75, 2.21, 1.89 and 1.62 seconds respectively (87–195 MiB peak).
Timer stalls tracked scan time. On 1 MiB YAML the baseline Kubernetes
line walk took 13 ms of a 53 ms sweep. Other costs were spread across
patterns. Repeated scans still block the calling loop; queued promises
provide no parallelism. This measures local deterministic processing only.
