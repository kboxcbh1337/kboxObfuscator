# NextGen1219 PERFORMANCE REPORT

Only measurements taken this round are listed.

## Build and test timings (this host)

| Step | Time |
|---|---|
| mvn clean install (5 modules, JDK 21, skip tests) | ~52 s cold, ~20 s warm |
| kbox-core test suite (40 tests) | ~7-11 s |
| CLI protect, 1-class fixture (VMP only) | ~4.6-6.8 s |
| CLI protect, same fixture (combo) | ~4.6 s |

## VMP runtime cost (existing benchmark, unchanged)

Source: docs/reports/VMP-EVALUATION-NextGen20261115.md and raw CSV.

| Variant | Median ns/call |
|---|---|
| Original | 92 |
| VMP (shared interpreter) | 90,988 |

One arithmetic loop, one machine; not an application-wide prediction.

## Not measured this round

- Multi-platform runtime cost (Linux/macOS/ARM64).
- Memory footprint of report/registry (negligible by inspection, not instrumented).
- JNIC native library startup cost.
