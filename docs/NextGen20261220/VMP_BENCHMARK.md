# NextGen20261220 — VMP BENCHMARK

Measured on Windows x86-64, JDK 21.0.7, AMD Ryzen 9 7845HX, using `tools/vmp-eval/run.ps1` with an integer-loop kernel (`LoopCount=128`, 1,000 warm-up calls × 5 rounds, 5 samples, 3 forks).

| Variant | Median ns/call | p10–p90 | Slowdown vs original |
|---|---:|---:|---:|
| Original bytecode | 268–271 | 162–354 | 1× |
| VMP ISA v1 | 86,204 | 82,753–89,567 | ~321.7× |
| VMP ISA v3 | 42,853 | 40,473–44,223 | ~158.1× |

This is one compute-heavy microbenchmark, not a whole-application performance prediction. Raw CSVs: `dist/NextGen20261220/vmp-benchmark.csv` and `vmp-benchmark-v3.csv`. The harness was fixed to capture Java stderr/exit codes without PowerShell treating progress output as a terminating error.