# NextGen20261220 — VMP BENCHMARK

Measured on Windows x86-64, JDK 21.0.7, AMD Ryzen 9 7845HX, using `tools/vmp-eval/run.ps1` with an integer-loop kernel (`LoopCount=128`, 1,000 warm-up calls × 5 rounds, 5 samples, 3 forks) on 2026-12-22.

| Variant | Median ns/call | p10–p90 | Slowdown vs original |
|---|---:|---:|---:|
| Original bytecode | 247 | 92–285 | 1× |
| VMP ISA v3 (latest hardening build) | 41,696 | 38,716–44,289 | ~168.8× |
| Historical VMP ISA v1 reference | 86,204 | 82,753–89,567 | ~321.7× |
| Historical VMP ISA v3 reference | 42,853 | 40,473–44,223 | ~158.1× |

The latest build includes `NEW`/`<init>`, `INVOKEDYNAMIC`, frame-bound recomputation and restored array opcode handling. This is one compute-heavy microbenchmark, not a whole-application performance prediction. Raw CSV for the latest run: `dist/NextGen20261220/vmp-benchmark-v3.csv`; historical CSVs remain under `dist/NextGen20261220/`.
