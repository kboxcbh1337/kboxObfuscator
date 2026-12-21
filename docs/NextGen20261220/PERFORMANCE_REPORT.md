# NextGen20261220 — PERFORMANCE REPORT

- Effect matrix average build time and protected JAR size (latest hardening build, 12 fixtures): `pump14` 2,319 ms / 91.0 KB; `vmp-v3` 2,449 ms / 209.4 KB; `jnic-v4` 4,156 ms / 171.7 KB; `cli-all` 2,437 ms / 213.7 KB.
- VMP V3 microbenchmark (latest build, Windows x86-64, JDK 21.0.7, AMD Ryzen 9 7845HX): original 247 ns/call; VMP V3 41,696 ns/call (p10–p90 38,716–44,289); ~168.8× slowdown. This is a single compute-heavy kernel, not an application-wide prediction.
- Enabling VMP `NEW`/`<init>` and `INVOKEDYNAMIC` support increased V3 runtime coverage and preserved correctness; it did not claim or demonstrate lower interpreter cost than the historical measurement.
- Native JNIC build time depends on the selected method count and configured GCC; the effect matrix uses 12 small fixtures and is not a large-jar benchmark. Cross-platform native performance remains BLOCKED on this host.
- Raw data: `dist/NextGen20261220/effect-eval/effect-report.json`, `dist/NextGen20261220/vmp-benchmark-v3.csv`.
