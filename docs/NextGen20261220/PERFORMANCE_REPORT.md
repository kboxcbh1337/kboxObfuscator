# NextGen20261220 — PERFORMANCE REPORT

Observed local checks (JDK 21, Windows x86-64, GCC):
- VMP microbenchmark (Windows, Ryzen 9 7845HX): original 268–271 ns/call; VMP v1 86,204 ns/call (~321.7×); VMP v3 42,853 ns/call (~158.1×).
- Effect matrix average protected JAR size: pump14 91.1 KB, vmp-v3 194.8 KB, jnic-v4 167.9 KB, cli-all 198.9 KB; average build time 2.3–4.0 s across 12 small fixtures.
- VMP pipeline integration test: `22/23 (95%)` configured methods injected in test fixture; one `NEW` method rejected with reason.
- JNIC V4 GCC/JNI test compiles a real DLL and executes typed calls; exact wall time depends on host and is not claimed as a benchmark.
- Differential e2e: 4 profiles (vmp-only, combo, jnic-v4, pump) all PASS; output matches original exactly.
- Full performance percentages and cross-platform timing are intentionally not fabricated; benchmark matrix is next-phase work.