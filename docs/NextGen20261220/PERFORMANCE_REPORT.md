# NextGen20261220 — PERFORMANCE REPORT

Observed local checks (JDK 21, Windows x86-64, GCC):
- VMP pipeline integration test: `22/23 (95%)` configured methods injected in test fixture; one `NEW` method rejected with reason.
- JNIC V4 GCC/JNI test compiles a real DLL and executes typed calls; exact wall time depends on host and is not claimed as a benchmark.
- Differential e2e: 4 profiles (vmp-only, combo, jnic-v4, pump) all PASS; output matches original exactly.
- Full performance percentages and cross-platform timing are intentionally not fabricated; benchmark matrix is next-phase work.