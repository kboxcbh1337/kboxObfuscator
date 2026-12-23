# NextGen20261220 — COMPATIBILITY REPORT

## Verified execution matrix

- **JDK matrix (windows x86-64, real execution):** one JAR protected once on JDK 21 was run on JDK **1.8.0_202, 17.0.12, 21.0.7 and 25.0.1**; baseline and protected output matched on all four targets. Harness: `tools/compat-matrix/run.ps1`; raw JSON: `dist/NextGen20261220/compat-matrix/compat-matrix.json`.
- **Effect/usability matrix:** 12 real fixtures × 4 profiles (`pump14`, `vmp-v3`, `jnic-v4`, `cli-all`) = **48/48 PASS**, identical stdout to baseline. Harness: `tools/effect-eval/run.ps1`; raw JSON: `dist/NextGen20261220/effect-eval/effect-report.json`.
- **Differential e2e:** 4/4 profiles PASS (`vmp-only`, `combo`, `jnic-v4`, `pump`) with exact original/protected output equivalence (`dist/NextGen20261220/diff-e2e/diff-report.json`).

Full `mvn test` on the final code: 128 tests, 0 failures, 0 errors, 0 skipped (JDK 21 build host).

## Protection-specific coverage

- **VMP V3:** `basic 10/10`, `datatypes 5/5`, `dynamic 1/1`, `except 6/6`, `indy 2/2`, `inner 10/10`, `j17 18/18`, `reflect 3/3`, `serial 1/1`, `spi 1/1` (fixtures with no configured candidates are excluded from the percentage). `NEW`/`<init>` lowering and `INVOKEDYNAMIC` are verified; all six exception fixture methods are virtualized by V3 (`except 6/6`) after the constructor-window terminal guard fix; bounded shell-split `<init>/<clinit>` is supported; shapes outside the shell matrix (static-final `<clinit>` writes, try/catch, non-straight-line prefixes, unprovable this/super boundaries) remain explicit UNSUPPORTED fallbacks.
- **JNIC V4:** `basic 9/9`, `inner 10/10`, `j17 17/17`, `indy 2/2`, `datatypes 4/4`, `reflect 3/3`; Enum `values()/valueOf()` descriptor remapping and `INVOKEDYNAMIC` field/method handle resolution are covered by `JnicV4EnumIndyTest`. The native ABI was executed through real GCC/JNI on Windows x86-64.
- **Pump:** all configured entries, including the new **SARE** mask-complement identity re-expression and whole-method CGO dispatcher, execute on eligible fixtures and verify through `COMPUTE_FRAMES`; ineligible fixtures remain explicitly reported as `PLANNED` per entry.
- **CFG:** graph analysis, witnessed-state dispatcher, branch threading, gated block splitting and conservative fail-closed fallback are retained; the dispatcher now also participates for VMP targets when frames/stack shapes are safe.

## CLI and compatibility boundaries

- CLI `--set`, `--opt`, `--vmp`, `--jnic`, `--pump`, `--vmp-isa`, `--jnic-isa`, `--vmp-full`, `--jnic-full` and `--all-max` cover every tested NextGen feature without a config file.
- **Windows x86-64: INTEGRATION_TESTED.** Linux x86-64 and macOS x86-64/ARM64: **UNSUPPORTED** on this host (no runtime/toolchain proof). Windows ARM64 and Android ARM64: **BLOCKED** (no toolchain/runtime in this workspace). JNIC native execution proof remains Windows x86-64 GCC/JNI; these rows are not promoted to VERIFIED.
- JAR, nested classes, reflection, ServiceLoader resources, serialization, dynamic loading, Java 17 bytecode, concurrency, wide datatypes, lambdas and `INVOKEDYNAMIC` are exercised by the effect fixtures.
- No compatibility claim is universal; every protected artifact should be verified against its actual target JDK, OS, loader and framework matrix.

Final-code verification snapshot (2026-12-23): `mvn test` 128 tests, 0 failures, 0 errors, 0 skipped; effect-eval 48/48; diff-e2e 4/4 (`vmp-only`, `combo`, `jnic-v4`, `pump`); compat-matrix 4/4 (JDK 8/17/21/25); real `Helloworld.jar` re-protected with the final CLI build and run on JDK 17 -> `HelloWorld`, exit 0.
