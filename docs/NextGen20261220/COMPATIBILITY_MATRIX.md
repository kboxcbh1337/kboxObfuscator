# NextGen20261220 鈥?JDK / OS COMPATIBILITY MATRIX

Generated: 2026-12-22 01:00:17
Build JDK: `C:\Program Files\Java\jdk-21`; protected artifact: `dist\NextGen20261220\compat-matrix\work\protected.jar`

| JDK | Baseline | Protected | Path / detail |
|---|---|---|---|
| 1.8.0_202 | PASS | PASS | C:\Program Files\Java\jdk1.8.0_202 |
| 17.0.12 | PASS | PASS | C:\Program Files\Java\jdk-17 |
| 21.0.7 | PASS | PASS | C:\Program Files\Java\jdk-21 |
| 25.0.1 | PASS | PASS | C:\Program Files\Java\jdk-25 |

## OS / architecture boundaries

| Target | Status | Evidence / reason |
|---|---|---|
| Windows x86-64 | INTEGRATION_TESTED | this host; JDK matrix above executes the protected JAR |
| Linux x86-64 | UNSUPPORTED | no Linux runtime/toolchain execution in this workspace |
| macOS x86-64/ARM64 | UNSUPPORTED | no macOS runtime/toolchain execution in this workspace |
| Windows ARM64 | BLOCKED | no ARM64 JDK/toolchain available here |
| Android ARM64 | BLOCKED | no Android runtime/toolchain available here |

Only PASS rows are counted as execution proof; missing environments are never promoted to VERIFIED.
