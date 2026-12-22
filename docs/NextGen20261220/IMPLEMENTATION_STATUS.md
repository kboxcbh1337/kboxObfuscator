# NextGen20261220 — IMPLEMENTATION STATUS

| Item | Status | Verification |
|---|---|---|
| JNIC V4 typed ABI + strict bounds | INTEGRATION_TESTED | `JnicV4TypedAbiTest` |
| JNIC packing failure fallback | IMPLEMENTED | code review + JnicOrchestrator paths |
| CFG graph dispatcher config gate | UNIT_TESTED | CFG tests + config test; fail-closed path uses `ACONST_NULL; ATHROW` (no `NEW` injection) |
| VMP V3 non-constructor `INVOKESPECIAL` | UNIT_TESTED | `VmpTranslatorV3InvokeSpecialTest` executes super and Interface.super calls via `Lookup.findSpecial` |
| VMP V3 `NEW`/`<init>` + shell `<init>/<clinit>` + `INVOKEDYNAMIC` | INTEGRATION_TESTED | `VmpTranslatorV3InvokeSpecialTest` nested-constructor/final-field test, `VmpTranslatorV3IndyTest`, effect matrix V3 coverage `basic 10/10`, `j17 18/18`, `except 6/6` |
| Pump config namespace | UNIT_TESTED | `PumpConfigTest` |
| Pump analysis / transform orchestration | UNIT_TESTED | `PumpTechnologyIntegrationTest`, `PumpTransformTest` (includes SARE behavioral differential, CGO dispatcher and frame serialization) |
| HTML/Swing UI refresh + live reports | IMPLEMENTED | Maven compile; no headless screenshot runner |
| Version NextGen20261220 | VERIFIED | reactor `package`, CLI help |
| Differential e2e | INTEGRATION_TESTED | `tools/diff-e2e/run.ps1`: 4/4 PASS (vmp-only, combo, jnic-v4, pump) |
| Effect / usability matrix | INTEGRATION_TESTED | `tools/effect-eval/run.ps1`: 48/48 PASS (12 fixtures × 4 profiles) |
| CLI full config override | UNIT_TESTED | `ProtectorCliConfigCoverageTest` + `--set/--opt` e2e |
| JDK 8/17/21/25 matrix | INTEGRATION_TESTED | `tools/compat-matrix/run.ps1`: 4/4 PASS, same protected JAR executed on all four JDKs |
| Cross-platform native matrix | BLOCKED | no Linux/macOS/ARM64 toolchain execution |

All state words are the mandated vocabulary.