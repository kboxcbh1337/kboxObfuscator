# NextGen20261220 — CURRENT CAPABILITIES

| Capability | Status | Evidence / boundary |
|---|---|---|
| JNIC V4 typed native ABI | INTEGRATION_TESTED | `JnicV4TypedAbiTest` GCC/JNI execution; Windows x86-64 only |
| JNIC V3 legacy path | UNIT_TESTED | retained in core tests |
| JNIC packing/compile fallback | IMPLEMENTED | methods stay Java on failure; reasons reported |
| VMP V3 register ISA | UNIT_TESTED + INTEGRATION_TESTED | `VmpTranslatorV3Test`, switch lowering, pipeline integration, `VmpTranslatorV3InvokeSpecialTest`, `VmpTranslatorV3IndyTest`; `NEW`/`<init>` and `INVOKEDYNAMIC` coverage verified; dynamic constructor shapes conservative |
| VMP V2 stack ISA | UNIT_TESTED | `VmpTranslatorV2Test` |
| CFG analysis/dispatcher/threading | UNIT_TESTED | 8 CFG tests (`CfgAnalysisTest`, `CfgObfuscatorTest`, `CfgGraphDispatcherTest`); VMP targets participate when frame-safe; fail-closed path is allocation-free |
| Pump layer orchestration | UNIT_TESTED | `PumpConfigTest` + `PumpTechnologyIntegrationTest` + `PumpTransformTest`; 15-entry advanced preset including SARE and CGO graph optimization |
| Pump analysis/report | IMPLEMENTED | emitted `pump-analysis-report.txt`, `pump-technology-report.txt` |
| GUI HTML/Swing refresh | IMPLEMENTED | preserved entry; report cards + pump toggle; async 1500 ms font fallback |
| Version identity | VERIFIED | Maven/report/CLI/UI `NextGen20261220` |
| Differential e2e | INTEGRATION_TESTED | `dist/NextGen20261220/diff-e2e`: 4/4 PASS (`vmp-only`, `combo`, `jnic-v4`, `pump`) |
| Effect / usability matrix | INTEGRATION_TESTED | `tools/effect-eval/run.ps1`: 48/48 PASS (12 fixtures × pump14/vmp-v3/jnic-v4/cli-all) |
| CLI complete config coverage | UNIT_TESTED + INTEGRATION_TESTED | `--set/--opt` + VMP/JNIC/Pump shortcuts; `ProtectorCliConfigCoverageTest` and cli-all matrix |
| JDK compatibility execution | INTEGRATION_TESTED | `tools/compat-matrix/run.ps1`: JDK 8, 17, 21, 25 baseline/protected PASS on Windows x86-64 |
| JNIC cross-platform/Android/ARM64 | BLOCKED | no non-Windows toolchain/runtime proof on host |
| Full speculative VMP verifier / commercial infinity | PLANNED / unsupported claim | not asserted |

Status vocabulary is strictly: PLANNED, INTERFACE_ONLY, IMPLEMENTED, UNIT_TESTED, INTEGRATION_TESTED, VERIFIED, UNSUPPORTED, BLOCKED.