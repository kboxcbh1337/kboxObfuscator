# NextGen20261220 — COMPATIBILITY MATRIX

| Target | Status | Evidence / reason |
|---|---|---|
| Java 8 bytecode targets | INTEGRATION_TESTED | fixtures compiled `--release 8`; pipeline runs on JDK 21 |
| JDK 21 runtime | INTEGRATION_TESTED | tests and protected jars execute |
| Windows x86-64 | INTEGRATION_TESTED | GCC native JNIC/JVM load test |
| Linux/macOS | UNSUPPORTED | code paths exist, no execution proof in this workspace |
| ARM64/Android | BLOCKED | toolchain/runtime unavailable here |
| JAR / nested classes | INTEGRATION_TESTED | pipeline + e2e fixtures |
| VMP switch/multi-array lowering | UNIT_TESTED | 7 switch/lowering tests |
| VMP V3 non-constructor `INVOKESPECIAL` | UNIT_TESTED | `VmpTranslatorV3InvokeSpecialTest`: `super.method()` and `Interface.super.method()` in a custom class loader |
| VMP constructor `INVOKESPECIAL` | UNSUPPORTED | explicitly rejected during translation (requires uninitialized-object semantics) |
| CFG handlers/switches/monitors | UNSUPPORTED by dispatcher | deliberate conservative rejection; legacy pipeline coverage remains |
| Pump technology namespace | UNIT_TESTED | config parser + integration test |