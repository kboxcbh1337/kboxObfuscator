# NextGen20261220 — COMPATIBILITY REPORT

- Java 8 class-file fixtures compiled with `--release 8` pass through pipeline and execute on JDK 21.
- JNIC V4 test covers static and instance methods, byte/short/char/int/long/float/double, object/null and Java exception propagation.
- CFG conservative gates reject constructors, exception handlers, switches, monitors, JSR/RET where unsafe.
- Pump namespace defaults off; existing KBox settings remain valid and are never replaced.
- VMP V3 now supports non-constructor `INVOKESPECIAL` (`super.method()` and `Interface.super.method()`); differential output matches original on the compiled super/default-method fixture.
- Differential outputs for VMP-only, combo, JNIC V4 and pump profiles match original on the supplied multi-method fixture (4/4 PASS).
- Full effect matrix (`tools/effect-eval/run.ps1`): 12 real fixtures × 4 profiles (`pump14`, `vmp-v3`, `jnic-v4`, `cli-all`) = 48/48 PASS, including reflection, SPI, serialization, resources, Java 17 classes, exceptions, concurrency, dynamic loading, inner classes, wide datatypes and invokedynamic.
- CLI complete-coverage flags were exercised by the same matrix (VMP V3 + JNIC V4 + Pump 14 via `--set=...`), with no config file.