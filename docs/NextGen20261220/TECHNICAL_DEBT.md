# NextGen20261220 — TECHNICAL DEBT

- JNIC V4 currently proves Windows x86-64 with local GCC; Linux/macOS/ARM64/Android and MSVC paths need CI matrix execution.
- VMP V3 full verifier coverage, exception/reflection/JNI concurrency matrix and cross-platform performance remain bounded; do not mark VERIFIED for those claims.
- Pump OSC/DFT/CRC/MSC/EOC/SCE/SRA/ACF/BDI conservative gates need larger framework fixtures (Spring/Jackson/Kotlin/serialization).
- kboXShield ARM64, chained unwind, delay imports and x86 absolute boundary require dedicated native host tests.
- GUI visual automation/screenshot regression is not yet CI-gated; HTML uses optional online font only.
- Old historical docs under `docs/NextGen1219/` remain for baseline traceability and are not deleted.