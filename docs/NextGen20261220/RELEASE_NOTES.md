# KBox Obfuscator NextGen20261220 — Release Notes

## Added
- JNIC V4 typed argument/result ABI, strict ISA-4 serialization checks and safe native fallback; corrected category-2 local-slot advancement and added bounded stack-duplication guards.
- CFG graph dispatcher configuration gate and integrated report metrics; fail-closed path no longer injects `NEW`.
- VMP V3 non-constructor `INVOKESPECIAL` for `super.method()` and `Interface.super.method()` using transformed-class-bound `MethodHandles.Lookup.findSpecial`.
- Pump report field-declaration/field-access separation and single execution of CRC/TSC/OSC/EOC transformations.
- NextGen20261220 pump-technology namespace, measured graph analysis, executable enhancement orchestration and report files.
- HTML/Swing UI refresh: pump controls, live protection/VMP/JNIC/pump reports, async online font with 1500 ms timeout and system fallback.
- NextGen20261220 version identity across Maven modules, CLI, GUI and reports.

## Preserved
- Existing module layout, CLI arguments, `--gui` launch path, Maven plugin and prior VMP/JNIC/CFG implementations.
- Historical `docs/NextGen1219` reports remain available for baseline comparison.

## Verification
- `mvn test`: 24 suites, 115 tests, 0 failures, 0 errors, 0 skipped.
- `mvn -DskipTests package` succeeds for the full reactor.
- `tools/diff-e2e/run.ps1` passes 4/4 profiles (`vmp-only`, `combo`, `jnic-v4`, `pump`) with exact behavior equivalence.

## Boundaries
- No claim of unbreakable or commercial strongest protection.
- Cross-platform/ARM64 native matrices and complete pump framework fixtures remain future/blocked work.

## 2026-12-22 hardening increment

- VMP V3 now supports ordinary-method `NEW` + matching `<init>` lowering through `V3Alloc` / `SemanticConstructor`, including nested constructors, class initialization ordering and final fields.
- VMP V3 `INVOKEDYNAMIC` and `JnicIndy` field-handle descriptor handling are verified through pipeline fixtures.
- JNIC V4 Enum descriptor remapping (`values()/valueOf()`) is fixed; `INVOKEDYNAMIC` runs on ISA-4 while ISA-3 remains conservative.
- CFG witnessed-state dispatcher now participates for frame-safe VMP targets; fail-closed edges use `ACONST_NULL; ATHROW` with no `NEW` allocation.
- Pump gained the self-developed **SARE** mask/complement identity re-expression and whole-method **CGO graph optimize**; the hardened preset now contains 15 entries.
- Minecraft mod adaptation now preserves loader-sensitive annotations (`@Mod`, `@EventHandler`, `@SubscribeEvent`, Mixin annotations), entry/framework bodies and metadata resources; `MinecraftModDetectorTest` covers Fabric, Bukkit and Forge-like jars.
- Added `tools/compat-matrix/run.ps1`: JDK 8/17/21/25 matrix is 4/4 PASS on Windows x86-64; Linux/macOS/ARM64/Android remain explicitly UNSUPPORTED/BLOCKED.
- Verification: full Maven test suite; 48/48 effect-eval; 4/4 diff-e2e; full package.
- Incident fix: Brainfuck boot runtime injection now includes `ChaCha20Poly1305$PolyState`, `KbnlCodec$Opened` and blob `KboxIndy`; `NativeCompiler` ASCII staging copies sibling C includes; real `Helloworld` maximum-profile JAR runs on JDK 17. `except` VMP V3 coverage is now 6/6.


- VMP V3 verifier-safe `<init>/<clinit>` shell virtualization added for bounded straight-line/body shapes; static-final `<clinit>`, try/catch and complex prefixes are explicitly reported as unsupported.
- Brainfuck boot runtime closure now includes nested AEAD classes (`PolyState`, `Opened`) and blob `KboxIndy`; NativeCompiler ASCII staging preserves sibling C includes; real `Helloworld` maximum profile runs on JDK 17.
