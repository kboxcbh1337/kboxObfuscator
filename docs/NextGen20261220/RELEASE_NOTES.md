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