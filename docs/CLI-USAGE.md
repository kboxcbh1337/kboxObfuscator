# KBox Obfuscator NextGen CLI

This guide describes the CLI in release `NextGen20261220` (Maven version `NextGen20261220`). Use `--help` for the flags supported by the JAR you are running.

## Complete config coverage from CLI

Every `ProtectionConfig` key accepted by the config-file parser can now be overridden from the command line without writing a config file. Precedence is deterministic: **config file → shortcut flags → `--set`/`--opt`**.

```powershell
java -jar kbox-obfuscator-nextgen-NextGen20261220.jar -i app.jar -o out.jar `
  --vmp --vmp-isa 3 --vmp-full --jnic --jnic-isa 4 --pump `
  --set=pumpTechnology.semantic.spt=true `
  --set=pumpTechnology.structure.crc=true `
  --set=cc=C:/msys64/mingw64/bin/gcc.exe
```

- `--set KEY=VALUE` and `--set=KEY=VALUE` are both accepted (repeatable; strict unknown-key rejection).
- `--opt` is an alias for compatibility with older scripts.
- Shortcuts: `--vmp/--no-vmp`, `--jnic/--no-jnic`, `--pump/--no-pump`, `--vmp-isa N`, `--jnic-isa N`, `--vmp-full`, `--jnic-full`, `--all-max`.
- Java hetero VMP shortcuts: `--vmp-hetero` / `--no-vmp-hetero`, `--vmp-arch SPEC`, `--vmp-camouflage N`, `--vmp-state-coupling N`, `--vmp-mutation` / `--vmp-no-mutation` (also `--no-vmp-mutation`). `--vmp-arch` does not enable heterogeneous VMP by itself.
- Any other accepted key (for example `pumpTechnology.verification.sce=true`, `encryptStrings=false`, `controlFlowStrength=3`, `autoKeepRules=true`) can be passed with `--set`.


## Protect a JAR

The CLI accepts ordinary JARs and Spring Boot fat JARs. A config file is optional:

```powershell
java -jar kbox-obfuscator-nextgen-NextGen20261220.jar `
  --input app.jar `
  --output app-protected.jar `
  --config protection.conf
```

Without an explicit config, identifier renaming, string encryption, control-flow obfuscation, and entry-point obfuscation are enabled. VMP, JNIC, class encryption, and resource obfuscation are opt-in. Inspect the result and run it with the application's target JDK and dependencies before distributing it.

## Scope and preservation

`--scope` accepts `ALL`, `SELECTIVE`, or `EXCLUDE`. Repeat `--include` and `--exclude` to provide slash-separated class patterns. `**` matches across package segments and `*` matches within a package. For example:

```powershell
java -jar kbox-obfuscator-nextgen-NextGen20261220.jar -i app.jar -o out.jar `
  --scope SELECTIVE `
  --include com/example/service/** `
  --exclude com/example/service/api/*
```

Use `-keep` or the `keepPrefix` config key for reflection-loaded classes and framework entry points. `--mc-preset` selects a loader preset (`NEOFORGE`, `FORGE`, `FABRIC`, `BUKKIT`, or `MIXIN`); `--auto-mc` enables input detection. Presets add preservation rules but do not replace testing in the actual loader.

`--mapping <file>` writes a ProGuard-compatible mapping for stack-trace retracing. `--log <file>` writes a UTF-8 log, which is useful when the Windows console uses a legacy encoding.

## Optional protection paths

- `enableVmp = true` enables Java VMP. Add `vmpMethod` entries to select methods, or set `vmpCoverage = full` to attempt every translatable method. Unsupported methods remain on the original implementation and are reported; `full` does not guarantee complete coverage. The [VMP evaluation](reports/VMP-EVALUATION-NextGen20261115.md) documents the shared interpreter, bounded lifting test, and measured overhead. Add `--vmp-hetero` (or `vmpHetero = true`) to enable A–G frontends/representation layers over the V1/V2/V3 canonical backends; see [Java heterogeneous VMP](JAVA-VMP-HETERO.md) for the exact boundaries.

### Heterogeneous Java VMP example

```powershell
java -jar kbox-obfuscator-nextgen-NextGen20261220.jar `
  --input app.jar --output app-protected.jar `
  --vmp --vmp-full --vmp-hetero --vmp-arch a,b,g `
  --vmp-camouflage 2 --vmp-state-coupling 2 --vmp-mutation
```

Architecture values are `auto`, `all`, or an explicit A–G list/name list; camouflage and coupling are `0..2`. The build writes `work/vmp-hetero-report.txt` and reports `vmp.hetero.methods`. Dynamic mutation switches equivalent representation/schedule modes and is not runtime migration between backends.
- `enableJnic = true` enables the optional Java-to-native path. A compatible C compiler and target-platform testing are required.
- `--aeg` applies the AEG path after ordinary JAR protection. `--aeg-protect <input.jar>` selects the standalone AEG mode; `--aeg-out`, `--aeg-container`, and other `--aeg-*` flags configure its outputs.
- `--shield <input.exe> <output.exe>` invokes the separate PE packer. It is independent of JAR protection and should be validated on the target Windows architecture.
- `--kx` enables the optional Krypton-X layer. Its modes and strictness flags are listed by `--help`; this layer is disabled by default.

These paths have different runtime and compatibility requirements. Enabling more options does not guarantee that every input remains executable.

## Other commands

```text
java -jar kbox-obfuscator-nextgen-NextGen20261220.jar --help
java -jar kbox-obfuscator-nextgen-NextGen20261220.jar --list-presets
java -jar kbox-obfuscator-nextgen-NextGen20261220.jar --gui
```

`--gui` opens the browser-based local protection interface. The build requires JDK 17; modules targeting Java 8 do not establish that every option or protected application is compatible with every Java 8 runtime.

For config syntax and common defaults, see [CONFIG.md](CONFIG.md). For build steps, see the [README](../README.md).
