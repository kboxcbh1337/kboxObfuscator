# KBox Obfuscator NextGen Configuration

This is a concise reference for common options in release `NextGen20261220` (Maven version `NextGen20261220`). The parser uses plain `key = value` lines; `#` and `;` start comments. CLI, GUI, and Maven plugin use the same `ProtectionConfig` model. The complete accepted-key mapping lives in [ConfigLoader.java](../kbox-core/src/main/java/com/kbox/core/config/ConfigLoader.java), and defaults and validation live in [ProtectionConfig.java](../kbox-core/src/main/java/com/kbox/core/config/ProtectionConfig.java).

## Common defaults

| Key | Default | Notes |
|---|---:|---|
| `renameIdentifiers` | `true` | Renames eligible identifiers. |
| `encryptStrings` | `true` | String transformation is enabled by default. |
| `obfuscateControlFlow` | `true` | `controlFlowStrength` defaults to `2` and is clamped to `1..3`. |
| `obfuscateEntryPoint` | `true` | Obfuscates the launcher's entry-point metadata. |
| `stringEncryptionStrength` | `1` | Accepted range is `1..3`. |
| `obfuscateResources` | `false` | Resource transformation is opt-in. |
| `encryptClasses` | `false` | Class encryption is opt-in and may affect class loading. |
| `enableVmp` | `false` | Java VMP is opt-in. |
| `enableJnic` | `false` | Java-to-native conversion is opt-in and requires a compatible C toolchain. |
| `fixKotlinMetadata` | `true` | Updates Kotlin metadata when names are changed. |
| `autoAdaptMinecraft` | `true` | Detects common Minecraft loader metadata and applies preservation handling. |
| `allMax` | `false` | Broad opt-in preset. It does not guarantee every transform applies or every output runs. |

## Minimal VMP selection

```properties
enableVmp = true
vmpMethod = com.example.Checks#verify#(Ljava/lang/String;)Z
```

To attempt all methods supported by the translator, add:

```properties
vmpCoverage = full
```

`full` means attempt all eligible methods. Methods with unsupported bytecode or failed injection remain unvirtualized and appear in the coverage report. Method-level mappings vary, while runtime execution still uses the shared `VmpInterpreter`; see the [VMP evaluation](reports/VMP-EVALUATION-NextGen20261115.md).

## Scope and keep rules

The CLI accepts `--scope ALL|SELECTIVE|EXCLUDE`, repeatable `--include` and `--exclude` patterns, and ProGuard-style `-keep` arguments. The config key `keepPrefix` adds class/package prefixes to preservation rules; repeat the key or provide comma-separated values.

```properties
keepPrefix = com.example.api.,com/example/Bootstrap
excludeControlFlow = com.example.hotpath.
watermark = organization-label
```

Use keep rules for reflection, service loading, framework entry points, serialization, or other name-based lookups. Verify those paths with the actual application; static analysis may not discover every dynamic reference.

## Additional opt-in groups

The parser also accepts advanced string, control-flow, metadata, shrinking, native, integrity, anti-analysis, reporting, and Krypton-X options. Enable them individually and check their behavior against the current implementation before using them in production. `allMax = true` activates a broad preset; later config entries can override some values, but compatibility and runtime correctness are input-specific.

Unknown keys are reported and ignored. Invalid values may fail configuration loading. Check the build log and generated VMP coverage report rather than assuming a requested option was applied.

Build requirements and a runnable example are in the [README](../README.md). The command list is in [CLI-USAGE.md](CLI-USAGE.md).
