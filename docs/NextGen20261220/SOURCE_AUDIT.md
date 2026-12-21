# NextGen20261220 — SOURCE AUDIT

## Repository shape
- `kbox-core`: bytecode analysis, transforms, VMP/JNIC/CFG, crypto, packaging, runtime injection.
- `kbox-cli`: `ProtectorCli`, `--gui` launch, configuration/preset entry.
- `kbox-gui`: Swing `DesktopGui` and embedded HTTP/HTML `ProtectorGui`.
- `kbox-maven-plugin`: build integration, delegates to core.
- `kbox-shield` / native assets: PE parser/packer paths (preserved; host-specific validation remains bounded).

## Entry points
- Pipeline: `com.kbox.core.ProtectionPipeline` — analysis → CFG/transform stages → JNIC/VMP → anti-analysis → packaging.
- Config: `ProtectionConfig` + `ConfigLoader`; new namespace `pumpTechnology.*`, default-off.
- VMP: `VmpTranslator`/`VmpTranslatorV2`/`VmpTranslatorV3`, `VmpMethodInjector`, runtime `VmpInterpreterV3`.
- JNIC: `JnicOrchestrator`, `JniBytecodeInterp`, `NativeCompiler`, `kbox_jnic_interp_v4.c`, `kbox_jnic_interp_v3.c`.
- CFG: `com.kbox.core.cfg` (`CfgAnalysis`, `CfgGraph`, `CfgGraphDispatcher`, `CfgObfuscator`).
- Pump: `com.kbox.core.pump` (`PumpAnalysis`, `PumpTechnologyEngine`, `PumpContext`, `PumpStatus`).

## Audit findings addressed in this release
1. JNIC V4 previously had old `void**` ABI, missing typed arguments, constructor path bugs, unsafe init state, and pack-failure methods marked native. Reworked with `kbox_arg_t` / `kbox_v4_result_t`, explicit static/instance metadata, retry-safe CP init, strict bounds, and safe fallback.
2. ISA-4 previously silently encoded missing CP/labels as index 0. Serializer now fails loudly for missing class/field/method/LDC/branch/switch/exception entries.
3. CFG graph dispatcher existed but had no explicit user gate. Added `cfgGraphDispatcher` / `pumpTechnology.cfg.graphDispatcher` and wired it through control-flow and reports.
4. Pump layer initially consisted of capability/status placeholders. Added measured graph analysis and executable transform gates, and downgraded unproven claims in runtime reports.
5. UI version text and report visibility lagged behind core. Added real report endpoints and NextGen20261220 banners without changing CLI/GUI entry points.