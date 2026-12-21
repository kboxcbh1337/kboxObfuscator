# NextGen20261220 — Pump Technology Implementation Matrix

| Technology | Current status | Actual implementation / boundary |
|---|---|---|
| SPT 2.0 | UNIT_TESTED | verified `MbaRewriteObfuscator` arithmetic/bitwise identity expansion; float/exception ops untouched |
| DFT 2.0 | UNIT_TESTED | CFG/dependency measurement + verified arithmetic topology rewrite; handlers/switches/monitors gated |
| TSC 2.0 | UNIT_TESTED | existing L3 `TypeConfusionObfuscator` integration; verifier/reflection/exceptions gated |
| OSC 2.0 | UNIT_TESTED | object-state model + synthetic transient state touch on eligible ordinary classes; no public field/layout change |
| CRC 2.0 | UNIT_TESTED | `CallGraphHider` guarded decoy edge injection; real call sites unchanged |
| EOC 2.0 | UNIT_TESTED | exception-table-aware eligibility + conservative ExceptionJumpObfuscator execution on eligible methods |
| MSC 2.0 | UNIT_TESTED | `DebugMetadataEraser` / framework-aware `AnnotationEraser`; required metadata retained |
| MSE 2.0 | IMPLEMENTED | build seed + structure fingerprint; reproducibility/diversity reported as diagnostics |
| CGO | UNIT_TESTED | Whole-method witnessed-state CFG dispatcher + CFG analysis + call/exception/metadata facts in unified report (gated by `pumpTechnology.cfg.graphOptimize`) |
| SARE | UNIT_TESTED | Self-developed mask/complement identity re-expression `((x & m) \| (x & ~m)) == x`; handler/switch/monitor safe and `COMPUTE_FRAMES` gated |
| SCE | UNIT_TESTED (bounded) | SmtVerifier/VmpEquivalenceVerifier + differential runtime tests; arbitrary equivalence not claimed |
| PGM | IMPLEMENTED | deterministic strategy selection from config/class/dynamic-risk facts |
| SRA | IMPLEMENTED (bounded) | structural score/fingerprint report; no absolute strength claim |
| ACF | IMPLEMENTED | compatibility class + reflection/JNI/dynamic/serialization hint inventory with conservative fallback |
| BDI | IMPLEMENTED | structure/method/CFG/call fingerprints and per-build report; unencrypted hashes are diagnostics |

Pump reporting separates `declaredFields` (class declarations) from `fieldAccesses` (bytecode field instructions); they are never summed together. CRC, TSC, OSC and EOC transformations are executed once by `PumpTechnologyEngine`; `PumpAnalysis` only measures candidates and does not mutate bytecode.

Config namespace: `pumpTechnology.enabled` (default false), `pumpTechnology.version=NextGen20261220`, `pumpTechnology.compatibility.strictMode`, `semantic.{spt,dft,tsc}`, `object.osc`, `structure.{crc,eoc,cgo}`, `metadata.msc`, `evolution.{mse,pgm,bdi}`, `verification.sce`, `assessment.sra`, `compatibilityEngine.acf`.