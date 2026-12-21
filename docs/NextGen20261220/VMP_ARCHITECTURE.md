# NextGen20261220 — VMP ARCHITECTURE

- VMP V2: fixed-record stack-oriented interpreter (`VmpOpV2`, `VmpInterpreterV2`).
- VMP V3: independent register-machine ISA (`VmpOpV3`, `VmpTranslatorV3`, `VmpInterpreterV3`), physical locals/stack registers, category-2 pairs, scratch registers, KBX3 container, per-method AEAD sealing and typed CP.
- V3 lowering: switches and 1–2 dimensional `MULTIANEWARRAY` lowered into V3-supported operations; 3+ dimensions rejected.
- V3 special calls: non-constructor `INVOKESPECIAL` is a V3 opcode. At injection time the transformed class binds (a) its internal name and (b) a `MethodHandles.Lookup` created from the class's own `<clinit>`; execution uses `Lookup.findSpecial` for `super.method()` and `Interface.super.method()` so non-virtual dispatch and caller-package authority are retained. Constructor invocations remain explicitly unsupported.
- Compatibility boundaries: constructors/class initializers rejected; unsupported opcodes are reported; shared Java/native runtime retained.