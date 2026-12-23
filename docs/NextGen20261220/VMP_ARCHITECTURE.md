# NextGen20261220 — VMP ARCHITECTURE

- VMP V2: fixed-record stack-oriented interpreter (`VmpOpV2`, `VmpInterpreterV2`).
- VMP V3: independent register-machine ISA (`VmpOpV3`, `VmpTranslatorV3`, `VmpInterpreterV3`), physical locals/stack registers, category-2 pairs, scratch registers, KBX3 container, per-method AEAD sealing and typed CP.
- V3 lowering: switches and 1–2 dimensional `MULTIANEWARRAY` lowered into V3-supported operations; 3+ dimensions rejected.
- V3 special calls: non-constructor `INVOKESPECIAL` is a V3 opcode. At injection time the transformed class binds (a) its internal name and (b) a `MethodHandles.Lookup` created from the class's own `<clinit>`; execution uses `Lookup.findSpecial` for `super.method()` and `Interface.super.method()` so non-virtual dispatch and caller-package authority are retained.
- V3 allocation: `NEW` records create a typed `V3Alloc` token after triggering target-class initialization; the matching `<init>` record materializes the object once through `SemanticConstructor` and atomically rewrites every live register holding the token. This preserves constructor side effects, nested constructor chaining, final fields and exception propagation without attempting to mutate an already-constructed object.
- Compatibility boundaries: bounded shell-split virtualization of `<init>`/`<clinit>` is supported (static-final `<clinit>` writes, try/catch, non-straight-line prefixes, unprovable this/super boundaries and unsupported frames remain explicit UNSUPPORTED fallbacks); unsupported allocation/layout patterns, unresolved dynamic constants and 3+ dimensional multi-arrays are rejected and reported; shared Java/native runtime retained.

## 2026-12-22 verifier-safe shell extension

- V3 now supports bounded constructor/class-initializer shell translation:
  - `<init>` keeps the JVM-required `super()/this()` prefix in the real constructor, extracts the post-initialization suffix into a synthetic static V3 body, and calls it after verifier-required initialization.
  - `<clinit>` keeps V3 metadata initialization in the real class initializer and translates the original static body through a synthetic static V3 method.
  - Constructors/class initializers with exception tables, non-straight-line pre-super code, unsupported frames, or static-final writes in `<clinit>` remain explicit conservative fallbacks.
- `VmpTranslatorV3InvokeSpecialTest` covers constructor/clinit shell behavior, including the uninitialized-`this` boundary scan for `super(new Base(...))`; `PumpPipelineIntegrationTest#v3ClinitAndOrdinaryMethodCoexistInOneClass` covers `<clinit>`+ordinary-method injection order; ordinary-method `NEW`/`<init>` and `INVOKEDYNAMIC` remain covered by the V3 integration tests.
