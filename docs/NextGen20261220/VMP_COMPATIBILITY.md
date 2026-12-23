# NextGen20261220 — VMP COMPATIBILITY

- Java 8 target fixtures and JDK 21 execution verified in integration tests.
- VMP pipeline reports configured/injected/unsupported/error counts in `vmp-coverage.txt`.
- VMP V3 non-constructor `INVOKESPECIAL` is covered for `super.method()` and interface default methods; ordinary-method `NEW` + matching `<init>` is covered for nested constructors, final fields and allocation ordering (`VmpTranslatorV3InvokeSpecialTest`). Bounded `<init>`/`<clinit>` shell shapes are virtualized; remaining boundary shapes are reported as UNSUPPORTED.
- `INVOKEDYNAMIC` is covered by `VmpTranslatorV3IndyTest` and the 12-fixture effect matrix (including `indy` 2/2 and `j17` 18/18). Remaining unsupported fixtures are recorded per method; no universal guarantee is made.

## 2026-12-22 shell matrix

- Direct `<init>/<clinit>` bodies are no longer simply rejected: verifier-safe shell shapes are virtualized by splitting the post-super/post-metadata body into a synthetic static V3 method. The original JVM verifier-visible shell remains.
- Conservative UNSUPPORTED boundary: `<clinit>` with static-final writes, constructor/class-initializer with try/catch, non-straight-line prefix, or unsupported frame shape. These methods retain original bytecode and are reported.
- Differential test `VmpTranslatorV3InvokeSpecialTest#v3ConstructorAndClinitShellsPreserveBehavior` passes on JDK 21; `v3ConstructorBoundarySkipsNestedAllocationWithMatchingOwner` proves the boundary uses uninitialized `this` (not owner strings) for `super(new Base(...))`, `this(new Base(...))` and wide-argument constructors; `PumpPipelineIntegrationTest#v3ClinitAndOrdinaryMethodCoexistInOneClass` proves `<clinit>` is injected before ordinary methods so metadata initialization is not cleared. Effect/differential matrices remain 48/48 and 4/4.
