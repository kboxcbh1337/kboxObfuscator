# NextGen20261220 — VMP COMPATIBILITY

- Java 8 target fixtures and JDK 21 execution verified in integration tests.
- VMP pipeline reports configured/injected/unsupported/error counts in `vmp-coverage.txt`.
- VMP V3 non-constructor `INVOKESPECIAL` is covered for `super.method()` and interface default methods; ordinary-method `NEW` + matching `<init>` is covered for nested constructors, final fields and allocation ordering (`VmpTranslatorV3InvokeSpecialTest`). Direct bodies named `<init>`/`<clinit>` remain unsupported and are reported.
- `INVOKEDYNAMIC` is covered by `VmpTranslatorV3IndyTest` and the 12-fixture effect matrix (including `indy` 2/2 and `j17` 18/18). Remaining unsupported fixtures are recorded per method; no universal guarantee is made.