# NextGen20261220 — VMP COMPATIBILITY

- Java 8 target fixtures and JDK 21 execution verified in integration tests.
- VMP pipeline reports configured/injected/unsupported/error counts in `vmp-coverage.txt`.
- VMP V3 non-constructor `INVOKESPECIAL` is covered for `super.method()` and interface default methods (`VmpTranslatorV3InvokeSpecialTest`); constructor `INVOKESPECIAL` remains unsupported.
- Reflection, JNI, concurrency, category-2, exception and recursion cases require continued fixture coverage; no universal guarantee is made.