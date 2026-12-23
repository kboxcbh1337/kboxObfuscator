# NextGen20261220 — VMP COVERAGE REPORT

Runtime reports are generated per build as `kbox-work/vmp-coverage.txt` (configured, injected, unsupported, excluded, errors, ISA v1/v2/v3 counts, method keys and precise skip reasons).

Measured on the 12-fixture effect matrix after V3 `NEW`/`<init>`, `INVOKEDYNAMIC`, frame-bound recomputation and `V3Alloc`/`SemanticConstructor` runtime injection fixes:

| Fixture | VMP V3 coverage | Boundary |
|---|---:|---|
| basic | 10/10 (100%) | — |
| datatypes | 5/5 (100%) | — |
| dynamic | 1/1 (100%) | — |
| except | 6/6 (100%) | all methods including `NEW`/exception-table shapes translated and executed |
| indy | 2/2 (100%) | Lambda/`INVOKEDYNAMIC` executed |
| inner | 10/10 (100%) | — |
| j17 | 18/18 (100%) | includes `INVOKEDYNAMIC` and allocation paths |
| reflect | 3/3 (100%) | — |
| serial | 1/1 (100%) | — |
| spi | 1/1 (100%) | — |
| resources | 0/0 (no candidates) | no configured method candidates |
| concurrency | 0/0 (no candidates) | no configured method candidates |

Verification notes:

- `NEW` records allocate a typed `V3Alloc` token after `Class.forName` initialization; the matching `<init>` record constructs the real instance once and atomically rewrites live token registers. Bounded `<init>/<clinit>` bodies are virtualized via verifier-safe shell splitting; remaining boundary shapes are reported as UNSUPPORTED.
- `INVOKEDYNAMIC` emits a V3 record with Base64 metadata consumed by `JnicIndy`; ASM field-handle descriptors are resolved separately from method descriptors.
- `VmpTranslatorV3InvokeSpecialTest`, `VmpTranslatorV3IndyTest`, `VmpPipelineIntegrationTest` and the full 48-row effect matrix pass.
- `VmpTranslatorV3` now rejects terminal instructions in an unmatched `NEW` window, allowing the two complex exception fixture methods to translate safely (`except 6/6`). Bounded `<init>/<clinit>` bodies are virtualized via verifier-safe shell splitting; remaining boundary shapes (static-final `<clinit>` writes, try/catch, non-straight-line prefixes, unprovable this/super boundaries, unsupported frames) remain explicit UNSUPPORTED fallbacks; no silent miscompilation occurs.
