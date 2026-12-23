# KBox Obfuscator NextGen20261220 — Protection Effect & Usability Report

**Scope:** reproducible local evaluation on Windows x86-64, JDK 21.0.7, GCC (MinGW-w64). Results describe this repository's fixtures and configuration, not a universal guarantee or a commercial-product benchmark.

## 1. Test setup

- Harness: `tools/effect-eval/run.ps1`
- Fixtures: 12 real Java projects under `tools/allmax/fixtures/` (`basic`, `reflect`, `spi`, `serial`, `resources`, `j17`, `except`, `concurrency`, `dynamic`, `inner`, `datatypes`, `indy`).
- Each fixture was compiled, packaged, executed to record baseline stdout, protected, and executed again. PASS means exit code 0 and byte-identical baseline/ protected stdout.
- Profiles:
  - `pump14`: Pump Technology layer with every configured Pump switch, including the new `pumpTechnology.evolution.sare` transform and `pumpTechnology.cfg.graphOptimize`; VMP/JNIC disabled.
  - `vmp-v3`: `enableVmp=true`, `vmpIsa=3`, `vmpCoverage=full`, JNIC/Pump disabled.
  - `jnic-v4`: `enableJnic=true`, `jnicIsa=4`, `nativeCoverage=full`, VMP/Pump disabled, real GCC.
  - `cli-all`: VMP V3 + JNIC V4 + Pump via CLI flags (`--vmp-isa`, `--jnic-isa`, `--set=...`), no config file.

## 2. Result matrix (measured on 2026-12-22)

| Profile | Pass | Fail | Blocked | Avg build time | Avg protected JAR |
|---|---:|---:|---:|---:|---:|
| `pump14` | 12 | 0 | 0 | 2,319 ms | 91.0 KB |
| `vmp-v3` | 12 | 0 | 0 | 2,449 ms | 209.4 KB |
| `jnic-v4` | 12 | 0 | 0 | 4,156 ms | 171.7 KB |
| `cli-all` | 12 | 0 | 0 | 2,437 ms | 213.7 KB |

**Total: 48 PASS, 0 FAIL, 0 BLOCKED.** Raw rows: `dist/NextGen20261220/effect-eval/effect-report.json`; Markdown summary: `dist/NextGen20261220/effect-eval/effect-report.md`.

## 3. VMP V3 coverage and usability

Coverage is read from each profile's `kbox-work/vmp-coverage.txt` after frame-bound recomputation, `NEW`/`<init>` lowering, `INVOKEDYNAMIC`, and inner-runtime injection fixes.

| Fixture | VMP V3 coverage | Observed boundary |
|---|---:|---|
| basic | 10/10 (100%) | — |
| datatypes | 5/5 (100%) | — |
| dynamic | 1/1 (100%) | — |
| except | 6/6 (100%) | all six methods including `NEW`/exception-table shapes virtualized |
| indy | 2/2 (100%) | Lambda/`INVOKEDYNAMIC` executed |
| inner | 10/10 (100%) | — |
| j17 | 18/18 (100%) | includes `INVOKEDYNAMIC` and `NEW` |
| reflect | 3/3 (100%) | — |
| serial | 1/1 (100%) | — |
| spi | 1/1 (100%) | — |

Bounded `<init>/<clinit>` bodies are virtualized via verifier-safe shell splitting; boundary shapes stay explicit UNSUPPORTED; ordinary methods with verifier-safe `NEW` + matching `<init>` are translated into `NEW`/`CONSTRUCTOR` records. All skipped methods retain valid original bytecode and carry an explicit reason.

## 4. JNIC V4 coverage and usability

- ISA 4 typed native ABI (`kbox_arg_t`, `kbox_v4_result_t` statuses 0/1/2) compiled with real GCC and loaded through JNI on Windows x86-64.
- Measured coverage includes `basic 9/9`, `datatypes 4/4`, `indy 2/2`, `inner 10/10`, `j17 17/17`, `reflect 3/3` (100% on applicable methods).
- Enum `values()/valueOf()` method descriptors are remapped through `remapDescriptor`; `JnicIndy` now resolves ASM field handles (getter/setter) as field descriptors and method/constructor handles as method descriptors. `JnicV4EnumIndyTest` executes Enum synthetic methods and Lambda/`INVOKEDYNAMIC` end-to-end.
- All 12 `jnic-v4` fixtures execute with identical stdout to baseline; any suffix/enum/dynamic boundary remains reported in `jnic-coverage.txt`.

## 5. Pump Technology

- `pump-technology-report.txt` contains the complete configured entry list (15 entries in the hardened preset, including **SARE** and **CGO graph optimization**).
- Executed transformations include SPT/DFT MBA rewrites, SARE mask/complement identity re-expression, CRC call-graph decoy edges, OSC synthetic transient state, TSC type-confusion gates, EOC exception-jump gates, CGO witnessed-state CFG dispatcher, MSC metadata erasure, and SCE/SRA/ACF/BDI/PGM real verification and structural reports.
- SARE performs the exact invariant `((x & m) | (x & ~m)) == x` before `IFEQ`/`IFNE`; it is restricted to handler-free, switch-free, monitor-free methods and every accepted edit passes `COMPUTE_FRAMES`. Ineligible methods stay unchanged and are not claimed as transformed.
- All 12 `pump14` fixtures execute with identical stdout to baseline.

## 6. VMP execution-cost microbenchmark

Benchmark: `tools/vmp-eval/run.ps1`, integer loop kernel (`LoopCount=128`, 1,000 warm-up calls × 5 rounds, 5 samples, 3 forks), Windows x86-64, JDK 21.0.7. Raw CSVs: `dist/NextGen20261220/vmp-benchmark.csv` and `vmp-benchmark-v3.csv`.

| Variant | Median ns/call | p10–p90 | Slowdown vs baseline |
|---|---:|---:|---:|
| Original | 268–271 | 162–354 | 1× |
| VMP ISA v1 | 86,204 | 82,753–89,567 | ~321.7× |
| VMP ISA v3 | 42,853 | 40,473–44,223 | ~158.1× |

The microbenchmark measures one compute-heavy loop and is not an application-wide performance prediction. It is a re-run from the prior baseline; no improvement is claimed without a new measurement.

## 7. Known boundaries and next actions

- VMP whole-program verifier proofs, unusual constructor bytecode shapes, dynamic constants and cross-platform native execution remain bounded; all six exception fixture methods are virtualized (`except 6/6`) after the constructor-window terminal guard fix; remaining boundary shapes are reported rather than miscompiled.
- JNIC cross-platform/ARM64/Android toolchains are BLOCKED on this host; Windows x86-64 GCC is the only native execution proof.
- Pump transformations remain conservative around handlers, switches, reflection, serialization and framework metadata; no claim of arbitrary semantic equivalence or unbreakability is made.
- Recommended next work: verify exotic constructor control-flow shapes, expand JNIC/JVM compatibility on non-Windows hosts, and run larger real framework fixtures.

Final-code verification snapshot (2026-12-23): `mvn test` 128 tests, 0 failures, 0 errors, 0 skipped; effect-eval 48/48; diff-e2e 4/4 (`vmp-only`, `combo`, `jnic-v4`, `pump`); compat-matrix 4/4 (JDK 8/17/21/25); real `Helloworld.jar` re-protected with the final CLI build and run on JDK 17 -> `HelloWorld`, exit 0.
