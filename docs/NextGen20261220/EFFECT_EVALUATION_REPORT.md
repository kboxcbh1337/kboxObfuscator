# KBox Obfuscator NextGen20261220 — Protection Effect & Usability Report

**Scope:** reproducible local evaluation on Windows x86-64, JDK 21.0.7, GCC (MinGW-w64). Results describe this repository's fixtures and configuration, not a universal guarantee or a commercial-product benchmark.

## 1. Test setup

- Harness: `tools/effect-eval/run.ps1`
- Fixtures: 12 real Java projects under `tools/allmax/fixtures/` (`basic`, `reflect`, `spi`, `serial`, `resources`, `j17`, `except`, `concurrency`, `dynamic`, `inner`, `datatypes`, `indy`).
- Each fixture was compiled and packaged to an input JAR, executed to record baseline stdout, protected in each profile, and executed again. PASS means the protected JAR exits 0 and prints stdout identical to baseline.
- Profiles:
  - `pump14`: Pump Technology layer, all 14 switches enabled, VMP/JNIC disabled.
  - `vmp-v3`: `enableVmp=true`, `vmpIsa=3`, `vmpCoverage=full`, JNIC/Pump disabled.
  - `jnic-v4`: `enableJnic=true`, `jnicIsa=4`, `nativeCoverage=full`, VMP/Pump disabled, real GCC.
  - `cli-all`: VMP V3 + JNIC V4 + Pump 14 via CLI flags (`--vmp-isa`, `--jnic-isa`, `--set=...`), no config file.

## 2. Result matrix (measured)

| Profile | Pass | Fail | Blocked | Avg build time | Avg protected JAR |
|---|---:|---:|---:|---:|---:|
| `pump14` | 12 | 0 | 0 | 2,335 ms | 91.1 KB |
| `vmp-v3` | 12 | 0 | 0 | 2,448 ms | 194.8 KB |
| `jnic-v4` | 12 | 0 | 0 | 3,977 ms | 167.9 KB |
| `cli-all` | 12 | 0 | 0 | 2,437 ms | 198.9 KB |

**Total: 48 PASS, 0 FAIL, 0 BLOCKED.** Raw rows: `dist/NextGen20261220/effect-eval/effect-report.json`; Markdown summary: `dist/NextGen20261220/effect-eval/effect-report.md`.

## 3. VMP V3 coverage and usability

Coverage is taken from each per-profile `kbox-work/vmp-coverage.txt` after the maxStack/maxLocals frame-bound recomputation fix in `VmpTranslatorV3`.

| Fixture | VMP V3 coverage | Observed reason for skipped methods |
|---|---:|---|
| basic | 6/10 (60%) | remaining skips are `NEW` |
| datatypes | 5/5 (100%) | — |
| dynamic | 1/1 (100%) | — |
| except | 1/6 (16%) | remaining skips are `NEW` |
| indy | 2/2 (100%) | — |
| inner | 6/10 (60%) | `NEW` / `INVOKEDYNAMIC` |
| j17 | 8/18 (44%) | `INVOKEDYNAMIC` + `NEW` |
| reflect | 3/3 (100%) | — |
| serial | 0/1 (0%) | `NEW` |
| spi | 1/1 (100%) | — |

`NEW` remains intentionally unsupported because VMP V3 has no uninitialized-object semantics; `INVOKEDYNAMIC` remains intentionally excluded. Skipped methods keep their original Java body and are recorded with method key and reason; this is an availability boundary, not silent miscompilation.

## 4. JNIC V4 coverage and usability

- ISA 4 typed native ABI (`kbox_arg_t`, `kbox_v4_result_t` statuses 0/1/2) is compiled with real GCC and loaded through JNI.
- Representative measured results: `datatypes` 4/4, `indy` 2/2, `reflect` 3/3 (100%); `basic` 6/9 (66%); `inner` 7/10 (70%); `j17` 8/17 (47%).
- Enum `values()/valueOf()` synthetic methods are reported as configured methods not found after graph transformation; `INVOKEDYNAMIC` methods are explicitly rejected with reason `contains unsupported instruction: 0xBA`. These are reported, not silently counted.
- All 12 `jnic-v4` fixtures executed successfully with identical stdout to baseline.

## 5. Pump Technology

- All 14 entries are present in `pump-technology-report.txt`.
- Executable transformations observed in the fixture set include DFT (MBA data-flow rewrite), CRC (call-graph decoy edge growth), EOC (exception-jump growth), CGO (CFG/dispatcher metrics), MSC (metadata erasure with keep rules), PGM/SRA/ACF/BDI (deterministic policy and structural fingerprints), and SCE (bounded frame verification).
- SPT/OSC/TSC can remain `PLANNED` for a given fixture when no eligible method exists; this is reported per entry, not hidden.
- All 12 `pump14` fixtures executed successfully with identical stdout to baseline.

## 6. VMP execution-cost microbenchmark

Benchmark: `tools/vmp-eval/run.ps1`, integer loop kernel (`LoopCount=128`, 1,000 warm-up calls × 5 rounds, 5 samples, 3 forks), Windows x86-64, AMD Ryzen 9 7845HX, JDK 21.0.7. Raw CSVs: `dist/NextGen20261220/vmp-benchmark.csv` (ISA v1) and `dist/NextGen20261220/vmp-benchmark-v3.csv` (ISA v3).

| Variant | Median ns/call | p10–p90 | Slowdown vs baseline |
|---|---:|---:|---:|
| Original | 268–271 | 162–354 | 1× |
| VMP ISA v1 | 86,204 | 82,753–89,567 | ~321.7× |
| VMP ISA v3 | 42,853 | 40,473–44,223 | ~158.1× |

The microbenchmark measures one compute-heavy loop and is not an application-wide performance prediction. V3 is faster than the legacy V1 interpreter on this kernel; both impose significant overhead versus plain bytecode.

## 7. Known boundaries and next actions

- VMP `NEW`/`INVOKEDYNAMIC` coverage and whole-program verifier proofs remain bounded.
- JNIC enum synthetic methods and `INVOKEDYNAMIC` remain explicit fallbacks.
- Declarative/invariant-based equivalence is bounded; no claim of arbitrary semantic equivalence or unbreakability is made.
- Recommended next work: add object-allocation lowering for `NEW` in VMP V2/V3, a liftable exception/verification suite, and cross-platform native matrices.