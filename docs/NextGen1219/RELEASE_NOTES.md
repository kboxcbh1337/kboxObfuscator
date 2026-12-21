# NextGen1219 RELEASE NOTES

Release: KBox Obfuscator NextGen1219 (first increment, 2026-12-19)
Base: 3.0.6

## What is new

1. VMP instruction matrix: switches and 1-2 dimensional multi-array allocation
   are now virtualizable via lowering onto the existing ISA.
2. Unified protection report per build (`protection-report.txt` / `.json`),
   with stage status, timings, metrics and a capability table.
3. JNIC coverage report (`jnic-coverage.txt`) separating configured,
   translated and failed methods with reasons.
4. End-to-end integration test and a CLI differential harness.

## Compatibility

- Existing CLI flags, Maven goal and GUI entry are unchanged.
- Existing config keys are unchanged; no new key is required.
- New output files are additive and written under the build work dir.

## Verification

- kbox-core tests: 40/40 pass.
- CLI differential: vmp-only and combo profiles match the original output
  byte-for-byte on the fixture.

## Known limitations

- The VMP is still a shared interpreter; heterogeneous VM 2.0 is planned.
- 3+ dimensional MULTIANEWARRAY is not virtualized (falls back).
- ARM64/Android native targets are blocked on this host.

## Upgrade notes

No migration action is required. If you parse build output, the new report
files are additional; existing logs keep their format.
