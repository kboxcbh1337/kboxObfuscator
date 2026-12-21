# NextGen20261220 — VMP COVERAGE REPORT

Runtime report is generated per build as `kbox-work/vmp-coverage.txt` (configured, injected, unsupported, excluded, errors, ISA v1/v2/v3 counts, method keys).

After adding stale-frame maxStack/maxLocals recomputation in `VmpTranslatorV3`, the 12-fixture effect matrix observed:
- `datatypes` 5/5 (100%), `dynamic` 1/1 (100%), `indy` 2/2 (100%), `reflect` 3/3 (100%), `spi` 1/1 (100%);
- `basic` 6/10 (60%), `inner` 6/10 (60%), `j17` 8/18 (44%), `except` 1/6 (16%), `serial` 0/1 (0%);
- Component integration fixture: `22/23 (95%)`, with `NEW` reported as the explicit unsupported opcode.

Remaining skips are principally `NEW` (no VMP V3 uninitialized-object semantics) and `INVOKEDYNAMIC` (deliberately excluded). Skipped methods retain their original Java body and are recorded; they are not silently miscompiled.