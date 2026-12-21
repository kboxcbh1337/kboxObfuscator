# NextGen1219 COMPATIBILITY REPORT

Measured in this round, plus explicit BLOCKED entries.

## Verified this round

| Item | Result | Evidence |
|---|---|---|
| JDK 21 build (release 8 core/cli, 17 gui) | pass | mvn install |
| Windows x86-64 runtime | pass | CLI protect + java -jar |
| Java 8 bytecode fixtures | pass | e2e + integration tests |
| switch (table/lookup) under VMP | pass | VmpSwitchLoweringTest |
| 1-2 dim MULTIANEWARRAY under VMP | pass | VmpSwitchLoweringTest |
| 3+ dim MULTIANEWARRAY under VMP | rejected, falls back | test asserts unsupported |
| Rename + strings + CF + VMP combo | pass | diff-e2e combo |
| VMP-only protection | pass | diff-e2e vmp-only |

## Not verified (do not claim)

| Item | Status |
|---|---|
| Java 8 JVM running protected jars | not run this round |
| Linux / macOS | not run |
| ARM64 (Windows/Linux/macOS/Android) | BLOCKED, no toolchain |
| JNIC native compile end-to-end | not run this round |
| WAR/EAR, module-info, multi-release jars | PLANNED |
| Kotlin end-to-end | PLANNED |
| Minecraft 1.8.9 Forge client | not run this round |

## Known constraints

- Local Maven repository must be passed explicitly: -s _build/settings.xml with D:\kboxobf\_m2repo.
- The differential harness requires a JDK at the configured path.
- VMP lowering caps switch key spans at 1024; larger switches fall back.
