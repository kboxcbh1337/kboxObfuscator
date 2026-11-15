# VMP Evaluation: NextGen20261115

This report records the VMP implementation and measurements for KBox Obfuscator NextGen 3.0.6. It evaluates per-method mapping diversity, shared interpreter structure, a bounded automatic lifting proof, and steady-state execution overhead. It does not compare against a commercial product.

## Findings

| Question | Finding | Evidence boundary |
|---|---|---|
| Do different methods get different VM structures? | They get different per-method keys, encrypted streams, opcode permutations, micro-operation slot permutations, and constant-slot permutations. The unit test compares two distinct methods with the same logical bytecode and verifies distinct mappings plus lossless decoding. | This is per-method data/dispatch-layout diversity. The translator emits a fixed `VmpOp` instruction set and does not generate an independent interpreter implementation or method-specific interpreter control-flow graph. |
| Is there a shared interpreter signature? | Yes. All methods enter `VmpInterpreter.execute`; a shared dispatch loop uses the shared `OP_HANDLER` semantics table. Runtime handler arrays and dispatch indices are permuted per method and re-laid out for each execution. | Static inspection still identifies the common loop, handler semantics, method stub shape, and instruction schema. Per-run table layout is data mutation, not independent interpreter code. |
| Can automatic VM lifting recover semantics? | A test-only proof-of-concept recovers the integer loop in `VmpTestFixture.checksum` and matches the original method for every count from -8 through 2,048, plus `Integer.MIN_VALUE`. | It covers only integer constants, local loads/stores, add/multiply/xor/unsigned shift, increment, loop branches, and integer return. It does not lift the full VMP ISA, arbitrary applications, or original Java source. There is no general-purpose lifter in this release. |
| What is the execution cost? | See the measured values below and the raw CSV. The benchmark compares one arithmetic loop in a plain fixture JAR with the same method virtualized by the release CLI. | A single Windows/JDK/CPU sample and one compute-heavy method cannot predict application-wide impact or compare commercial obfuscators. |

## Implementation Evidence

- `VmpTranslator` translates eligible JVM bytecode into the fixed `VmpOp` schema.
- `VmpMethodInjector.encrypt` generates a random 32-byte key for each method, derives opcode and micro-operation permutations, masks the opcode bytes, encrypts the complete stream with ChaCha20, and wraps the method key with AES-GCM under a per-build master.
- `VmpInterpreter.VmpMethod` unwraps the key and reconstructs its tables. `VmpInterpreter.execute` reaches the same shared dispatch loop and `OP_HANDLER` table for every virtualized method.
- The build seed used for wrapping is packaged with a protected application. The key envelope adds extraction work but is not a secret boundary against a party controlling the artifact and runtime.

## Reproduction

Run from the repository root on Windows with JDK 17 and the release CLI JAR present at `dist/kbox-obfuscator-nextgen-3.0.6.jar`:

```powershell
$env:JAVA_HOME = 'C:\Program Files\Java\jdk-17'
.\tools\vmp-eval\run.ps1
```

The script compiles the fixture for Java 8, makes a runnable JAR, protects only `bench.Kernel.compute(int)` with VMP, verifies the coverage report names that method, then starts five fresh JVM forks per variant. Each fork performs five warm-up rounds of 1,500 calls and records seven batches of 2,000 calls. Each call executes a 128–143 iteration arithmetic loop. The order alternates between original and VMP across forks. It checks aggregate output checksums before writing all per-sample nanoseconds-per-call to `vmp-benchmark-NextGen20261115.csv`.

Timing starts after process startup and warm-up. The VMP configuration disables identifier renaming, strings, control-flow obfuscation, constants, resources, JNIC, class encryption, native VMP, native shell, and the build-time SROX layer. It sets `cc` to a deliberately unavailable compiler name so the optional native-crypto build falls back to Java. This isolates the requested method's Java VMP dispatch path. CPU/OS/JDK details are printed by the script and recorded below.

## Measured Result

| Measurement | Result |
|---|---|
| Environment | AMD Ryzen 9 7845HX with Radeon Graphics; Windows 11 Home, build 26200; Oracle JDK 17.0.12 (64-bit HotSpot). |
| Original median | 92 ns per `Kernel.compute` call (p10–p90: 87–297 ns). |
| VMP median | 90,988 ns per call (p10–p90: 89,929–93,354 ns). |
| Slowdown and overhead | 989.00x slower; 98,800.0% overhead for this measured method/workload. Original and VMP aggregates produced the same checksum. |
| Raw samples | [vmp-benchmark-NextGen20261115.csv](vmp-benchmark-NextGen20261115.csv) |

## Reproduction Checks

`VmpMethodInjectorRegressionTest` checks that two separate methods with identical logical VMP bytecode receive different keys, encrypted streams, opcode permutations, and handler-slot layouts, and that both streams decode to the original virtual instruction bytes. Its restricted lifter then executes the recovered instruction stream and compares behavior with the original fixture over 2,058 inputs.

These results establish the tested implementation properties only. They do not establish resistance to all decompilers, complete semantic unrecoverability, commercial-grade equivalence, or application-wide performance impact.
