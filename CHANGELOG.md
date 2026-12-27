# 变更日志 / Changelog

格式：Keep a Changelog ｜ 版本：语义化版本

---

## NextGen20261227 — 2026-12-27 Seven independent heterogeneous VMs

### Added
- Java VMP VM-A..VM-G are now seven independent engines (`VmEngineA`..`VmEngineG`) with complete JVM handler dispatch, independent parsers/validators, register banks, error prefixes and nested runtime classes.
- KH2 bundle encoder (`HeteroVmImageEncoder`) with per-architecture container/program magic, version, reversible wire opcode mapping, operand scramble, register layout, AAD domain, engine seed, key/nonce wrapping, AEAD and wire CRC32.
- Cross-VM call seam (`VmLinkRegistry`, `VmLinkBridge`) and `HeteroVmpRuntime.executeLinked` with two-side epoch/token/digest coupling and deadlock-safe separate monitor updates.
- Dynamic schedules now select from seven independently encrypted KH2 engine images; outer envelope state is re-encoded on every call.
- Independent KH2 product packaging excludes legacy `VmpInterpreter`, `VmpInterpreterV2` and `VmpInterpreterV3` runtime classes.
- Comprehensive Chinese README rewrite with project header, badges, showcase, installation, quick start, architecture, roadmap, development, contribution, security, legal and community sections; added SVG logo, UI overview and KH2 architecture visuals.
- Updated `docs/JAVA-VMP-HETERO.md`, `docs/KBOXSHEID-HETERO-VM.md`, version metadata and release branding to `NextGen20261227`.

### Changed
- Heterogeneous Java VMP now always uses V3 translation and KH2 independent dispatch; BrainfuckShield + hetero VMP fails explicitly with `KBoxException`.
- Legacy KH1 V1/V2/V3 runtime tests remain supported for compatibility, while new pipeline protection paths use KH2.
- kboXShield remains the separate PE protection path with its documented native A/stack and B/register backends plus C–G front-end/Meta representations.

### Verification
- `HeteroVmpRuntimeTest`: 3/3 pass.
- `HeteroVmpIntegrationTest`: 5/5 pass (seven engines, wire-format differences, cross-engine A→…→G chain, coupling, tampered image rejection, legacy compatibility).
- `HeteroVmpPipelineIntegrationTest`: 2/2 pass (14/14 methods, no legacy interpreter classes, packaged cross-VM chain, BrainfuckShield conflict rejection).
- `kbox-core` Maven compile (`--release 8`) passes on JDK 17.

---

## NextGen20261220 — 2026-12-27 Java hetero VMP

### Added
- Java VMP heterogeneous architecture planner and runtime shell for A–G frontends/representation layers over the existing V1/V2/V3 canonical backend interpreters.
- Per-build/per-method architecture selection, camouflage role mapping (`business-logic`, `data-processor`, `state-manager`, `scheduler`, `token-codec`, `hybrid-component`, `runtime-helper`), 7-token cross-layer state coupling, and dynamic envelope/schedule mutation with structural validation and bounded backend fallback.
- Java VMP UI controls (browser and Swing), CLI shortcuts (`--vmp-hetero`, `--vmp-arch`, `--vmp-camouflage`, `--vmp-state-coupling`, `--vmp-mutation`), `work/vmp-hetero-report.txt`, and the `vmp.hetero.methods` report metric.
- Documentation: `docs/JAVA-VMP-HETERO.md`; config, CLI, capability-status and README references now distinguish shared interpreters from the opt-in hetero representation layer.

### Boundaries
- A–G are not seven independent complete VM handler engines; each method keeps one fixed V1/V2/V3 backend. Dynamic mutation switches equivalent representations rather than performing cross-backend state migration.
- Java bytecode coverage remains bounded by the existing V1/V2/V3 translators; C/C++ is not supported by this Java VMP path.

### Verification
- `HeteroVmpRuntimeTest`: 3/3; `HeteroVmpIntegrationTest`: 2/2; `HeteroVmpPipelineIntegrationTest`: 1/1 (7/7 end-to-end methods injected, report generated, output equivalent across repeated calls).
- Full-reactor verification requires a host with an executable `gcc` for native JNIC/BF tests; rerun `mvn -pl kbox-core,kbox-cli,kbox-gui -am test` after configuring the toolchain.

## NextGen20261220 — 2026-12-26 kboXShield hetero VM

### Added
- kboXShield heterogeneous VM frontends A–G: stack, register, dataflow DAG scheduling, encoded control-flow dispatcher, token preamble, hybrid transforms and per-VM Meta interpreter.
- Per-build dynamic architecture selection, camouflage roles encoded in header flags bits 8..23, and per-VM Meta images with cross-layer coupling tokens (`reserved[3]`).
- Default runtime integrity bit (`KBOX_DEF_INTEGRITY=0x2000`) via `runtimeIntegrity`, heuristic reverse-difficulty assessment, adaptation summary and `auto|best-effort|strict` compatibility policy.
- kboXShield HTML UI controls and result panel for A–G architecture selection, camouflage, state coupling, integrity, mutation and assessment.

### Fixed
- Java `VmMeta.vmMetaExec` now exposes the decoded handler table at `m5` in the flat arena model, fixing Java-side nested Meta execution/self-test.

### Verification
- `HeteroVmTest`: 5/5 pass (A–G compile/execute, coupling tamper rejection, semantic transforms, dynamic selection, difficulty scoring).
- x64 MinGW O0 C DLL end-to-end: `a,b,g` and `all` builds cover A/B/G and C/D/E/F respectively; host loads protected DLL and all exported calls return expected values with runtime integrity and coupling enabled.

## NextGen20261220 — 2026-12-22 BF runtime incident repair

### Fixed
- Brainfuck boot runtime now injects `ChaCha20Poly1305$PolyState`, `KbnlCodec$Opened` and blob `KboxIndy`, fixing `UnsatisfiedLinkError` caused by missing nested runtime class.
- Non-BF native-crypto and VMP V2/V3 runtime injection paths also include the nested AEAD/stream classes.
- `NativeCompiler` copies sibling `.c`/`.h` files into ASCII-only staging directories, fixing GCC `kbox_reflect_loader.c: No such file or directory` on non-ASCII workspaces.
- VMP V3 constructor matching now rejects terminal instructions inside an unmatched `NEW` window, lifting the `except` fixture to `6/6 (100%)`. The constructor this/super boundary is now proven from a value-model scan of local 0 instead of owner-string matching (`super(new Base())` nested allocations are skipped).
- V3 shell injection now processes `<clinit>` before ordinary methods in the same class, so the clinit shell reset no longer erases earlier `$vmpv3m_*` metadata initialization; covered by `PumpPipelineIntegrationTest#v3ClinitAndOrdinaryMethodCoexistInOneClass`.

### Verification
- Real `Helloworld` maximum BF+VMP+JNIC JAR protected with `helloworld-max.conf` and runs on JDK 17 (`HelloWorld`).
- `tools/effect-eval/run.ps1`: 48/48 PASS; `except` VMP V3 6/6.
- `tools/diff-e2e/run.ps1`: 4/4 PASS.
- Verifier-safe `<init>/<clinit>` shell virtualization added for bounded shapes; static-final writes, exception tables, complex prefixes remain explicit UNSUPPORTED fallbacks.

## NextGen20261220 — 2026-12-22 hardening increment

### Added
- VMP V3 ordinary-method `NEW` + matching `<init>` lowering (`V3Alloc` / `SemanticConstructor`), preserving class-init ordering, nested constructors and final fields.
- VMP V3 `INVOKEDYNAMIC` runtime path and JNIC ISA-4 `INVOKEDYNAMIC` resolver; JNIC `JnicIndy` field-handle descriptor fix and Enum descriptor remapping.
- Pump SARE (`pumpTechnology.evolution.sare`), whole-method CGO graph optimization (`pumpTechnology.cfg.graphOptimize`), and 15-entry advanced preset.
- Minecraft mod annotation/entry metadata retention and regression coverage.
- `tools/compat-matrix/run.ps1` JDK/OS compatibility harness.

### Fixed
- CFG dispatcher no longer injects `NEW` on fail-closed paths and participates for frame-safe VMP targets.
- VMP V3 `NEWARRAY`/`ANEWARRAY` execution restored; `V3Alloc`/`SemanticConstructor` inner runtime classes injected.
- CFG/SARE frame verification and rollback paths verified.

### Verification
- Full Maven test suite: all tests pass (constructor/clinit shell differential + BF regression + parser matrix).
- `tools/effect-eval/run.ps1`: 48/48 PASS (12 fixtures × 4 profiles).
- `tools/diff-e2e/run.ps1`: 4/4 PASS.
- `tools/compat-matrix/run.ps1`: JDK 8/17/21/25 = 4/4 PASS on Windows x86-64.
- Remaining boundaries: Linux/macOS/ARM64/Android native execution BLOCKED/UNSUPPORTED on this host; constructor/class-initializer violations (static-final writes, try/catch, non-straight-line prefix, unsupported frame, unprovable this/super boundary) remain explicit conservative fallbacks with recorded reasons.

## NextGen20261220 — 2026-12-20 (Maven version NextGen20261220)

### Added
- JNIC V4 typed argument/result ABI and strict ISA-4 serialization/frame checks; real GCC/JNI execution test.
- CFG graph dispatcher configuration gate and integration metrics.
- `pumpTechnology.*` enhancement namespace with measured analysis, orchestration and build reports; real OSC synthetic-state, DFT MBA, SCE class-frame verification and pump differential tests.
- HTML/Swing UI refresh: pump matrix, live report panels, async online font (1500 ms timeout) with system fallback.
- Version identity unified to `NextGen20261220`.
- VMP V3 non-constructor `INVOKESPECIAL` support for `super.method()` and `Interface.super.method()`, using a transformed-class-bound `MethodHandles.Lookup.findSpecial`.
- JNIC V4 wide-slot (`long`/`double`) argument slot advance fix and bounded stack-op duplication guards in the native v4 interpreter.
- CFG dispatcher fail-closed path now throws via `ACONST_NULL; ATHROW` instead of injecting `NEW`, preserving V3 translatability after CFG.
- Pump report now separates `declaredFields` from `fieldAccesses`; CRC/TSC/OSC/EOC execution is counted once in `PumpTechnologyEngine`.
- CLI complete configuration coverage: repeatable `--set KEY=VALUE` / `--set=KEY=VALUE` / `--opt` plus shortcuts `--vmp`, `--no-vmp`, `--jnic`, `--no-jnic`, `--pump`, `--no-pump`, `--vmp-isa`, `--jnic-isa`, `--vmp-full`, `--jnic-full`, `--all-max`.
- VMP V3 stale-frame maxStack/maxLocals recomputation before analysis, raising real coverage on transformed methods without changing semantics.
- Reproducible effect-evaluation harness (`tools/effect-eval/run.ps1`): 12 fixtures × 4 profiles = 48/48 PASS.
- Fixed `tools/vmp-eval/run.ps1` process handling and added `-VmpIsa 1|3`; measured V3 median 42,853 ns/call vs V1 86,204 ns/call and original 271 ns/call.

### Verification
- `mvn test`: 28 suites, 126 tests, 0 failures, 0 errors, 0 skipped.
- `mvn -DskipTests package`: full reactor success.
- `tools/diff-e2e/run.ps1`: 4/4 profiles PASS (`vmp-only`, `combo`, `jnic-v4`, `pump`), exact original/protected output equivalence.
- 	ools/effect-eval/run.ps1: 48/48 fixtures/profiles PASS, identical protected/original stdout.

### Boundaries
- Cross-platform/ARM64 native matrices and complete pump framework/dynamic semantics remain bounded or blocked; no unbreakable/commercial-strongest claim is made.

## NextGen20261115 — 2026-11-15 (Maven version 3.0.6)

### 变更

- 发布名称统一为 **KBox Obfuscator NextGen**，并更新 CLI、GUI、构建产物及用户文档中的项目名称。
- 明确记录 VMP 的每方法密钥与映射多样性，以及共享解释器语义表的结构边界。
- 增加可复现的 VMP-only 微基准、原始样本 CSV、映射/加密往返回归测试和受限 arithmetic-loop lifting 证明。
- 更新自定义源码可用许可证与项目主页文案，移除未经验证的商业级、绝对防护和性能宣传。

### 验证

- JDK 17 / Maven `verify` 与 `tools/vmp-eval/run.ps1` 的实际结果见 [VMP 评估报告](docs/reports/VMP-EVALUATION-NextGen20261115.md)。

## 3.0.5 — 2026-10-24

### 修复

- **x86 (PE32) 加壳产物 `LoadLibrary` 返回 1114**
  - `stub_x86.S` 的 `kbox_chacha` 尾字节循环用 `%al` 承载数据字节，覆写了
    `%eax`（buf 指针）的低 8 位，末块明文被写到「地址低字节 = 数据字节」的伪地址，
    并截断 `KERNEL32.dll` / `msvcrt.dll` → 两个 `LoadLibraryA` 失败 → IAT 未绑定。
    改为用 `%cl` 承载。
  - stub 把 `ebx/esi/edi` 当通用寄存器且跳 OEP 前未还原；`ntdll!LdrpCallInitRoutine`
    依赖 `esi` 保存的进入前栈快照，返回时 `mov esp,esi` 破坏栈指针（实测 `esp=2`）。
    入口保存、两处跳 OEP 前恢复。
  - `BlobLayout.X86` 手抄常量在 stub 指令增删后整体漂移（本次 `+32`），配置解密种子
    读错导致 `.Ldead` 静默死循环。同步常量，并在 `build_blobs.py` 增加
    `BlobLayout.java` 一致性构建闸门（失配即构建失败）。
- **x64 C++ 类型匹配 catch 崩溃（`catch(...)` 正常、`catch(int)` AV）**
  - `PeExports` 原先把 `.xdata` 整体复制到新增 `.kbxed` 节。GCC 的 LSDA **内联**在
    `UNWIND_INFO` 之后，type table 条目用 `pcrel`（相对条目自身）编码；副本位移后
    `type_info` 计算值偏出 `.rdata`/`.data`，`catch_type` 成野指针（崩在 libstdc++
    `get_adjusted_ptr` 的 `mov rax,[rbx]`）。改为 `.pdata` 副本的 `UnwindData` 指回
    原 `.xdata` 节的新 VA，不再复制该节。
  - `ShieldPacker.shiftImageInternals` 补齐 `.xdata` 中 `UNWIND_INFO` 的
    `ExceptionHandler RVA` 平移（按 `RUNTIME_FUNCTION` 去重）。缺失时人格例程按旧
    RVA 被调用，落点是平移后 `.text` 的中段乱码。

### 验证

`docs/reports/shield-matrix.md`：x86/x64 各 3 个样本（普通导出、TLS 回调、C++ 异常）
全部 PASS（`checks` 断言 + 退出码 0）。

### 已知限制

- chained unwind（`UNW_FLAG_CHAININFO`）未平移，未标注为支持。
- 延迟导入、序号导出的序号连续性、并发调用、AV 共存未测试。

---

## NextGen1219 (2026-12-19)

### Added
- `VmpLowering`: lowers `TABLESWITCH` / `LOOKUPSWITCH` into compare-and-branch
  chains and 1-2 dimensional `MULTIANEWARRAY` into `NEWARRAY`/`ANEWARRAY` plus a
  row loop, all on the existing VMP ISA. 3+ dimensions are rejected and the
  method keeps its original body.
- `VmpSwitchLoweringTest`: differential tests over real compiled switch and
  multi-array methods (dense, sparse, 2D, 1D component, grid loop, 3D rejection,
  opcode sanity).
- `crypto/Hkdf`: RFC 5869 HKDF-SHA256 (standard extract-then-expand), tested
  against RFC Appendix A.1/A.2/A.3 vectors. The legacy runtime KDF keeps its
  private, non-RFC construction and is documented as such.
- Unified protection report: `report/ProtectionReport`, `report/Capability`,
  `report/CapabilityRegistry`, `report/CapabilityStatus`, written as
  `kbox-work/protection-report.txt` and `.json` for every build.
- `ProtectionPipeline` records analyze / controlFlow / strings / vmp / packaging
  stages and key metrics for that report.
- `JnicOrchestrator` now reports configured vs translated vs failed methods with
  reasons; `ProtectionPipeline` writes `jnic-coverage.txt`.
- `VmpPipelineIntegrationTest`: compiles a real app, protects it through the
  production pipeline, loads the protected jar in an isolated loader and
  compares behavior.
- `JnicCoverageReportTest`, `ProtectionReportTest`.
- `tools/diff-e2e`: dependency-free differential harness (fixture + profiles +
  runner) comparing original vs vmp-only vs combo output.
- `docs/NextGen1219/`: source audit, capability status, technical debt,
  compatibility matrix, upgrade plan, competitor research, technology selection,
  references, implementation status, master/security/performance/compatibility
  reports.

### Fixed
- `VmpCoverageReport.addFailed` no longer appends translation failures to the
  unsupported list; failures get their own section.
- Protection report now covers every announced stage automatically
  (`StageRecorder`): per-stage duration, and an aborted build marks the stage
  that died as FAILED. The native crypto build gets its own stage instead of
  being charged to JNIC's duration.

### Notes
- Heterogeneous VMP 2.0 (independent ISA/engine) remains PLANNED.
- ARM64/Android native targets remain BLOCKED on this host.

## 3.0.6 — 2026-10-25

### 新增

- **AegisVM 定制 JVM 接入 GUI / CLI**（独立模式，不与常规混淆叠加）
  - GUI 开关「AegisVM 定制 JVM」与 CLI `--aeg-protect` / `--aeg-out` / `--aeg-container`
    / `--aeg-seed` / `--aeg-verify`；产出 `<out>.jar` + `<out>.jar.aeg`。
  - 结果摘要与日志给出启动命令：`java -Dkbox.aeg.file=<out>.jar.aeg -jar <out>.jar`。

### 修复

- **Windows 下受保护方法字节码在 Metaspace 中长期明文**
  - 定制 JVM 在 `link_methods()` 之后立即把 ConstMethod 字节体换成密文，只在解释执行
    窗口内解密：方法入口（`generate_normal_entry`）解密，`remove_activation()` 重新加密
    ——正常返回、异常展开、PopFrame、ForceEarlyReturn 共用这一个出口；`count` 记录并发
    与递归层数，归零才重新加密。
  - 密文改为由「链接后的字节码」派生。原实现以容器内方法体为源，实测 `main` / `greet`
    校验失配：JVM 在 `rewrite_class()` 里把成员引用的常量池索引改写为 CP Cache 索引，
    而容器保存的是改写前的字节码。
  - 装载容器时关闭 `RewriteBytecodes`：模板解释器会就地改写字节码（`iload`/`aload` 快路径、
    字符串 `ldc`、字段快路径），会破坏「静态字节体 = 密文」的不变式（实测 `drift`）。
  - 自检：`before_exit()` 输出 `AegisVM check: windows=N ciphertext=N drift=0 open=0`，
    即退出时没有未关闭的窗口、没有字节体偏离密文。`-Dkbox.aeg.debug` 可额外打印入口解密
    后的前 4 字节与漂移详情。

### 验证

`_aegis/smoke.ps1`：样本含 8 个受保护方法（2 个类）。普通 JVM 运行抛 `NullPointerException`；
定制 JVM 输出 `add=3 greet=hi x loop=10` / `unwind=1 boom=25 rec=15 hot=3` / `mt=ok`
（覆盖异常展开、递归、嵌套受保护调用、4 线程 × 2000 次并发），自检
`windows=8 ciphertext=8 drift=0 open=0`。

### 已知限制

- 受保护帧存活期间，其字节体必然是 Metaspace 明文；彻底消除需指令级按需解码解释器，
  而 Windows 无 Zero 移植（本机 WSL 的 `vmcompute` 不可用）。
- 原始 class 文件字节仍在 C 堆常驻（`klassFactory` 需要一次，但解析结束点不可观测），
  进程内存转储仍可恢复字节码。
- 仅支持 x86_64 / LP64（非 LP64 直接 fail-closed）；其它 JVMTI 面（class 文件字节、
  retransform）未审计。

---

## 3.0.4 — 2026-10-23

### 新增

- **kboXShield 独立产品入口**：`--shield-dll/--shield-in`、`--shield-out`、`--shield-report`、
  `--shield-matrix`，与 JAR 保护流水线完全分离（`com.kbox.core.shield.ShieldCli`）。
- **导出表保留校验**：打包前后解析 PE 导出目录，缺失任具名导出即失败（退出码 4）并删除输出。
- **兼容性矩阵工具**：一次跑完目录内 DLL/EXE，生成 `matrix.json` / `matrix.md`，未覆盖项明确列为"未测试"。
- **SED-VX 语义证据扩散（受限首版）**：语义地图 → 关键切片 → 等价实现池 → 构建种子编排 → 逐方法验证，
  配置键 `sedVx` / `sedVxMaxSlices` / `sedVxBudget`，报告 `kbox-work/sedvx-report.json|.md`。
- **kboXShield DLL 导出表重建**：打包后新增明文 `.kbxed` 节重建导出目录，EAT 指向移位后的函数 RVA；
  同时重建 x64 `.pdata` 与 `.xdata` 副本并翻译 RVA。宿主实测 `LoadLibrary` + `GetProcAddress` 通过。
- **kboXShield 默认安全化**：`defFlags` 默认从 `0x3FFFF` 改为 `0`（AV 活动期可加载）；
  需要主动防御时显式 `--shield-def-flags 0x3FFFF`。
- **HTML UI 产品切换**：右上角新增 `kboxObf` / `kboXShield` 切换，kboXShield 页真实接入
  `/api/shield`（架构、defFlags、IR、SROX、种子、CFG/虚拟化开关）并输出实时日志。
- **长期 MBA**：交织表达式常量支持 `long`；新增变量绑定恒等式（`v == ((v^k)+2*(v&k))-k`）。
- **确定性构建随机源**（`DetRandom`）：CF / 常量 / SED-VX 的形态选择改为按
  (buildSeed, pass, class) 派生，构建可复现且不随线程数变化。
- **文档**：`docs/KBOXSHEID.md`、`docs/KBOXSHEID-COMPATIBILITY.md`、
  `docs/KBOXSHEID-DIFFERENTIATION.md`、`docs/KBOXSHEID-BENCHMARK.md`、
  `docs/CAPABILITY-STATUS.md`、`docs/MIGRATION.md`、`SECURITY.md`。

### 修复

- **平坦化块重排导致指令链成环**：重排后遍历死循环（CF 阶段 100% CPU 卡死），改为经
  `InsnList.remove/add` 重挂。
- **TABLESWITCH 键空间用 int 计算溢出**：`min=Integer.MIN_VALUE` 时误走小表分支，
  逐键循环接近 2^32 次（构建挂起），改用 long 并加上限。
- **VMP 分发表常量索引**：`(st1^st2)` 恒等于 twin 的恒等式已移除；改为 32 位 twin 与
  每运行临时流混合、每次执行重建分发表。
- **字符串解密锚点**：新增 `(Ljava/lang/Object;I)` 变体，拆除"单描述符即可枚举全部解密点"的入口。
- **不透明谓词死支可被 DCE**：新增双分支活代码（两支执行等价更新），死边不可再被直接删除。

### 变更

- GUI 恢复为 v2 的单页 HTML 控制台（仅"保护目标 / 混淆选项 / 高级选项 / 执行"），
  所有开关真实接入当前 `ProtectionConfig`；移除独立的 SED-VX 分析页面，
  SED-VX 改为高级选项中的一个等级（0/1/2）。
- README 恢复为 v2.0 版本内容。

### 已知问题

- **C++ 异常展开（SEH）仍不通过**：已重建 `.pdata`/`.xdata`，抛异常时仍报 “has no image-section”；
  x64 具名导出与 TLS 用例已通过（见 `docs/reports/shield-matrix.md` 与兼容性文档）；
- x86 / 延迟导入未实测；序号导出只校验数量；
- 默认 `defFlags` 已改为 `0`（AV 活动期可加载）；如需主动防御请显式开启并自测。
- 客户端密钥仍无产物外因子，不构成"密钥保密"。

---

## 3.0.3 — 2026-10-2x

- 控制流 / 字符串 / 引用 / VMP / native 加固；Java 8–27 支持。

## 3.0.2 / 3.0.1 / 3.0.0 / 2.x

- 历史版本，见 Git 标签。
