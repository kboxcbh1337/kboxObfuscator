# NextGen1219 — 实现与集成状态（IMPLEMENTATION_STATUS）

> 状态词：PLANNED / INTERFACE_ONLY / IMPLEMENTED / UNIT_TESTED / INTEGRATION_TESTED / VERIFIED / UNSUPPORTED / BLOCKED。
> 本表只列本轮（2026-12-18）实际改动与验证；历史能力见 `CURRENT_CAPABILITIES.md`。

## 本轮改动

| 编号 | 改动 | 文件 | 状态 | 验证 |
|---|---|---|---|---|
| NG-1 | VMP 指令矩阵扩展：`TABLESWITCH`/`LOOKUPSWITCH` 降低为 `ILOAD; const; IF_ICMPEQ` 链 + `GOTO default` | `kbox-core/.../vmp/VmpLowering.java`（新增） | UNIT_TESTED | `VmpSwitchLoweringTest.denseSwitch/sparseSwitch`：逐 key 与原始方法比对 |
| NG-2 | `MULTIANEWARRAY` 1–2 维降低为 `NEWARRAY`/`ANEWARRAY` + 行填充循环；3+ 维明确拒绝 | `VmpLowering.java` | UNIT_TESTED | `twoDimensionalAllocation/oneDimensionalComponentAllocation/gridLoop` |
| NG-3 | 翻译入口接入 lowering；拒绝原因写入 `UnsupportedOpcodeException` | `VmpTranslator.java` | UNIT_TESTED | `threeDimensionalAllocationIsReportedUnsupported` |
| NG-4 | 测试断言：降低后的 VMP 流中不存在 0xAA/0xAB，且每个 opcode 长度可解析 | `VmpSwitchLoweringTest.java`（新增） | UNIT_TESTED | `loweredProgramContainsNoSwitchOpcodes` |
| NG-5 | 测试夹具：真实 `switch`、2 维/1 维/3 维数组、网格求和 | `VmpSwitchFixture.java`（新增） | UNIT_TESTED | 编译为 Java 8 字节码 |
| NG-6 | 审计与研究文档 8 份 | `docs/NextGen1219/*.md` | 已交付 | 见文末 |
| NG-7 | JNIC coverage report (configured/translated/failed + reasons) | JnicOrchestrator.java, ProtectionPipeline.java | UNIT_TESTED | JnicCoverageReportTest (3) |
| NG-8 | VMP report: failed no longer counted as unsupported | VmpCoverageReport.java | UNIT_TESTED | e2e report |
| NG-9 | Unified protection report (stage status/time/metrics + capabilities) | report/*.java (4 files) | UNIT_TESTED | ProtectionReportTest (5) |
| NG-10 | Report wired into pipeline (analyze/controlFlow/strings/vmp/packaging) | ProtectionPipeline.java | INTEGRATION_TESTED | e2e artifact |
| NG-11 | End-to-end pipeline integration test (compile/protect/load/invoke/compare) | VmpPipelineIntegrationTest.java | INTEGRATION_TESTED | 40/40 tests pass |
| NG-12 | CLI differential harness tools/diff-e2e | tools/diff-e2e/* | VERIFIED | 2/2 PASS |
| NG-13 | Automatic stage recording: every announced stage gets status + duration; aborted builds mark the failing stage | report/StageRecorder.java (new), KBoxLog.java, ProtectionPipeline.java | UNIT_TESTED | StageRecorderTest (5) + e2e report covers 24 stages |
| NG-15 | Stage count self-check: declared denominator vs announced count | report/StagePlanCheck.java (new), ProtectionPipeline.java | UNIT_TESTED | StagePlanCheckTest (6) + e2e |
| NG-16 | Fixed countStages drift: Byte[] literal encryption not counted | ProtectionPipeline.java | VERIFIED | e2e warnings=0 |
| NG-17 | Crypto Engine: RFC 5869 HKDF-SHA256 | crypto/Hkdf.java (new) | UNIT_TESTED | HkdfTest: RFC A.1/A.2/A.3 vectors byte-exact (7 tests) |
| NG-14 | Native crypto separated from JNIC timing | ProtectionPipeline.java | INTEGRATION_TESTED | e2e: JNIC 2 ms vs crypto 3994 ms |


## 验证命令与结果

```powershell
$env:JAVA_HOME='C:\Program Files\Java\jdk-21'
D:\apache-maven-3.9.6\bin\mvn.cmd -B -ntp -s D:\kboxobf\_build\settings.xml -pl kbox-core test
# Tests run: 58, Failures: 0, Errors: 0, Skipped: 0
```

既有 24 项 + 新增 21 项 = 58 项，全部通过。

## 未完成项（不得宣称）

| 项 | 状态 | 原因 |
|---|---|---|
| 异构 VMP 2.0（独立 ISA/引擎） | PLANNED | 需先做 ISA 版本化 |
| 全程序 CFG/SDG 接入管线 | PLANNED | ISR-X 未接入 |
| 字符串 AEAD 分级 | PLANNED | 容器层 AEAD 已有，字符串层未接 |
| JNIC 跨平台矩阵 | BLOCKED | 本机只有 Windows 工具链 |
| kboXShield ARM64 | PLANNED | 无实现 |
| Protection Evaluation Lab | PLANNED | 仅脚本级 allmax |

## 风险与回退

- NG-1/NG-2 只影响被显式选中 VMP 的方法；失败时 `VmpTranslator.isSupported=false`，管线保留原始方法体并记录 unsupported。
- `VmpLowering.lower` 复制 `MethodNode`，不修改输入；标签节点复用，异常表仍指向原标签。
- 降低后的 `maxLocals` 会扩展 scratch 槽；`maxStack` 保守 +4。
## End-to-end (real CLI)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\diff-e2e\run.ps1
# ORIGINAL: -1,10,11,12,13,-1,|7,8,9,0|30,0|hello
# vmp-only   PASS
# combo      PASS
# DIFF-E2E: pass=2 fail=0
```

Artifacts: `dist/NextGen1219/diff-e2e/diff-report.json`; per-build `kbox-work/protection-report.{txt,json}`, `vmp-coverage.txt`, `jnic-coverage.txt`.

