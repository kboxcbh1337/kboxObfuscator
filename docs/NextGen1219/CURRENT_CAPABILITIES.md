# NextGen1219 — 当前能力清单（CURRENT_CAPABILITIES）

状态词严格使用：PLANNED / INTERFACE_ONLY / IMPLEMENTED / UNIT_TESTED / INTEGRATION_TESTED / VERIFIED / UNSUPPORTED / BLOCKED。
“IMPLEMENTED”只表示代码存在且能编译；未跑对应测试不得升级状态。

基线：3.0.6（HEAD `c805d66`）。审计证据见 `SOURCE_AUDIT.md`。

---

## 1. JAR / JVM 保护

| 能力 | 状态 | 证据 / 边界 |
|---|---|---|
| 标识符重命名（类/方法/字段/包） | UNIT_TESTED | `NameObfuscator`+映射；无独立 E2E 自动化 |
| 反射 keep 推导 | IMPLEMENTED | `ReflectionScanner`/`AutoKeepDeriver`；依赖启发式 |
| Mixin 适配 | IMPLEMENTED | `MixinConfigParser`；样本级验证 |
| 字符串 AES-256-CTR | UNIT_TESTED | `AesStringEncryptor`；无认证 |
| 滚动 XOR 字符串（旧路径） | IMPLEMENTED | `StringEncryptor` 强度 1 |
| 白盒字符串 | IMPLEMENTED | `WhiteboxStringEncryptor`；非密码学保证 |
| 字符串分散存储 | IMPLEMENTED | `StringScatterer` |
| 控制流平坦化/不透明谓词 | UNIT_TESTED | `ControlFlowObfuscator`、`Flattener` |
| 异常跳转混淆 | IMPLEMENTED | `ExceptionJumpObfuscator` |
| 常量/MBA | IMPLEMENTED | `ConstantObfuscator`、`MbaConstantObfuscator`、`MbaRewriteObfuscator` |
| 类型混淆 | IMPLEMENTED | `TypeConfusionObfuscator`；高风险、默认关 |
| 注解擦除 / 调试信息 | IMPLEMENTED | `AnnotationEraser`、`DebugMetadataEraser` |
| Kotlin `@Metadata` 修复 | IMPLEMENTED | `KotlinMetadataFixer`（kotlinx-metadata 0.9.0） |
| 资源重命名/加密 | IMPLEMENTED | `ResourceNameObfuscator`、`ResourceEncryptor` |
| 类体加密 | IMPLEMENTED | `Packager` + guard loader；与部分框架冲突，默认关 |
| 反射门 | IMPLEMENTED | `ReflectionGateInjector`；默认关 |
| 完整性 SHA-256 | IMPLEMENTED | `IntegrityChecker` |
| 签名绑定 | IMPLEMENTED | `IntegrityChecker` 签名链接 |
| 反调试 | IMPLEMENTED | `AntiDebug`；平台相关 |
| 水印 | IMPLEMENTED | `Watermarker` |

## 2. VMP

| 能力 | 状态 | 证据 / 边界 |
|---|---|---|
| 共享解释器 VMP（Java） | UNIT_TESTED | `VmpInterpreter` + `VmpMethodInjectorRegressionTest`；24 项测试含 VMP |
| 每方法密钥/opcode 置换/流加密 | UNIT_TESTED | 同上 |
| 原生 VMP 解释器 | IMPLEMENTED | `VmpInterpreterNative` + `kbox_vmp_core.c`；需 gcc，未在本轮重建 |
| VMP 覆盖报告 | IMPLEMENTED | `VmpCoverageReport` → `vmp-coverage.txt` |
| switch 降低（TABLESWITCH/LOOKUPSWITCH） | UNIT_TESTED | **NextGen1219 新增** `VmpLowering` + `VmpSwitchLoweringTest` |
| 1–2 维 MULTIANEWARRAY 降低 | UNIT_TESTED | 同上；3 维明确 UNSUPPORTED |
| 独立异构 VM（多 ISA/多执行架构） | PLANNED | 审计确认当前不存在 |
| 全指令矩阵（invokedynamic/WIDE/3+ 维） | UNSUPPORTED | 明确拒绝并回退 |

## 3. JNIC

| 能力 | 状态 | 证据 / 边界 |
|---|---|---|
| Java→C 方法原生化 | IMPLEMENTED | `JnicOrchestrator`+`kbox_jnic_interp_v3.c`；需本机编译器 |
| 失败回退 | IMPLEMENTED | `failOnNativeError=false` |
| Windows x86-64 | IMPLEMENTED | 仅本机工具链可验证 |
| Linux/macOS 构建路径 | IMPLEMENTED | 代码分支存在，未在本轮验证 |
| Android/ARM64 交叉构建 | PLANNED | 无构建矩阵 |
| 多平台真实运行证明 | BLOCKED | 本机只有 Windows 工具链 |

## 4. 加密与密钥

| 能力 | 状态 | 证据 / 边界 |
|---|---|---|
| HKDF-SHA256 派生 | UNIT_TESTED | `HardwareKeyRing`；extract 非 RFC 5869 |
| AES-256-GCM 包裹 | UNIT_TESTED | `aesGcmEncrypt/Decrypt` |
| ChaCha20-Poly1305（RFC 8439） | UNIT_TESTED | 新增 `ChaCha20Poly1305` + `KbnlAeadRegressionTest` |
| KBNL v2 认证容器 | UNIT_TESTED | `KbnlCodec` |
| Ed25519 license | IMPLEMENTED | `LicVerifier`；JDK 15+ |
| 密钥轮换/版本管理 | PLANNED | 无 |
| TPM/硬件绑定 | UNSUPPORTED | 已撤回 |

## 5. kboXShield

| 能力 | 状态 | 证据 / 边界 |
|---|---|---|
| PE32/PE32+ 解析与写回 | IMPLEMENTED | `kbox-shield/src/pe/*`；`PeImage` |
| DLL 导出表重建 | IMPLEMENTED | `PeExports` |
| x64/x86 加壳 | IMPLEMENTED | 历史提交与文档；未在本轮重跑 |
| ARM64 | PLANNED | 无实现 |
| 延迟导入/chained unwind | PLANNED | 文档列为未验证 |

## 6. 工程与测试

| 能力 | 状态 | 证据 |
|---|---|---|
| Maven 构建（5 模块） | VERIFIED | 本轮 `clean install` 成功 |
| 单元测试 | VERIFIED | 本轮 31/31 通过 |
| 端到端差分（allmax） | IMPLEMENTED | `tools/allmax/run-allmax.ps1`；需脚本执行 |
| 可复现构建 | IMPLEMENTED | `DetRandom` + 固定 seed |
| GUI/CLI/Maven 配置传递 | UNIT_TESTED | 编译通过；GUI 未做 UI 自动化 |