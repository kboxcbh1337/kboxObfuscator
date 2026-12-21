# NextGen1219 — 兼容性矩阵（COMPATIBILITY_MATRIX）

图例：VERIFIED=本轮实际执行并记录；IMPLEMENTED=代码存在且编译通过但本轮未执行；PLANNED=未实现；BLOCKED=受本机工具链限制。
所有“VERIFIED”均指 2026-12-18 在 Windows 11 + JDK 21（`--release 8` 产物）上的执行结果，不代表其他平台。

## 1. JVM / JDK

| 目标 | 状态 | 证据 / 备注 |
|---|---|---|
| JDK 8 运行受保护产物 | IMPLEMENTED | `--release 8` 编译；审计未跑 JDK 8 端到端 |
| JDK 17 | VERIFIED（编译/测试） | Maven 测试用 JDK 21 编译，测试运行时 JDK 21 |
| JDK 21 | VERIFIED（构建/测试） | 本轮 `clean install` + `test` |
| JDK 25 | IMPLEMENTED | `ClassFileCompat` 支持到 major 71（Java 27），未跑 |
| 其他 JVM 实现（OpenJ9/Graal） | PLANNED | 无证据 |

## 2. 平台

| 平台 | JAR 保护 | JNIC 原生库 | kboXShield |
|---|---|---|---|
| Windows x86-64 | IMPLEMENTED | IMPLEMENTED（本机可构建） | IMPLEMENTED |
| Windows ARM64 | IMPLEMENTED（纯 Java） | PLANNED | PLANNED |
| Linux x86-64 | IMPLEMENTED（纯 Java） | IMPLEMENTED（代码路径，未跑） | PLANNED |
| Linux ARM64 | IMPLEMENTED（纯 Java） | PLANNED | PLANNED |
| macOS x86-64/ARM64 | IMPLEMENTED（纯 Java） | IMPLEMENTED（代码路径，未跑） | PLANNED |
| Android ARM64 | IMPLEMENTED（纯 Java） | PLANNED | UNSUPPORTED |

## 3. 输入格式

| 输入 | 状态 | 备注 |
|---|---|---|
| 普通 JAR | VERIFIED | 既有 testapp + 单测 |
| Spring Boot fat jar | IMPLEMENTED | `DependencyAnalyzer.isSpringBootFatJar`，类加密自动降级 |
| WAR/EAR | PLANNED | 未实现归档检查 |
| 多模块/嵌套依赖 | IMPLEMENTED | `DependencyAnalyzer` 处理嵌套；未系统测试 |
| 模块化（module-info） | PLANNED | 无专门处理 |
| 多版本 JAR（META-INF/versions） | PLANNED | 未验证 |
| Kotlin JVM | IMPLEMENTED | `KotlinMetadataFixer`；无 Kotlin 端到端测试 |
| Minecraft 1.8.9 Forge | IMPLEMENTED | Mixin 适配；样本级 |
| 桌面 GUI 程序 | IMPLEMENTED | 未自动化 |

## 4. 语言特性（受保护后）

| 特性 | 状态 | 证据 |
|---|---|---|
| 算术/循环/递归 | VERIFIED（单测） | `VmpSwitchLoweringTest`、既有测试 |
| switch（dense/sparse） | VERIFIED（单测） | 本轮新增 7 项测试 |
| 多维数组（1–2 维） | VERIFIED（单测） | 同上 |
| 3+ 维数组 | UNSUPPORTED（VMP） | 明确拒绝并回退 |
| 异常处理 | IMPLEMENTED | 解释器有异常表；单测未覆盖全部边界 |
| 泛型/签名 | IMPLEMENTED | `eraseSignatures` 可关 |
| Lambda/Stream | IMPLEMENTED | indy 不进入 VMP/JNIC |
| 多线程 | IMPLEMENTED | VMP 每方法 watchdog；未做并发压力测试 |
| 反射 | IMPLEMENTED | `ReflectionScanner`/`ReflectionGateInjector` |
| JNI | IMPLEMENTED | 与 JNIC 互斥需人工配置 |
| 动态代理 | IMPLEMENTED | `IndyCallSiteRewriter` |
| 序列化 | IMPLEMENTED | `keep`/`serialVersionUID` 需配置 |
| ServiceLoader | IMPLEMENTED | 资源重命名会重写 `META-INF/services` |

## 5. 工具链限制（本机）

| 项 | 状态 | 说明 |
|---|---|---|
| Maven 本地仓库 | BLOCKED（默认路径） | `C:\Users\cbh12\.m2` 联接失效；使用 `_build/settings.xml` |
| MinGW gcc | IMPLEMENTED | 需把 `C:\msys64\mingw64\bin` 加入 PATH |
| MSVC | IMPLEMENTED | 自动探测 |
| Android SDK/NDK | PLANNED | 未安装验证 |
| 交叉编译 | PLANNED | 无 |