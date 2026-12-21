# KBox Obfuscator NextGen

KBox Obfuscator NextGen 是面向 JVM 程序的字节码混淆与保护工具，包含标识符重命名、字符串/控制流处理、VMP 虚拟化、JNIC 原生化、命令行、桌面界面及 Maven 插件。各项保护能力可单独配置；保护效果、兼容性和开销取决于输入程序与所选配置。

本项目不声称程序可以被永久隐藏，也不以商业产品对比作为已证明的结论。请先在目标 JDK、操作系统和真实工作负载上验证保护产物。

## 下载与使用

- [NextGen20261220 GitHub Release](https://github.com/kboxcbh1337/kboxObfuscator/releases/tag/NextGen20261220)
- [官方网站](https://kboxcbh1337.github.io/kboxobfuscator-website/)
- [常用配置参考](docs/CONFIG.md)
- [CLI 说明](docs/CLI-USAGE.md)
- [架构说明](docs/ARCHITECTURE.md)
- [NextGen20261220 完整报告](docs/NextGen20261220/MASTER_REPORT.md)
- [历史 VMP 评估报告](docs/reports/VMP-EVALUATION-NextGen20261115.md)
- [VMP 基准原始 CSV](docs/reports/vmp-benchmark-NextGen20261115.csv)

CLI 示例：

```powershell
java -jar kbox-obfuscator-nextgen-NextGen20261220.jar `
  --input app.jar `
  --output app-protected.jar `
  --config protection.conf
```

仅启用 VMP 并指定一个方法的最小配置：

```properties
enableVmp = true
vmpCoverage = full
vmpMethod = com.example.Checks#verify#(Ljava/lang/String;)Z
```

VMP 仅处理翻译器支持的字节码；不支持或注入失败的方法会保留原实现并记录在 coverage 报告中。`vmpCoverage = full` 表示尝试所有可翻译方法，不代表所有方法都一定能虚拟化。

## 构建

源码 Maven 构建在 JDK 17 上验证：

```powershell
$env:JAVA_HOME = 'C:\Program Files\Java\jdk-17'
mvn clean verify
```

Windows 自包含 CLI 包可使用仓库构建脚本：

```powershell
.\build.ps1
```

该脚本将输出 `dist/kbox-obfuscator-nextgen-NextGen20261220.jar`。构建依赖 Maven 本地仓库中的已声明 Java 依赖；它不会把测试样本或工作目录中的临时文件放入源码提交。

## VMP 评估摘要

本版本的 VMP 对每个虚拟化方法生成独立密钥，并据此生成 opcode 映射、微操作 handler 槽位映射和常量槽位映射。对照测试会以同一逻辑程序生成两份密文，验证映射不同且可以还原到相同的虚拟指令流。

解释器实现仍然共享：所有虚拟化方法使用 `VmpInterpreter` 的同一分派循环和同一组 opcode 语义 handler。不同方法获得不同映射，不等同于获得独立的解释器机器码或彼此异构的 VM 控制流结构。

测试中的自动 lifting 样例只覆盖整数算术、局部变量、循环分支和返回值；它能在该子集内恢复与原方法一致的输入/输出行为。当前项目没有通用的自动 lifter，也没有对完整 VMP 指令集或任意应用做 lifting 成功率测试。虚拟化开销以本仓库基准脚本测得的结果为准，适用范围及机器信息见[NextGen20261220 报告](docs/NextGen20261220/MASTER_REPORT.md)、[历史 VMP 评估报告](docs/reports/VMP-EVALUATION-NextGen20261115.md)和原始数据 CSV。

## 项目结构

| 路径 | 内容 |
|---|---|
| `kbox-core/` | 字节码变换、配置、VMP/JNIC、运行时与打包器 |
| `kbox-cli/` | 命令行入口和发布 CLI |
| `kbox-gui/` | 桌面界面及内嵌网页资源 |
| `kbox-maven-plugin/` | Maven 插件 |
| `kbox-agent/` | 独立 Java agent 模块，供对应保护路径使用 |
| `docs/` | 配置、兼容性、架构与实验报告 |
| `tools/vmp-eval/` | VMP benchmark 样本与可复现运行脚本 |

## 许可

本仓库采用 `LICENSE` 中的 KBox-OSS-1.0 自定义源码可用许可，不是 OSI 批准的开源许可证。个人、教育和研究用途依照许可免付费；商业用途需要按许可事先取得商业授权，最低费用为每个商业项目/法律实体 500 美元。署名与水印条件也适用。请阅读完整许可条款。

## Credits

Project: **KBox Obfuscator NextGen**

Co-developers: **kboxcbh1337** and **kboxStudio**

## 联系与安全问题

一般问题请使用 [GitHub Issues](https://github.com/kboxcbh1337/kboxObfuscator/issues)。不要在公开 issue 中附带密钥、客户程序或尚未修复的安全问题；报告安全问题请遵循 [SECURITY.md](SECURITY.md)。
