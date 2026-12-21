# NextGen1219 — 研究参考（RESEARCH_REFERENCES）

> 仅列公开标准、官方文档与开源项目。未逐条核对在线版本；引用用于技术判断，不构成对产品能力的背书。

## 标准
1. RFC 8439 — ChaCha20 and Poly1305 for IETF Protocols. https://www.rfc-editor.org/rfc/rfc8439
2. RFC 5869 — HMAC-based Extract-and-Expand Key Derivation Function (HKDF). https://www.rfc-editor.org/rfc/rfc5869
3. RFC 8032 — Edwards-Curve Digital Signature Algorithm (Ed25519). https://www.rfc-editor.org/rfc/rfc8032
4. NIST SP 800-38D — Galois/Counter Mode (GCM) and GMAC. https://csrc.nist.gov/publications/detail/sp/800-38d/final
5. JVMS — Java Virtual Machine Specification（指令集、验证器、StackMapTable）.

## 官方文档 / 开源项目
6. ASM — https://asm.ow2.io/ （ClassReader/ClassWriter/CheckClassAdapter）
7. ProGuard — https://www.guardsquare.com/proguard （keep 规则语义）
8. R8 — https://r8.googlesource.com/r8 （Android 字节码优化/收缩）
9. Tigress — https://tigress.wtf/ （C 混淆与虚拟化变换说明）
10. LLVM — https://llvm.org/docs/ （IR、优化、代码生成）
11. GraalVM Native Image — https://www.graalvm.org/latest/reference-manual/native-image/ （封闭世界分析）
12. CFR — https://www.benf.org/other/cfr/
13. FernFlower — https://github.com/fesh0r/fernflower
14. Soot — https://soot-oss.github.io/soot/
15. WALA — https://github.com/wala/WALA
16. JADX — https://github.com/skylot/jadx
17. Kotlin metadata — https://github.com/JetBrains/kotlin （`kotlinx-metadata-jvm`）
18. Minecraft Forge 1.8.9 / Mixin 文档 — 官方 Forge 与 SpongePowered Mixin 仓库

## 商业产品公开资料（仅用于能力边界研究）
19. Zelix KlassMaster — https://www.zelix.com/klassmaster/
20. PreEmptive DashO — https://www.preemptive.com/products/dasho/
21. Allatori — https://allatori.com/
22. yGuard — https://yguard.dev/
23. Stringer — https://github.com/nicarim/stringer （开源）
24. VMProtect — https://vmpsoft.com/
25. Themida — https://www.oreans.com/Themida.php

## 项目内证据
26. `docs/reports/VMP-EVALUATION-NextGen20261115.md`（本仓库 VMP 实测）
27. `docs/reports/vmp-benchmark-NextGen20261115.csv`（原始样本）
28. `isr-x/docs/PROJECT-AUDIT.md`（ISR-X 阶段审计）
29. `docs/CAPABILITY-STATUS.md`（3.0.5 能力状态）