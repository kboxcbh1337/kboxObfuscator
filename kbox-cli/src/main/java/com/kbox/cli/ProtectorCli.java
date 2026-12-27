package com.kbox.cli;

import com.kbox.core.ProtectionPipeline;
import com.kbox.core.config.ConfigLoader;
import com.kbox.core.config.ProtectionConfig;
import com.kbox.core.controlflow.ControlFlowObfuscator;
import com.kbox.core.log.KBoxLog;

import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * Command-line entry point. Usage:
 * <pre>
 *   java -jar kbox-protector.jar --input app.jar --output protected/app.jar
 *                                [--config kbox.conf] [--gui] [--verbose]
 * </pre>
 *
 * Flags:
 * <ul>
 *   <li>{@code --input PATH} — input jar (plain or Spring Boot fat jar)</li>
 *   <li>{@code --output PATH} — output jar path</li>
 *   <li>{@code --config PATH} — protection config file (optional; defaults applied)</li>
 *   <li>{@code --gui}        — launch the KBox desktop UI (Swing) instead of running headless</li>
 *   <li>{@code --verbose}    — enable DEBUG logging (full progress + stack traces)</li>
 *   <li>{@code --debug-cf}   — per-file control-flow debug to stdout (always visible)</li>
 * </ul>
 *
 * <p>When run without {@code --gui}, a CLI progress bar is printed to stderr
 * showing the current stage and percentage. The detailed log goes to stdout.
 */
public final class ProtectorCli {

    public static void main(String[] args) {
        // Java 8..27 startup compatibility line + advisory (never aborts).
        com.kbox.core.compat.JavaRuntime.logStartup("KBox Obfuscator NextGen20261227");
        // 双击 / 无参数启动：默认打开桌面界面（命令行带参数才是指令操控）。
        if (args.length == 0) {
            launchGui(null, null, null, false);
            return;
        }
        // AegisVM 定制 JVM 保护（独立模式，与常规混淆互斥）。
        if (hasAegFlag(args)) {
            System.exit(runAeg(args));
            return;
        }
        // kboXShield 独立产品入口（导入/导出契约 + 导出表校验 + 矩阵测试）。
        // 与 JAR 保护流水线完全分离：只做 PE 输入 -> PE 输出。
        if (hasShieldFlag(args)) {
            System.exit(com.kbox.core.shield.ShieldCli.run(args));
            return;
        }
        // kboXShield 独立功能线（PE 加壳）：--shield <in.exe> <out.exe>
        if ("--shield".equals(args[0])) {
            String[] rest = new String[args.length - 1];
            System.arraycopy(args, 1, rest, 0, rest.length);
            int rc = com.kbox.core.shield.ShieldPacker.run(rest);
            if (rc != 0) {
                System.exit(rc);
            }
            return;
        }
        String in = null, out = null, cfgPath = null;
        String mappingPath = null;
        String mcPreset = null;
        boolean autoMc = false;
        boolean gui = false, verbose = false, debugCf = false;
        boolean guiHtml = false;
        int guiPort = 8712;
        int sedVxLevel = 0;
        java.util.List<String> includePatterns = new java.util.ArrayList<>();
        java.util.List<String> excludePatterns = new java.util.ArrayList<>();
        String scope = null;
        // ProGuard-style flags collected here, applied to cfg after loading.
        java.util.List<String> keepSpecs = new java.util.ArrayList<>();
        java.util.List<String> keepMemberSpecs = new java.util.ArrayList<>();
        java.util.List<String> keepAttrs = new java.util.ArrayList<>();
        java.util.List<String> libraryPrefixes = new java.util.ArrayList<>();
        java.util.List<String> userPrefixes = new java.util.ArrayList<>();
        boolean dontWarn = false, dontNote = false;
        boolean dontObfuscate = false, dontOptimize = false;
        Boolean useDefaultLibPrefixes = null;
        Boolean shieldNativeOutput = null; // --shield-native-output <true|false>
        // PL-09: null = the CLI flag was not given, so a value coming from the
        // config file must survive. Unconditionally overwriting it with a
        // hardcoded default silently disabled `neverFail=false` CI gating.
        Boolean neverFail = null;
        // KRYPTON-X 7.0（--kx*）：null = 未给出，保留配置文件中的取值。
        Boolean kxEnabled = null;
        String kxMode = null;
        Boolean kxStrict = null;
        boolean kxNoGrain = false, kxNoAuthz = false, kxNoLeakage = false;
        String logFile = null;    // optional UTF-8 log tap (fixes console mojibake)
        String mainClass = null;  // --main-class: explicit application entry point
        java.util.List<String> setOverrides = new java.util.ArrayList<>();
        java.util.List<String> optOverrides = new java.util.ArrayList<>();
        String vmpIsaOverride = null, jnicIsaOverride = null;
        String vmpArchOverride = null;
        Boolean vmpHeteroOverride = null;
        Integer vmpCamouflageOverride = null, vmpStateCouplingOverride = null;
        Boolean vmpMutationOverride = null;
        Boolean enableVmpOverride = null, enableJnicOverride = null;
        Boolean pumpOverride = null, vmpFullOverride = null, jnicFullOverride = null, allMaxOverride = null;
        // 常规混淆后置 AEG（Agent 路线）：让"混淆输出"直接带上运行期引导。
        boolean aegAfter = false;
        boolean aegNoLauncher = false, aegNoScripts = false, aegNoAgent = false, aegJvmTrim = false;
        String aegBundleJvm = null, aegAgentJar = null;
        java.util.List<String> aegIncludePrefixes = new java.util.ArrayList<>();
        long aegSeed = 0L;
        for (int i = 0; i < args.length; i++) {
            String raw = args[i];
            if (raw.startsWith("--set=") || raw.startsWith("--opt=")) {
                boolean strictSet = raw.startsWith("--set=");
                String setting = raw.substring(raw.indexOf('=') + 1);
                int eq = setting.indexOf('=');
                if (eq <= 0 || eq == setting.length() - 1) {
                    System.err.println("Invalid " + (strictSet ? "--set" : "--opt") + " value: "
                            + setting + " (expected key=value)");
                    System.exit(2);
                }
                if (strictSet) setOverrides.add(setting);
                else optOverrides.add(setting);
                continue;
            }
            switch (args[i]) {
                case "--input": case "-i": in = next(args, i++); break;
                case "--output": case "-o": out = next(args, i++); break;
                case "--config": case "-c": cfgPath = next(args, i++); break;
                case "--mapping": case "-mapping": mappingPath = next(args, i++); break;
                case "--gui": gui = true; break;
                case "--gui-html": case "--guiHtml": guiHtml = true; break;
                case "--port": guiPort = Integer.parseInt(next(args, i++).trim()); break;
                case "--sedvx": sedVxLevel = 1; break;
                case "--sedvx-level": sedVxLevel = Integer.parseInt(next(args, i++).trim()); break;
                case "--verbose": case "-v": verbose = true; break;
                case "--debug-cf": debugCf = true; break;
                case "--mc-preset": mcPreset = next(args, i++); break;
                case "--auto-mc": autoMc = true; break;
                case "--include": includePatterns.add(next(args, i++)); break;
                case "--exclude": excludePatterns.add(next(args, i++)); break;
                case "--scope": scope = next(args, i++); break;
                case "--shield-native-output": case "--shieldNativeOutput":
                    shieldNativeOutput = bool(next(args, i++)); break;
                case "--log": case "--log-file": logFile = next(args, i++); break;
                // ---- 常规混淆后置 AEG（Java 8–27 通用 Agent 路线） ----
                case "--aeg": aegAfter = true; break;
                case "--aeg-agent": aegAgentJar = next(args, i++); break;
                case "--aeg-no-agent": aegNoAgent = true; break;
                case "--aeg-no-launcher": aegNoLauncher = true; break;
                case "--aeg-no-scripts": aegNoScripts = true; break;
                case "--aeg-bundle-jvm": aegBundleJvm = next(args, i++); break;
                case "--aeg-jvm-trim": aegJvmTrim = true; break;
                case "--aeg-seed": aegSeed = Long.parseLong(next(args, i++).trim()); break;
                case "--aeg-include-prefix": aegIncludePrefixes.add(next(args, i++)); break;
                // Explicit entry point for inputs without a manifest Main-Class
                // (`java -cp out.jar <class>` launches).
                case "--main-class": case "--mainClass": mainClass = next(args, i++); break;
                // ---- KRYPTON-X 7.0（默认关闭，逐项可配置） ----
                case "--kx": kxEnabled = true; break;
                case "--kx-mode": kxMode = next(args, i++); break;
                case "--kx-strict": kxStrict = bool(next(args, i++)); break;
                case "--kx-no-grain": kxNoGrain = true; break;
                case "--kx-no-authz": kxNoAuthz = true; break;
                case "--kx-no-leakage": kxNoLeakage = true; break;
                // ---- ProGuard-style adaptive flags ----
                case "-keep": case "--keep":
                    keepSpecs.add(next(args, i++)); break;
                case "-keepclassmembers": case "--keepclassmembers":
                    keepMemberSpecs.add(next(args, i++)); break;
                case "-keepattributes": case "--keepattributes":
                    keepAttrs.add(next(args, i++)); break;
                case "-libraryjars": case "--libraryjars":
                    // Comma-separated list of library package prefixes to add.
                    libraryPrefixes.add(next(args, i++)); break;
                case "-userprefix": case "--userprefix":
                    // Comma-separated list of user-code prefixes (overrides library).
                    userPrefixes.add(next(args, i++)); break;
                case "-dontwarn": case "--dontwarn":
                    dontWarn = true; break;
                case "-dontnote": case "--dontnote":
                    dontNote = true; break;
                case "-dontobfuscate": case "--dontobfuscate":
                    dontObfuscate = true; break;
                case "-dontoptimize": case "--dontoptimize":
                    dontOptimize = true; break;
                case "-dontskipnonpubliclibraryclasses": case "--dontskipnonpubliclibraryclasses":
                    // No-op in KBox: we never skip library classes by default.
                    // The flag is accepted for ProGuard config compatibility.
                    break;
                case "-neverfail": case "--neverfail":
                    neverFail = bool(next(args, i++)); break;
                case "-useDefaultLibraryPrefixes": case "--useDefaultLibraryPrefixes":
                    useDefaultLibPrefixes = bool(next(args, i++)); break;
                case "--set": case "--opt": {
                    String flag = args[i];
                    String setting = next(args, i++);
                    int eq = setting.indexOf('=');
                    if (eq <= 0 || eq == setting.length() - 1) {
                        System.err.println("Invalid " + flag + " value: " + setting + " (expected key=value)");
                        System.exit(2);
                    }
                    if ("--set".equals(flag)) setOverrides.add(setting);
                    else optOverrides.add(setting);
                    break;
                }
                case "--vmp-isa": vmpIsaOverride = next(args, i++); break;
                case "--jnic-isa": jnicIsaOverride = next(args, i++); break;
                case "--vmp": enableVmpOverride = true; break;
                case "--no-vmp": enableVmpOverride = false; break;
                case "--vmp-hetero": vmpHeteroOverride = true; break;
                case "--no-vmp-hetero": vmpHeteroOverride = false; break;
                case "--vmp-arch": vmpArchOverride = next(args, i++); break;
                case "--vmp-camouflage": vmpCamouflageOverride = Integer.parseInt(next(args, i++).trim()); break;
                case "--vmp-state-coupling": vmpStateCouplingOverride = Integer.parseInt(next(args, i++).trim()); break;
                case "--vmp-mutation": vmpMutationOverride = true; break;
                case "--vmp-no-mutation": case "--no-vmp-mutation": vmpMutationOverride = false; break;
                case "--jnic": enableJnicOverride = true; break;
                case "--no-jnic": enableJnicOverride = false; break;
                case "--pump": pumpOverride = true; break;
                case "--no-pump": pumpOverride = false; break;
                case "--vmp-full": vmpFullOverride = true; break;
                case "--jnic-full": jnicFullOverride = true; break;
                case "--all-max": allMaxOverride = true; break;
                case "--list-presets": listPresets(); return;
                case "--retrace": case "-retrace": {
                    // 条目 29：ProGuard 兼容堆栈还原。
                    String mapPath = next(args, i++);
                    String stackPath = i + 1 < args.length && !args[i + 1].startsWith("-")
                            ? next(args, i++) : null;
                    try {
                        com.kbox.core.name.Rettracer.run(java.nio.file.Paths.get(mapPath),
                                stackPath == null ? null : java.nio.file.Paths.get(stackPath));
                    } catch (Exception e) {
                        System.err.println("retrace failed: " + e.getMessage());
                        System.exit(1);
                    }
                    return;
                }
                case "--version": case "-V":
                    System.out.println("KBox Obfuscator NextGen20261227");
                    return;
                case "--help": case "-h": printHelp(); return;
                default:
                    System.err.println("Unknown argument: " + args[i]);
                    printHelp();
                    System.exit(2);
            }
        }
        // Enable control-flow per-file debug output to stdout (works in both GUI and CLI mode).
        ControlFlowObfuscator.setVerboseCf(debugCf);

        if (guiHtml) {
            // --gui-html is an alias for the HTML UI (single obfuscation console).
            launchGui(in, out, cfgPath, verbose);
            return;
        }
        if (gui) {
            // Launch GUI directly (kbox-gui is now a dependency of kbox-cli).
            launchGui(in, out, cfgPath, verbose);
            return;
        }
        if (in == null || out == null) {
            printHelp();
            System.exit(2);
            return;
        }
        if (verbose) KBoxLog.setLevel(KBoxLog.LEVEL_DEBUG);
        // UTF-8 file tap: decouples the log correctness from the console's
        // code page. Without this, Chinese/multibyte logs render as mojibake
        // in Windows PowerShell (which decodes UTF-8 as the local GBK codepage).
        if (logFile != null && !logFile.isEmpty()) {
            KBoxLog.setFile(java.nio.file.Paths.get(logFile));
        }

        // Install CLI progress bar listener.
        if (!verbose) {
            KBoxLog.setListener(new KBoxLog.ProgressListener() {
                private int lastPercent = -1;
                @Override public void onStage(int stage, int total, String name) {
                    System.err.print("\r\033[K[Stage " + stage + "/" + total + "] " + name + "...");
                    System.err.flush();
                    lastPercent = -1;
                }
                @Override public void onProgress(int percent, String detail) {
                    if (percent != lastPercent) {
                        System.err.print("\r\033[K  [" + percent + "%] " + detail);
                        System.err.flush();
                        lastPercent = percent;
                    }
                }
                @Override public void onComplete(String summary) {
                    System.err.println("\r\033[K" + summary);
                    System.err.flush();
                }
            });
        }

        try {
            ProtectionConfig cfg = ConfigLoader.load(cfgPath == null ? null : Paths.get(cfgPath));
            // --mapping overrides any mappingFile from the config file.
            if (mappingPath != null) cfg.setMappingFile(mappingPath);
            // --shield-native-output overrides the config key of the same name.
            if (shieldNativeOutput != null) cfg.setShieldNativeOutput(shieldNativeOutput);
            // --main-class overrides the manifest entry point.
            if (mainClass != null) cfg.setMainClass(mainClass);
            // Apply Minecraft mod preset if requested.
            if (mcPreset != null) {
                applyMcPreset(cfg, mcPreset);
            }
            // Enable auto-adaptation of Minecraft mods (loader detection from
            // the jar metadata). Explicit opt-in via --auto-mc.
            if (autoMc) {
                cfg.setAutoAdaptMinecraft(true);
            }
            // Apply fine-grained file selection flags.
            if (scope != null) {
                // PL-11: explicit validation -> exit 2 (usage error) so CI can
                // distinguish a bad argument from a protection failure (exit 1);
                // Locale.ROOT so Turkish locales don't break ASCII enum names.
                try {
                    cfg.setObfuscationScope(ProtectionConfig.ObfuscationScope
                            .valueOf(scope.toUpperCase(java.util.Locale.ROOT)));
                } catch (IllegalArgumentException bad) {
                    System.err.println("Invalid --scope value: " + scope
                            + " (expected ALL, SELECTIVE or EXCLUDE)");
                    System.exit(2);
                }
            }
            for (String p : includePatterns) cfg.getIncludePatterns().add(p);
            for (String p : excludePatterns) cfg.getExcludePatterns().add(p);

            // ---- Apply ProGuard-style adaptive flags ----
            // -keep: class specification (with {} members / extends / access
            // modifiers) goes through the KeepSpecs engine; a plain package
            // prefix still maps to keepPrefixes (backward compatible).
            for (String spec : keepSpecs) {
                if (spec.contains("{") || spec.contains("extends") || spec.contains("implements")
                        || spec.startsWith("class") || spec.startsWith("interface")
                        || spec.startsWith("enum") || spec.startsWith("@")
                        || spec.contains(" public ") || spec.startsWith("public ")
                        || spec.contains(" private ") || spec.contains(" protected ")) {
                    cfg.getKeepClassSpecifications().add("keep " + spec);
                } else {
                    cfg.getKeepPrefixes().add(spec.replace('/', '.'));
                }
            }
            // -keepclassmembers: class-spec form -> KeepSpecs; "owner#name#desc"
            // form -> keepMembers (legacy).
            for (String spec : keepMemberSpecs) {
                if (spec.contains("{") || spec.startsWith("class") || spec.startsWith("*")
                        || spec.contains("extends") || spec.contains("implements")) {
                    cfg.getKeepClassSpecifications().add("keepclassmembers " + spec);
                } else {
                    cfg.getKeepMembers().add(spec);
                }
            }
            // -keepattributes: comma-separated attribute names.
            for (String a : keepAttrs) {
                for (String part : a.split(",")) {
                    String t = part.trim();
                    if (!t.isEmpty()) cfg.getKeepAttributes().add(t);
                }
            }
            // -libraryjars: add library package prefixes (slashed form).
            for (String p : libraryPrefixes) {
                for (String part : p.split(",")) cfg.getLibraryClassifier().addLibraryPrefix(part.trim());
            }
            // -userprefix: user-code prefixes that override library classification.
            for (String p : userPrefixes) {
                for (String part : p.split(",")) cfg.getLibraryClassifier().addUserPrefix(part.trim());
            }
            if (useDefaultLibPrefixes != null) {
                cfg.getLibraryClassifier().setUseDefaultPrefixes(useDefaultLibPrefixes);
                if (!useDefaultLibPrefixes) cfg.getLibraryClassifier().clearDefaults();
            }
            if (neverFail != null) cfg.setNeverFail(neverFail);
            // ---- KRYPTON-X 7.0 命令行开关（覆盖配置文件同名键） ----
            if (kxEnabled != null) cfg.setKryptonXEnabled(kxEnabled);
            if (kxMode != null) cfg.setKryptonXMode(parseKxMode(kxMode));
            if (kxStrict != null) cfg.setKryptonXCompatibilityStrict(kxStrict);
            if (kxNoGrain) cfg.setKryptonXGrain(false);
            if (kxNoAuthz) cfg.setKryptonXAuthorization(false);
            if (kxNoLeakage) cfg.setKryptonXLeakage(false);
            if (sedVxLevel > 0) cfg.setSedVx(sedVxLevel);
            if (dontWarn) cfg.setSuppressWarnings(true);
            if (dontNote) cfg.setQuiet(true);
            if (dontObfuscate) cfg.setRenameIdentifiers(false);
            if (dontOptimize) {
                // In KBox "optimization" maps to control-flow obfuscation.
                cfg.setObfuscateControlFlow(false);
            }
            // NextGen20261227: complete CLI configuration coverage.
            // Order: config file -> explicit CLI shortcuts -> --set/--opt.
            // All paths share ConfigLoader.applySetting with config files.
            if (allMaxOverride != null) ConfigLoader.applySetting(cfg, "allMax", "true", true);
            if (vmpHeteroOverride != null) ConfigLoader.applySetting(cfg, "vmpHetero", vmpHeteroOverride.toString(), true);
            if (vmpArchOverride != null) ConfigLoader.applySetting(cfg, "vmpArchitectures", vmpArchOverride, true);
            if (vmpCamouflageOverride != null) ConfigLoader.applySetting(cfg, "vmpCamouflage", vmpCamouflageOverride.toString(), true);
            if (vmpStateCouplingOverride != null) ConfigLoader.applySetting(cfg, "vmpStateCoupling", vmpStateCouplingOverride.toString(), true);
            if (vmpMutationOverride != null) ConfigLoader.applySetting(cfg, "vmpDynamicMutation", vmpMutationOverride.toString(), true);
            if (vmpIsaOverride != null) ConfigLoader.applySetting(cfg, "vmpIsa", vmpIsaOverride, true);
            if (jnicIsaOverride != null) ConfigLoader.applySetting(cfg, "jnicIsa", jnicIsaOverride, true);
            if (enableVmpOverride != null) ConfigLoader.applySetting(cfg, "enableVmp", enableVmpOverride.toString(), true);
            if (enableJnicOverride != null) ConfigLoader.applySetting(cfg, "enableJnic", enableJnicOverride.toString(), true);
            if (pumpOverride != null) ConfigLoader.applySetting(cfg, "pumpTechnology.enabled", pumpOverride.toString(), true);
            if (vmpFullOverride != null) ConfigLoader.applySetting(cfg, "vmpCoverage", "full", true);
            if (jnicFullOverride != null) ConfigLoader.applySetting(cfg, "nativeCoverage", "full", true);
            for (String setting : optOverrides) {
                int eq = setting.indexOf('=');
                ConfigLoader.applySetting(cfg, setting.substring(0, eq), setting.substring(eq + 1), false);
            }
            for (String setting : setOverrides) {
                int eq = setting.indexOf('=');
                ConfigLoader.applySetting(cfg, setting.substring(0, eq), setting.substring(eq + 1), true);
            }

            Path workDir = Paths.get(out).getParent() == null
                    ? Paths.get(".")
                    : Paths.get(out).getParent().resolve("kbox-work");
            new ProtectionPipeline(Paths.get(in), Paths.get(out), cfg, workDir).run();
            if (aegAfter) {
                com.kbox.core.aeg.AegProtector.Options ao =
                        new com.kbox.core.aeg.AegProtector.Options();
                ao.launcher = !aegNoLauncher;
                ao.scripts = !aegNoScripts;
                ao.embedAgent = !aegNoAgent;
                ao.jvmTrim = aegJvmTrim;
                if (aegBundleJvm != null) {
                    ao.bundleJvm = Paths.get(aegBundleJvm);
                }
                if (aegAgentJar != null) {
                    ao.agentJar = Paths.get(aegAgentJar);
                }
                ao.includePrefixes.addAll(aegIncludePrefixes);
                runAegPostPass(Paths.get(out),
                        aegSeed != 0L ? aegSeed : System.currentTimeMillis(), ao);
            }
        } catch (OutOfMemoryError oom) {
            // An Error, not an Exception: before this catch the JVM died with a
            // bare OOM stack trace in the middle of packaging, and the half
            // written jar stayed under the final name looking like a good build.
            KBoxLog.error("cli", "Protection ran out of memory — raise -Xmx "
                    + "(this input needs roughly 7.3 GB live under allMax); "
                    + "the partial output is discarded", oom);
            System.exit(3);
        } catch (Throwable t) {
            KBoxLog.error("cli", "Protection failed", t);
            System.exit(1);
        }
    }

    /** True when any standalone kboXShield flag is present. */
    private static boolean hasShieldFlag(String[] args) {
        for (String a : args) {
            if ("--shield-dll".equals(a) || "--shield-in".equals(a)
                    || "--shield-matrix".equals(a)) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasAegFlag(String[] args) {
        for (String a : args) {
            if ("--aeg-protect".equals(a) || "--aeg-verify".equals(a)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Aegis 保护的命令行入口（通用 Agent 路线，一套产物覆盖 Java 8–27）。
     *
     * <pre>
     *   --aeg-protect &lt;in.jar&gt;     输入 jar
     *   --aeg-out     &lt;out.jar&gt;    存根 jar（默认 &lt;in&gt;.aeg 放同目录）
     *   --aeg-container &lt;x.aeg&gt;    容器输出路径（同时内嵌进输出 jar）
     *   --aeg-seed    &lt;n&gt;          固定构建种子（默认取当前时间）
     *   --aeg-agent   &lt;agent.jar&gt;  使用外部 Agent jar（默认取混淆器自身）
     *   --aeg-no-agent             不内嵌 Agent（只输出存根 + 容器）
     *   --aeg-no-launcher          不替换 Main-Class（仅用 -javaagent 启动）
     *   --aeg-no-scripts           不生成 .bat/.sh
     *   --aeg-bundle-jvm &lt;dir&gt;     附带一份 JRE/JDK 到 &lt;out&gt;-jvm
     *   --aeg-jvm-trim             附带 JVM 时精简（去掉 jmods/include/demo/man/src.zip）
     *   --aeg-verify  &lt;x.aeg&gt;      只校验容器（解出每条记录并核对认证）
     * </pre>
     */
    private static int runAeg(String[] args) {
        String in = null, out = null, aeg = null;
        boolean verify = false;
        long seed = 0L;
        com.kbox.core.aeg.AegProtector.Options opt = new com.kbox.core.aeg.AegProtector.Options();
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            if ("--aeg-protect".equals(a) && i + 1 < args.length) {
                in = args[++i];
            } else if ("--aeg-out".equals(a) && i + 1 < args.length) {
                out = args[++i];
            } else if ("--aeg-container".equals(a) && i + 1 < args.length) {
                aeg = args[++i];
            } else if ("--aeg-verify".equals(a) && i + 1 < args.length) {
                verify = true;
                aeg = args[++i];
            } else if ("--aeg-seed".equals(a) && i + 1 < args.length) {
                try {
                    seed = Long.parseLong(args[++i]);
                } catch (NumberFormatException ignore) {
                }
            } else if ("--aeg-agent".equals(a) && i + 1 < args.length) {
                opt.agentJar = java.nio.file.Paths.get(args[++i]);
            } else if ("--aeg-no-agent".equals(a)) {
                opt.embedAgent = false;
            } else if ("--aeg-no-launcher".equals(a)) {
                opt.launcher = false;
            } else if ("--aeg-no-scripts".equals(a)) {
                opt.scripts = false;
            } else if ("--aeg-bundle-jvm".equals(a) && i + 1 < args.length) {
                opt.bundleJvm = java.nio.file.Paths.get(args[++i]);
            } else if ("--aeg-jvm-trim".equals(a)) {
                opt.jvmTrim = true;
            } else if ("--aeg-include-prefix".equals(a) && i + 1 < args.length) {
                opt.includePrefixes.add(args[++i]);
            }
        }
        try {
            if (verify) {
                if (aeg == null) {
                    System.err.println("用法: --aeg-verify <file.aeg>");
                    return 2;
                }
                for (String s : com.kbox.core.aeg.AegProtector.verify(java.nio.file.Paths.get(aeg))) {
                    System.out.println("  " + s);
                }
                return 0;
            }
            if (in == null || out == null) {
                System.err.println("用法: --aeg-protect <in.jar> --aeg-out <out.jar> "
                        + "[--aeg-container <out.aeg>] [--aeg-seed <n>] "
                        + "[--aeg-agent <agent.jar>] [--aeg-no-agent] [--aeg-no-launcher] "
                        + "[--aeg-no-scripts] [--aeg-bundle-jvm <dir>] [--aeg-jvm-trim]");
                return 2;
            }
            java.nio.file.Path inp = java.nio.file.Paths.get(in);
            java.nio.file.Path outp = java.nio.file.Paths.get(out);
            java.nio.file.Path aegp = java.nio.file.Paths.get(aeg == null ? out + ".aeg" : aeg);
            java.util.zip.ZipFile zf = new java.util.zip.ZipFile(inp.toFile());
            com.kbox.core.aeg.AegPolicy policy;
            try {
                policy = com.kbox.core.aeg.AegPolicy.forJar(zf);
            } finally {
                zf.close();
            }
            long s = seed != 0L ? seed : System.currentTimeMillis();
            com.kbox.core.aeg.AegProtector.Report r =
                    com.kbox.core.aeg.AegProtector.protect(inp, outp, aegp, policy, s, opt);
            System.out.println("aeg: classes=" + r.classesSeen + " shielded=" + r.classesShielded
                    + " methods=" + r.methodsProtected + " plain=" + r.totalPlainBytes
                    + " mc=" + r.mcDetected + " buildId=" + r.buildId);
            System.out.println("aeg: container -> " + aegp);
            System.out.println("aeg: output -> " + outp
                    + " agent=" + r.agentEmbedded + "(" + r.agentClassCount + " classes)"
                    + " launcher=" + r.launcherUsed
                    + " scripts=" + r.scriptsWritten
                    + (r.jvmBundle.isEmpty() ? "" : " jvm=" + r.jvmBundle));
            if (!r.agentEmbedded) {
                System.out.println("aeg: 未内嵌 Agent：仅适合 AegisVM 定制 JVM 读取容器，"
                        + "普通 java 启动会因存根抛 NPE");
                System.out.println("aeg: run:  <AegisVM>/bin/java -Dkbox.aeg.file=" + aegp
                        + " -jar " + outp);
            } else if (r.launcherUsed) {
                System.out.println("aeg: run:  java -jar " + outp);
                System.out.println("aeg: or:   java -javaagent:" + outp + " -jar " + outp);
            } else {
                System.out.println("aeg: run:  java -javaagent:" + outp + " -jar " + outp);
                System.out.println("aeg: or:   java -Dkbox.aeg.file=" + aegp + " -jar " + outp);
            }
            return 0;
        } catch (Exception e) {
            System.err.println("aeg failed: " + e);
            return 1;
        }
    }

    /**
     * 常规混淆后置 AEG：对流水线刚产出的 jar 再走一次 Agent 保护（存根化 +
     * 内嵌容器/Agent/JVM/脚本），最后原子替换原文件。
     *
     * <p>混淆器自身注入的 {@code com/kbox/} 运行时整体豁免——它们可能在 Agent
     * 安装前就被引导加载器定义。
     */
    private static void runAegPostPass(Path outJar, long seed,
                                       com.kbox.core.aeg.AegProtector.Options opt) throws Exception {
        Path abs = outJar.toAbsolutePath().normalize();
        Path tmp = abs.resolveSibling(abs.getFileName().toString() + ".aegtmp");
        try {
            java.util.zip.ZipFile zf = new java.util.zip.ZipFile(abs.toFile());
            com.kbox.core.aeg.AegPolicy policy;
            try {
                policy = com.kbox.core.aeg.AegPolicy.forJar(zf);
            } finally {
                zf.close();
            }
            policy.excludePrefix("com/kbox/");
            opt.finalOut = abs;
            com.kbox.core.aeg.AegProtector.Report r = com.kbox.core.aeg.AegProtector.protect(
                    abs, tmp, java.nio.file.Paths.get(abs + ".aeg"), policy, seed, opt);
            java.nio.file.Files.move(tmp, abs,
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            System.out.println("aeg: shielded=" + r.classesShielded
                    + " methods=" + r.methodsProtected
                    + " agent=" + r.agentEmbedded + "(" + r.agentClassCount + " classes)"
                    + " launcher=" + r.launcherUsed + " scripts=" + r.scriptsWritten
                    + (r.jvmBundle.isEmpty() ? "" : " jvm=" + r.jvmBundle));
            System.out.println("aeg: container -> " + abs + ".aeg");
        } finally {
            java.nio.file.Files.deleteIfExists(tmp);
        }
    }

    private static boolean bool(String v) {
        return "true".equalsIgnoreCase(v) || "1".equals(v) || "yes".equalsIgnoreCase(v);
    }

    /** --kx-mode 取值校验；非法值按 usage error 退出 2（与 --scope 一致）。 */
    private static String parseKxMode(String v) {
        try {
            switch (com.kbox.kx.config.KxConfig.Mode.parse(v)) {
                case TRADITIONAL: return "traditional";
                case HYBRID: return "hybrid";
                case SEMANTIC_PROTECTION:
                default: return "semantic-protection";
            }
        } catch (IllegalArgumentException e) {
            System.err.println("Invalid --kx-mode value: " + v
                    + " (expected traditional|semantic-protection|hybrid)");
            System.exit(2);
            return "semantic-protection";
        }
    }

    private static String next(String[] args, int i) {
        if (i + 1 >= args.length) {
            System.err.println("Missing value for " + args[i]);
            System.exit(2);
        }
        return args[i + 1];
    }

    /** Apply a Minecraft mod-loader preset by name. */
    private static void applyMcPreset(ProtectionConfig cfg, String name) {
        try {
            com.kbox.core.minecraft.MinecraftModPresets.ModLoader loader =
                    com.kbox.core.minecraft.MinecraftModPresets.ModLoader.valueOf(
                            name.toUpperCase(java.util.Locale.ROOT));
            com.kbox.core.minecraft.MinecraftModPresets.applyPreset(cfg, loader);
            System.out.println("[kbox] Applied Minecraft preset: " + name);
        } catch (IllegalArgumentException e) {
            System.err.println("Unknown Minecraft preset: " + name
                    + " (valid: NEOFORGE, FORGE, FABRIC, BUKKIT, MIXIN)");
            System.exit(2);
        }
    }

    /** List available Minecraft mod presets. */
    private static void listPresets() {
        System.out.println("Available Minecraft mod presets:");
        for (com.kbox.core.minecraft.MinecraftModPresets.ModLoader l :
                com.kbox.core.minecraft.MinecraftModPresets.ModLoader.values()) {
            System.out.println("  " + l.name());
        }
    }

    private static void printHelp() {
        System.out.println("KBox Obfuscator NextGen20261227 — JVM application protection and obfuscation");
        System.out.println("Usage: java -jar kbox-protector.jar --input <in.jar> --output <out.jar>");
        System.out.println("                                [--config kbox.conf] [--gui] [--verbose] [--debug-cf]");
        System.out.println("                                [--mc-preset NEOFORGE|FORGE|FABRIC|BUKKIT|MIXIN]");
        System.out.println("                                [--scope ALL|SELECTIVE|EXCLUDE]");
        System.out.println("                                [--include <pattern>] [--exclude <pattern>]");
        System.out.println("                                [ProGuard-style adaptive flags]");
        System.out.println("                                [--kx] [--kx-mode traditional|semantic-protection|hybrid]");
        System.out.println("                                [--kx-strict true|false] [--kx-no-grain|--kx-no-authz|--kx-no-leakage]");
        System.out.println("                                [--list-presets]");
        System.out.println();
        System.out.println("  (无参数直接双击/运行 = 打开桌面界面；带参数 = 命令行指令操控)");
        System.out.println("Flags:");
        System.out.println("  --input, -i PATH        Input jar (plain or Spring Boot fat jar)");
        System.out.println("  --output, -o PATH       Output jar path");
        System.out.println("  --mapping PATH          Write a ProGuard-compatible deobfuscation mapping file");
        System.out.println("                          (reverse obfuscation for stack traces; overrides mappingFile in config)");
        System.out.println("  --config, -c PATH       Protection config file (optional)");
        System.out.println("  --gui                   Launch the KBox HTML UI (single obfuscation console)");
        System.out.println("  --gui-html              Alias of --gui (single HTML obfuscation console)");
        System.out.println("  --sedvx                 Enable SED-VX semantic-evidence diffusion");
        System.out.println("  --sedvx-level N         SED-VX level 1..2 (deeper expression trees)");
        System.out.println("  --verbose, -v           Enable DEBUG logging (full progress + stack traces)");
        System.out.println("  --debug-cf              Per-file control-flow debug to stdout (always visible)");
        System.out.println("  --log PATH              Also write every log line to PATH as UTF-8");
        System.out.println("                          (fixes Chinese mojibake in GBK consoles)");
        System.out.println("  --kx                    Enable KRYPTON-X 7.0 (semantic layer; default off)");
        System.out.println("  --kx-mode M             KX mode: traditional|semantic-protection|hybrid");
        System.out.println("                          (default semantic-protection)");
        System.out.println("  --kx-strict t|f         Reject unsupported KX combinations (default true)");
        System.out.println("  --kx-no-grain           Disable KX-Grain container emission");
        System.out.println("  --kx-no-authz           Disable KX authorization context");
        System.out.println("  --kx-no-leakage         Disable KX leakage model reporting");
        System.out.println();
        System.out.println("  NextGen20261227 complete config coverage:");
        System.out.println("  --set KEY=VALUE          Override any ProtectionConfig key (strict; repeatable)");
        System.out.println("                           e.g. --set pumpTechnology.enabled=true --set pumpTechnology.semantic.spt=true");
        System.out.println("  --opt KEY=VALUE          Alias of --set (repeatable)");
        System.out.println("  --vmp-isa N              VMP ISA version (2 or 3)");
        System.out.println("  --jnic-isa N             JNIC ISA version (3 or 4)");
        System.out.println("  --vmp / --no-vmp         Enable/disable Java VMP");
        System.out.println("  --vmp-hetero / --no-vmp-hetero");
        System.out.println("                           Enable/disable Java heterogeneous VMP frontends");
        System.out.println("  --vmp-arch SPEC          Architecture selection: auto|all|A-G list (e.g. a,b,g)");
        System.out.println("                           Does not enable heterogeneous VMP by itself");
        System.out.println("  --vmp-camouflage N       Heterogeneous camouflage level (0..2)");
        System.out.println("  --vmp-state-coupling N   Cross-layer state coupling level (0..2)");
        System.out.println("  --vmp-mutation / --vmp-no-mutation");
        System.out.println("                           Enable/disable equivalent representation mutation");
        System.out.println("  --jnic / --no-jnic       Enable/disable native JNIC");
        System.out.println("  --pump / --no-pump       Enable/disable Pump Technology layer");
        System.out.println("  --vmp-full               Attempt every VMP-supported method (vmpCoverage=full)");
        System.out.println("  --jnic-full              Attempt every JNIC-supported method (nativeCoverage=full)");
        System.out.println("  --all-max                Apply allMax preset (then --set can override)");
        System.out.println();
        System.out.println("  --mc-preset NAME         Apply a Minecraft mod-loader preset:");
        System.out.println("                           NEOFORGE, FORGE, FABRIC, BUKKIT, MIXIN");
        System.out.println("  --auto-mc                Auto-detect the Minecraft mod loader from the jar");
        System.out.println("                           metadata (fabric.mod.json / mods.toml / plugin.yml /");
        System.out.println("                           TweakClass / mixins.json) and keep its entry points.");
        System.out.println("  --scope SCOPE            Obfuscation scope (default: ALL):");
        System.out.println("                           ALL = obfuscate everything");
        System.out.println("                           SELECTIVE = only obfuscate files matching --include");
        System.out.println("                           EXCLUDE = obfuscate all except files matching --exclude");
        System.out.println("  --shield-native-output B kboXShield-pack the JNIC/VMP/native-crypto libs");
        System.out.println("                           (native.bin/vmp.bin) before container packing: true|false");
        System.out.println("                           (default true; false = store the raw container only). Same as the");
        System.out.println("                           shieldNativeOutput config key.");
        System.out.println("  --include PATTERN        Class pattern to include (repeatable).");
        System.out.println("                           e.g. com/example/** com/foo/Bar");
        System.out.println("  --exclude PATTERN        Class pattern to exclude (repeatable).");
        System.out.println("  --version, -V            Print version and exit");
        System.out.println("  --list-presets           List available Minecraft mod presets");
        System.out.println("  --shield IN.exe OUT.exe  kboXShield 独立功能线：PE 加壳（stub+VM 镜像+加密节）");
        System.out.println("  --aeg                    混淆后再走通用 AEG（Java 8–27 Agent 路线）：");
        System.out.println("                           输出 jar 内嵌 Premain/容器、生成 .bat/.sh、可附带 JVM");
        System.out.println("  --aeg-bundle-jvm DIR     附带一份 JRE/JDK 到 <out>-jvm（可与 --aeg 组合）");
        System.out.println("  --aeg-jvm-trim           附带 JVM 时精简（去掉 jmods/include/demo/man/src.zip）");
        System.out.println("  --aeg-no-launcher        不替换 Main-Class（仅用 -javaagent 启动）");
        System.out.println("  --aeg-no-scripts         不生成 .bat/.sh");
        System.out.println("  --aeg-no-agent           不内嵌 Agent（只留存根 + 外部容器）");
        System.out.println("  --aeg-agent AGENT.jar    使用外部 Agent jar（默认取混淆器自身）");
        System.out.println("  --aeg-seed N             固定构建种子");
        System.out.println("  --help, -h               Show this help message");
        System.out.println();
        System.out.println("ProGuard-style adaptive flags (for compatibility & fine-grained control):");
        System.out.println("  -keep SPEC               Keep a class/package (e.g. com.example.api. or com.example.Main)");
        System.out.println("                           repeatable; accepts dotted or slashed form");
        System.out.println("  -keepclassmembers SPEC   Keep specific members: owner#name#desc");
        System.out.println("                           e.g. com.foo.Bar#valueOf#(Ljava/lang/String;)Lcom/foo/Bar;");
        System.out.println("  -keepattributes LIST     Preserve attributes (comma-separated):");
        System.out.println("                           Signature,InnerClasses,EnclosingMethod,");
        System.out.println("                           RuntimeVisibleAnnotations,Exceptions,Deprecated,Synthetic");
        System.out.println("  -libraryjars PREFIXES   Add library package prefixes (comma-separated, repeatable)");
        System.out.println("                           e.g. org/apache/commons/,com/google/common/");
        System.out.println("  -userprefix PREFIXES     User-code prefixes that override library classification");
        System.out.println("                           (comma-separated, repeatable)");
        System.out.println("  -dontskipnonpubliclibraryclasses  Accepted for ProGuard compat (KBox never skips)");
        System.out.println("  -dontwarn                Suppress warning messages");
        System.out.println("  -dontnote                Suppress informational notes");
        System.out.println("  -dontobfuscate           Skip identifier renaming");
        System.out.println("  -dontoptimize            Skip control-flow obfuscation");
        System.out.println("  -neverfail true|false    When true (default), per-class errors roll back to");
        System.out.println("                           original bytes instead of aborting the build");
        System.out.println("  -useDefaultLibraryPrefixes true|false  Toggle the bundled library prefix list");
        System.out.println("                           (default: true). Set to false for full manual control.");
        System.out.println();
        System.out.println("Patterns use glob syntax: ** = any path segments, * = within a package.");
        System.out.println("Example: --scope SELECTIVE --include com/myapp/** --exclude com/myapp/api/*");
        System.out.println("Adaptive example: java -jar kbox.jar -i app.jar -o out.jar -keep com.example.Main -dontwarn");
    }

    /** 启动 KBox HTML UI（{@code com.kbox.gui.ProtectorGui}，反射调用）。 */
    private static void launchGui(String in, String out, String cfgPath, boolean verbose) {
        // 3.0.4: restored the v2 single-page HTML console (obfuscation controls
        // only). The Swing DesktopGui remains in the tree but is no longer the
        // --gui entry point.
        String cls = "com.kbox.gui.ProtectorGui";
        // The GUI module is compiled for Java 17+; on Java 8-16 the JVM would
        // throw UnsupportedClassVersionError while loading it. Fail with an
        // actionable message instead (CLI still works on Java 8).
        if (!com.kbox.core.compat.JavaRuntime.guiSupported()) {
            System.err.println("[KBox] 桌面界面需要 Java "
                    + com.kbox.core.compat.JavaRuntime.GUI_FEATURE + "+（当前 Java "
                    + com.kbox.core.compat.JavaRuntime.feature() + "）。");
            System.err.println("[KBox] 当前 JDK 仍可运行 CLI 模式: --input <jar> --output <jar> [--config <conf>]");
            System.err.println();
            printHelp();
            System.exit(2);
            return;
        }
        try {
            Class<?> guiCls = Class.forName(cls);
            guiCls.getMethod("launch", String.class, String.class, String.class, boolean.class)
                    .invoke(null, in, out, cfgPath, verbose);
        } catch (Throwable e) {
            // Obfuscated self-output (esp. Brainfuck mode) may rename the GUI
            // reflection entry or run headless. Give actionable CLI usage
            // instead of the misleading "(headless?)" guess.
            System.err.println("[KBox] GUI 启动失败 (" + cls + "): " + e);
            System.err.println("[KBox] 提示: 混淆产物（尤其 BF 模式）无参启动需要 GUI 组件可用;"
                    + " 请用 CLI 模式: --input <jar> --output <jar> [--config <conf>]");
            System.err.println();
            printHelp();
            System.exit(2);
        }
    }
}
