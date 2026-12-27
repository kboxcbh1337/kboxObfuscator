package com.kbox.core.config;

import com.kbox.core.KBoxException;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Loads a {@link ProtectionConfig} from a simple, line-oriented text file.
 *
 * <p>The format is intentionally minimal (no external YAML dependency):
 * <pre>
 *   # boolean toggles
 *   renameIdentifiers = true
 *   controlFlowStrength = 2
 *
 *   # retention lists, comma separated
 *   keepPrefix = com.example.api., com.example.Main
 *   nativeMethod = com.example.License#check(Ljava/lang/String;)Z
 *   bfvmMethod = com.example.License#check(Ljava/lang/String;)Z
 *   entryPoint = com.example.Main
 *   cc = C:/msys64/mingw64/bin/gcc.exe
 * </pre>
 *
 * Unknown keys are reported as a warning but do not fail the build.
 */
public final class ConfigLoader {

    private ConfigLoader() {}

    public static ProtectionConfig load(Path file) throws IOException {
        ProtectionConfig cfg = new ProtectionConfig();
        if (file == null || !Files.exists(file)) {
            return cfg; // empty / defaults
        }
        java.util.List<String> errors = new java.util.ArrayList<>();
        java.util.List<String> normalizedKeys = new java.util.ArrayList<>();
        try (BufferedReader r = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            String line;
            int ln = 0;
            boolean first = true;
            while ((line = r.readLine()) != null) {
                ln++;
                if (first) {
                    first = false;
                    // Strip a leading UTF-8 BOM (common when configs are saved by
                    // Windows editors / PowerShell), which String.trim() does NOT
                    // remove (\uFEFF > U+0020).
                    if (!line.isEmpty() && line.charAt(0) == '\uFEFF') {
                        line = line.substring(1);
                    }
                }
                String t = line.trim();
                if (t.isEmpty() || t.startsWith("#") || t.startsWith(";")) continue;
                // Strip inline comments (" ... # ..." / " ... ; ..."). Only
                // removed when preceded by a space so values containing '#' (rare
                // like hex secrets) are left intact when not spaced.
                int ci = indexOfInlineComment(t);
                String body = (ci < 0) ? t : t.substring(0, ci);
                // PL-12: ProGuard-style keys ("-keep class Foo { *; }") were
                // treated as unknown keys and silently dropped — the CLI accepts
                // them, the config file must too. Strip the leading '-' and, for
                // the space-separated ProGuard form (no '='), split key/value at
                // the first whitespace.
                if (body.startsWith("-")) {
                    int sp = body.indexOf(' ');
                    if (body.indexOf('=') < 0 && sp > 0) {
                        String key = body.substring(1, sp).trim();
                        String val = body.substring(sp + 1).trim();
                        normalizedKeys.add(key);
                        apply(cfg, key, val, ln, errors);
                        continue;
                    }
                    // '='-form with a leading dash: just normalize the key.
                    int eqD = body.indexOf('=');
                    if (eqD > 0) {
                        body = body.substring(1, eqD).trim() + body.substring(eqD);
                        normalizedKeys.add(body.substring(0, body.indexOf('=')).trim());
                    }
                }
                int eq = body.indexOf('=');
                if (eq < 0) {
                    throw new KBoxException("Config line " + ln + " has no '=': " + line);
                }
                String key = body.substring(0, eq).trim();
                String val = body.substring(eq + 1).trim();
                apply(cfg, key, val, ln, errors);
            }
        } catch (java.io.IOException io) {
            throw io;
        }
        // PL-13: aggregate every (line, key, value) parse error and FAIL the
        // load. A typo like `encryptStrings = ture` previously parsed as
        // false and silently switched the protection off — for an obfuscator,
        // silently-weak output is the worst possible failure mode.
        if (!errors.isEmpty()) {
            StringBuilder msg = new StringBuilder("Invalid configuration in "
                    + file.getFileName() + " (" + errors.size() + " error(s)):");
            for (String e : errors) msg.append("\n  - ").append(e);
            throw new KBoxException(msg.toString());
        }
        if (!normalizedKeys.isEmpty()) {
            com.kbox.core.log.KBoxLog.warn("config", "Normalized " + normalizedKeys.size()
                    + " ProGuard-style key(s) (leading '-' stripped): " + normalizedKeys);
        }
        // Ensure entry points are kept (they hold main()/SPI bootstrap).
        for (String ep : cfg.getEntryPoints()) {
            cfg.getKeepPrefixes().add(ep);
        }
        return cfg;
    }

    private static void apply(ProtectionConfig cfg, String key, String val, int ln,
                              java.util.List<String> errors) {
        try {
            apply(cfg, key, val);
        } catch (KBoxException e) {
            errors.add("line " + ln + ", key '" + key + "', value '" + val + "': " + e.getMessage());
        } catch (NumberFormatException e) {
            errors.add("line " + ln + ", key '" + key + "', value '" + val
                    + "': not a valid integer");
        }
        // Other RuntimeExceptions are genuine bugs — propagate.
    }

    private static void apply(ProtectionConfig cfg, String key, String val) {
        switch (key) {
            // 一键全开（最大强度预设，可开关）。放在文件前部，后续行可覆盖单键。
            case "allMax":
                if (bool(val)) cfg.applyMaxStrength();
                break;
            case "renameIdentifiers": cfg.setRenameIdentifiers(bool(val)); break;
            case "encryptStrings": cfg.setEncryptStrings(bool(val)); break;
            case "obfuscateControlFlow": cfg.setObfuscateControlFlow(bool(val)); break;
            case "obfuscateEntryPoint": cfg.setObfuscateEntryPoint(bool(val)); break;
            case "encryptClasses": cfg.setEncryptClasses(bool(val)); break;
            case "enableVmp": cfg.setEnableVmp(bool(val)); break;
            case "enableBfvm": cfg.setEnableBfvm(bool(val)); break;
            case "enableOtp": cfg.setEnableOtp(bool(val)); break;
            case "vmpInterleave": cfg.setVmpInterleave(Integer.parseInt(val)); break;
            case "vmpIsa": cfg.setVmpIsa(Integer.parseInt(val)); break;
            case "jnicIsa": cfg.setJnicIsa(Integer.parseInt(val)); break;
            case "brainfuckShield": cfg.setBrainfuckShield(bool(val)); break;
            case "brainfuckShieldLevel": cfg.setBrainfuckShieldLevel(Integer.parseInt(val)); break;
            case "reflectionGate": cfg.setReflectionGate(bool(val)); break;
            case "enableVmpNative": cfg.setEnableVmpNative(bool(val)); break;
            case "enableJnic": cfg.setEnableJnic(bool(val)); break;
            case "obfuscateResources": cfg.setObfuscateResources(bool(val)); break;
            case "brainfuckLoader": cfg.setBrainfuckLoader(bool(val)); break;
            case "mainClass": cfg.setMainClass(val); break;
            case "plaintextAudit": cfg.setPlaintextAudit(bool(val)); break;
            case "autoAdaptMinecraft": cfg.setAutoAdaptMinecraft(bool(val)); break;
            case "mcForceVmp": cfg.setMcForceVmp(bool(val)); break;
            case "fixKotlinMetadata": cfg.setFixKotlinMetadata(bool(val)); break;
            case "antiDecompilerLevel": cfg.setAntiDecompilerLevel(Integer.parseInt(val)); break;
            case "antiDebug": cfg.setAntiDebug(bool(val)); break;
            case "vmpSelfCheck": cfg.setVmpSelfCheck(bool(val)); break;
            case "scatterStrings": cfg.setScatterStrings(bool(val)); break;
            case "watermark": cfg.setWatermark(val); break;
            case "integrityCheck": cfg.setIntegrityCheck(bool(val)); break;
            case "exceptionJumpObf": cfg.setExceptionJumpObf(bool(val)); break;
            case "nativeAntiHook": cfg.setNativeAntiHook(bool(val)); break;
            case "nullGuard": cfg.setNullGuard(bool(val)); break;
            case "methodInlineExtract": cfg.setMethodInlineExtract(bool(val)); break;
            case "signatureBind": cfg.setSignatureBindPath(val); break;
            case "eraseAnnotations": cfg.setEraseAnnotations(bool(val)); break;
            case "eraseDebugInfo": cfg.setEraseDebugInfo(bool(val)); break;
            case "eraseSignatures": cfg.setEraseSignatures(bool(val)); break;
            case "keepSourceFile": cfg.setKeepSourceFile(bool(val)); break;
            case "keepLineNumbers": cfg.setKeepLineNumbers(bool(val)); break;
            case "keepLocalVariables": cfg.setKeepLocalVariables(bool(val)); break;
            case "keepMethodParameters": cfg.setKeepMethodParameters(bool(val)); break;
            case "shrink": cfg.setShrink(bool(val)); break;
            case "shrinkMembers": cfg.setShrinkMembers(bool(val)); break;
            case "shrinkResources": cfg.setShrinkResources(bool(val)); break;
            case "optimize": cfg.setOptimize(bool(val)); break;
            case "stripCalls": addAll(cfg.getStripCalls(), val); break;
            case "stripLogs": cfg.setStripLogs(bool(val)); break;
            case "stripKotlinIntrinsics": cfg.setStripKotlinIntrinsics(bool(val)); break;
            case "nameHash": cfg.setNameHash(bool(val)); break;
            case "nameSalt": cfg.setNameSalt(val); break;
            case "nameDictionary": addAll(cfg.getNameDictionary(), val); break;
            case "overloadInduction": cfg.setOverloadInduction(bool(val)); break;
            case "nameMode": cfg.setNameMode(val); break;
            case "flattenPackages": cfg.setFlattenPackages(intVal(val, 0)); break;
            case "onlyRenamePrivate": cfg.setOnlyRenamePrivate(bool(val)); break;
            case "separateFieldNamespace": cfg.setSeparateFieldNamespace(bool(val)); break;
            case "adaptResourceFileNames": cfg.setAdaptResourceFileNames(bool(val)); break;
            case "adaptResourceFileContents": cfg.setAdaptResourceFileContents(bool(val)); break;
            case "keep": case "keepclassmembers": case "keepnames":
            case "keepclasseswithmembers": case "keepclassmembernames":
                cfg.getKeepClassSpecifications().add(key + " " + val); break;
            case "hideCallGraph": cfg.setHideCallGraph(bool(val)); break;
            case "fakeDebugInfo": cfg.setFakeDebugInfo(bool(val)); break;
            case "whiteboxStrings": cfg.setWhiteboxStrings(bool(val)); break;
            case "obfuscateConstants": cfg.setObfuscateConstants(bool(val)); break;
            case "mbaConstants": cfg.setMbaConstants(Integer.parseInt(val.trim())); break;
            case "honeypot": cfg.setHoneypotLevel(Integer.parseInt(val.trim())); break;
            case "verifyDump": cfg.setVerifyDump(bool(val)); break;
            case "packThreads": cfg.setPackThreads(Integer.parseInt(val.trim())); break;
            case "opaqueStateMachine": cfg.setOpaqueStateMachine(Integer.parseInt(val.trim())); break;
            case "blobMockFill": cfg.setBlobMockFill(Integer.parseInt(val.trim())); break;
            case "methodSplit": cfg.setMethodSplit(Integer.parseInt(val.trim())); break;
            case "sentinelInterleave": cfg.setSentinelInterleave(Integer.parseInt(val.trim())); break;
            case "stackFrameRedirect": cfg.setStackFrameRedirect(Integer.parseInt(val.trim())); break;
            case "entropyTimeAnchor": cfg.setEntropyTimeAnchor(Integer.parseInt(val.trim())); break;
            case "selfWipeSections": cfg.setSelfWipeSections(Integer.parseInt(val.trim())); break;
            case "processHeartbeat": cfg.setProcessHeartbeat(Integer.parseInt(val.trim())); break;
            case "honeypotPe": cfg.setHoneypotPe(Integer.parseInt(val.trim())); break;
            case "oneTimeSemantic": cfg.setOneTimeSemantic(Integer.parseInt(val.trim())); break;
            case "lineageChain": cfg.setLineageChain(Integer.parseInt(val.trim())); break;
            case "selfRefAuth": cfg.setSelfRefAuth(Integer.parseInt(val.trim())); break;
            case "multiRep": cfg.setMultiRep(Integer.parseInt(val.trim())); break;
            case "polyGold": cfg.setPolyGold(Integer.parseInt(val.trim())); break;
            case "signalPoison": cfg.setSignalPoison(Integer.parseInt(val.trim())); break;
            case "buildSigBind": cfg.setBuildSigBind(Integer.parseInt(val.trim())); break;
            case "typeConfusion": cfg.setTypeConfusionStrength(Integer.parseInt(val.trim())); break;
            // ---- KRYPTON-X 7.0 (KX) ----
            // 未知键仍按既有规则忽略；已知键的非法取值抛 KBoxException，
            // 由 load() 聚合后整体失败（与 KxConfig 的 strict 语义一致）。
            case "kryptonX.enabled": cfg.setKryptonXEnabled(bool(val)); break;
            case "kryptonX.mode": cfg.setKryptonXMode(kxMode(val)); break;
            case "kryptonX.grain.enabled": cfg.setKryptonXGrain(bool(val)); break;
            case "kryptonX.language.enabled": cfg.setKryptonXLanguage(bool(val)); break;
            case "kryptonX.runtime.backend": cfg.setKryptonXRuntimeBackend(kxBackend(val)); break;
            case "kryptonX.cryptography.enabled": cfg.setKryptonXCryptography(bool(val)); break;
            case "kryptonX.cryptography.algorithmProfile":
                cfg.setKryptonXAlgorithmProfile(kxProfile(val)); break;
            case "kryptonX.distributedKey.enabled": cfg.setKryptonXDistributedKey(bool(val)); break;
            case "kryptonX.distributedKey.mode":
                cfg.setKryptonXDistributedKeyMode(kxDkgMode(val)); break;
            case "kryptonX.authorization.enabled": cfg.setKryptonXAuthorization(bool(val)); break;
            case "kryptonX.leakage.enabled": cfg.setKryptonXLeakage(bool(val)); break;
            case "kryptonX.formalVerification.enabled":
                cfg.setKryptonXFormalVerification(bool(val)); break;
            case "kryptonX.hardwareValidation.enabled":
                cfg.setKryptonXHardwareValidation(bool(val)); break;
            case "kryptonX.compatibility.strict":
                cfg.setKryptonXCompatibilityStrict(bool(val)); break;
            case "parallelThreads": cfg.setParallelThreads(Integer.parseInt(val)); break;
            case "gpuAccel": cfg.setGpuAccel(bool(val)); break;
            case "mappingFile": cfg.setMappingFile(val); break;
            case "useMapping": cfg.setUseMapping(val.trim()); break;
            case "silentShield": cfg.setSilentShield(bool(val)); break;
            case "silentShieldReport": cfg.setSilentShieldReport(val); break;
            case "modernStackAdapt": cfg.setModernStackAdapt(bool(val)); break;
            case "adaptabilityReport": cfg.setAdaptabilityReport(val); break;
            case "controlFlowStrength": cfg.setControlFlowStrength(Integer.parseInt(val)); break;
            case "cfgGraphDispatcher": case "pumpTechnology.cfg.graphDispatcher": cfg.setCfgGraphDispatcher(bool(val)); break;
            // NextGen20261220 pump-technology namespace (all default-off).
            case "pumpTechnology.enabled": cfg.setPumpEnabled(bool(val)); break;
            case "pumpTechnology.version": /* informational; version is fixed */ break;
            case "pumpTechnology.compatibility.strictMode": cfg.setPumpStrictMode(bool(val)); break;
            case "pumpTechnology.compatibility.rejectUnsafeTransformations": cfg.setPumpStrictMode(bool(val)); break;
            case "pumpTechnology.semantic.spt": cfg.setPumpSpt(bool(val)); break;
            case "pumpTechnology.semantic.dft": cfg.setPumpDft(bool(val)); break;
            case "pumpTechnology.semantic.tsc": cfg.setPumpTsc(bool(val)); break;
            case "pumpTechnology.object.osc": cfg.setPumpOsc(bool(val)); break;
            case "pumpTechnology.structure.crc": cfg.setPumpCrc(bool(val)); break;
            case "pumpTechnology.structure.eoc": cfg.setPumpEoc(bool(val)); break;
            case "pumpTechnology.structure.cgo": cfg.setPumpCgo(bool(val)); break;
            case "pumpTechnology.metadata.msc": cfg.setPumpMsc(bool(val)); break;
            case "pumpTechnology.evolution.mse": cfg.setPumpMse(bool(val)); break;
            case "pumpTechnology.evolution.pgm": cfg.setPumpPgm(bool(val)); break;
            case "pumpTechnology.evolution.bdi": cfg.setPumpBdi(bool(val)); break;
            case "pumpTechnology.evolution.sare": cfg.setPumpSare(bool(val)); break;
            case "pumpTechnology.cfg.graphOptimize": cfg.setPumpGraphOptimize(bool(val)); break;
            case "pumpTechnology.verification.sce": cfg.setPumpSce(bool(val)); break;
            case "pumpTechnology.verification.differentialTesting": cfg.setPumpSce(bool(val)); break;
            case "pumpTechnology.assessment.sra": cfg.setPumpSra(bool(val)); break;
            case "pumpTechnology.compatibilityEngine.acf": cfg.setPumpAcf(bool(val)); break;
            case "pumpTechnology.reportDir": cfg.setPumpReportDir(val); break;
            case "flattenerMinInsns": case "flattenerMin": cfg.setFlattenerMinInsns(Integer.parseInt(val)); break;
            case "flattenerMaxInsns": case "flattenerMax": cfg.setFlattenerMaxInsns(Integer.parseInt(val)); break;
            case "stringEncryptionStrength": cfg.setStringEncryptionStrength(Integer.parseInt(val)); break;
            case "mbaRewrite": cfg.setMbaRewrite(intVal(val, 0)); break;
            case "sedVx": cfg.setSedVx(intVal(val, 0)); break;
            case "sedVxMaxSlices": cfg.setSedVxMaxSlices(intVal(val, 200)); break;
            case "sedVxBudget": cfg.setSedVxBudget(intVal(val, 6)); break;
            case "jnicEplDriven": cfg.setJnicEplDriven(bool(val)); break;
            case "failOnNativeError": cfg.setFailOnNativeError(bool(val)); break;
            case "nativeCoverage": cfg.setJnicFullCoverage(val.trim().equalsIgnoreCase("full")); break;
            case "vmpCoverage": cfg.setVmpFullCoverage(val.trim().equalsIgnoreCase("full")); break;
            case "vmpHetero": cfg.setVmpHetero(bool(val)); break;
            case "vmpArchitectures": case "vmpArch": cfg.setVmpArchitectures(val); break;
            case "vmpCamouflage": cfg.setVmpCamouflage(intVal(val, 1)); break;
            case "vmpStateCoupling": cfg.setVmpStateCoupling(intVal(val, 1)); break;
            case "vmpDynamicMutation": cfg.setVmpDynamicMutation(bool(val)); break;
            case "cc": cfg.setCc(val.isEmpty() ? null : val); break;
            case "nativeShell": cfg.setNativeShell(intVal(val, 0)); break;
            case "protectNativeLibs": cfg.setProtectNativeLibs(bool(val)); break;
            case "shieldNativeOutput": cfg.setShieldNativeOutput(bool(val)); break;
            case "nativeSrox": cfg.setNativeSrox(bool(val)); break;
            case "nativeSroxLevel": cfg.setNativeSroxLevel(intVal(val, 3)); break;
            case "nativeSroxReport": cfg.setNativeSroxReport(val); break;
            // BF-MC 混合模式：此前仅有字段与管线逻辑，**没有任何配置键可开启**（不可达）。
            case "brainfuckMcHybrid": cfg.setBrainfuckMcHybrid(bool(val)); break;
            case "licPublicKey": case "licensePublicKey":
                cfg.setLicPublicKey(val.trim()); break;
            case "licAppSecret": case "licenseAppSecret":
                cfg.setLicAppSecret(val.trim()); break;

            // --- Adaptive library handling ---
            case "neverFail": cfg.setNeverFail(bool(val)); break;
            case "renamePackages": cfg.setRenamePackages(bool(val)); break;
            case "fixedXorKey": cfg.setFixedXorKey(bool(val)); break;
            case "rollbackToOriginalBytes": cfg.setRollbackToOriginalBytes(bool(val)); break;
            case "autoKeepRules": cfg.setAutoKeepRules(bool(val)); break;
            case "quiet": cfg.setQuiet(bool(val)); break;
            case "suppressWarnings": cfg.setSuppressWarnings(bool(val)); break;
            case "keepAttributes": addAll(cfg.getKeepAttributes(), val); break;
            case "libraryPrefix":
                for (String p : val.split(",")) cfg.getLibraryClassifier().addLibraryPrefix(p.trim());
                break;
            case "userPrefix":
                for (String p : val.split(",")) cfg.getLibraryClassifier().addUserPrefix(p.trim());
                break;
            case "useDefaultLibraryPrefixes":
                cfg.getLibraryClassifier().setUseDefaultPrefixes(bool(val));
                if (!bool(val)) cfg.getLibraryClassifier().clearDefaults();
                break;

            case "keepPrefix": addAll(cfg.getKeepPrefixes(), val); break;
            case "excludeControlFlow": addAll(cfg.getExcludeControlFlowPrefixes(), val); break;
            case "keepMember": addAll(cfg.getKeepMembers(), val); break;
            case "nativeMethod": addNormalizedMethod(cfg.getNativeMethods(), val); break;
            case "jniPlatform": cfg.setJniPlatform(com.kbox.core.jnic.JniPlatform.fromConfig(val)); break;
            case "vmpMethod": addNormalizedMethod(cfg.getVmpMethods(), val); break;
            case "bfvmMethod": addNormalizedMethod(cfg.getBfvmMethods(), val); break;
            case "nativeEligiblePrefix": addAll(cfg.getNativeEligiblePrefixes(), val); break;
            case "nativeExcludePrefix": addAll(cfg.getNativeExcludePrefixes(), val); break;
            case "vmpExcludePrefix": addAll(cfg.getVmpExcludePrefixes(), val); break;
            case "vmpIncludePrefix": addAll(cfg.getVmpIncludePrefixes(), val); break;
            case "jnicExcludePrefix": addAll(cfg.getJnicExcludePrefixes(), val); break;
            case "jnicIncludePrefix": addAll(cfg.getJnicIncludePrefixes(), val); break;
            case "bodyExcludePrefix": addAll(cfg.getBodyProtectExcludePrefixes(), val); break;
            case "entryPoint": cfg.getEntryPoints().add(val); break;
            case "encryptResource": addAll(cfg.getEncryptResourcePatterns(), val); break;
            case "excludeResource": addAll(cfg.getExcludeResourcePatterns(), val); break;
            case "encryptClassPrefix": addAll(cfg.getEncryptClassPrefixes(), val); break;

            default:
                com.kbox.core.log.KBoxLog.warn("config", "Unknown config key '" + key + "' ignored");
        }
    }

    /** PL-13: strict boolean parse — garbage now throws (aggregated by load)
     *  instead of silently evaluating to false and switching protection off. */
    /**
     * Applies one configuration key/value with exactly the same parsing rules
     * used by config files. Exposed for CLI `--set key=value` overrides and
     * Maven/GUI adapters so all entry points share one validation path.
     */
    public static void applySetting(ProtectionConfig cfg, String key, String value, boolean strict)
            throws KBoxException {
        if (cfg == null) throw new IllegalArgumentException("cfg");
        if (key == null || key.trim().isEmpty()) throw new KBoxException("configuration key must not be empty");
        if (value == null) throw new KBoxException("configuration value must not be null for " + key);
        String k = key.trim();
        if (strict && !isKnownKey(k)) throw new KBoxException("unknown configuration key '" + k + "'");
        apply(cfg, k, value.trim());
    }

    /** True when the key is accepted by the config parser (including aliases). */
    public static boolean isKnownKey(String key) {
        if (key == null) return false;
        switch (key.trim()) {
            case "allMax": case "renameIdentifiers": case "encryptStrings": case "obfuscateControlFlow":
            case "obfuscateEntryPoint": case "encryptClasses": case "enableVmp": case "enableBfvm":
            case "enableOtp": case "vmpInterleave": case "vmpIsa": case "jnicIsa": case "brainfuckShield":
            case "brainfuckShieldLevel": case "reflectionGate": case "enableVmpNative": case "enableJnic":
            case "obfuscateResources": case "brainfuckLoader": case "mainClass": case "plaintextAudit":
            case "autoAdaptMinecraft": case "mcForceVmp": case "fixKotlinMetadata": case "antiDecompilerLevel":
            case "antiDebug": case "vmpSelfCheck": case "scatterStrings": case "watermark": case "integrityCheck":
            case "exceptionJumpObf": case "nativeAntiHook": case "nullGuard": case "methodInlineExtract":
            case "signatureBind": case "eraseAnnotations": case "eraseDebugInfo": case "eraseSignatures":
            case "keepSourceFile": case "keepLineNumbers": case "keepLocalVariables": case "keepMethodParameters":
            case "shrink": case "shrinkMembers": case "shrinkResources": case "optimize": case "stripCalls":
            case "stripLogs": case "stripKotlinIntrinsics": case "nameHash": case "nameSalt": case "nameDictionary":
            case "overloadInduction": case "nameMode": case "flattenPackages": case "onlyRenamePrivate":
            case "separateFieldNamespace": case "adaptResourceFileNames": case "adaptResourceFileContents":
            case "keep": case "keepclassmembers": case "keepnames": case "keepclasseswithmembers":
            case "keepclassmembernames": case "hideCallGraph": case "fakeDebugInfo": case "whiteboxStrings":
            case "obfuscateConstants": case "mbaConstants": case "honeypot": case "verifyDump": case "packThreads":
            case "opaqueStateMachine": case "blobMockFill": case "methodSplit": case "sentinelInterleave":
            case "stackFrameRedirect": case "entropyTimeAnchor": case "selfWipeSections": case "processHeartbeat":
            case "honeypotPe": case "oneTimeSemantic": case "lineageChain": case "selfRefAuth": case "selfWipe":
            case "multiRep": case "polyGold": case "signalPoison": case "buildSigBind": case "typeConfusion":
            case "kryptonX.enabled": case "kryptonX.mode": case "kryptonX.grain.enabled": case "kryptonX.language.enabled":
            case "kryptonX.runtime.backend": case "kryptonX.cryptography.enabled":
            case "kryptonX.cryptography.algorithmProfile": case "kryptonX.distributedKey.enabled":
            case "kryptonX.distributedKey.mode": case "kryptonX.authorization.enabled": case "kryptonX.leakage.enabled":
            case "kryptonX.formalVerification.enabled": case "kryptonX.hardwareValidation.enabled":
            case "kryptonX.compatibility.strict": case "parallelThreads": case "gpuAccel": case "mappingFile":
            case "useMapping": case "silentShield": case "silentShieldReport": case "modernStackAdapt":
            case "adaptabilityReport": case "controlFlowStrength": case "cfgGraphDispatcher":
            case "pumpTechnology.cfg.graphDispatcher": case "pumpTechnology.enabled": case "pumpTechnology.version":
            case "pumpTechnology.compatibility.strictMode": case "pumpTechnology.compatibility.rejectUnsafeTransformations":
            case "pumpTechnology.semantic.spt": case "pumpTechnology.semantic.dft": case "pumpTechnology.semantic.tsc":
            case "pumpTechnology.object.osc": case "pumpTechnology.structure.crc": case "pumpTechnology.structure.eoc":
            case "pumpTechnology.structure.cgo": case "pumpTechnology.metadata.msc": case "pumpTechnology.evolution.mse":
            case "pumpTechnology.evolution.pgm": case "pumpTechnology.evolution.bdi": case "pumpTechnology.evolution.sare": case "pumpTechnology.cfg.graphOptimize": case "pumpTechnology.verification.sce":
            case "pumpTechnology.verification.differentialTesting": case "pumpTechnology.assessment.sra":
            case "pumpTechnology.compatibilityEngine.acf": case "pumpTechnology.reportDir":
            case "flattenerMinInsns": case "flattenerMin": case "flattenerMaxInsns": case "flattenerMax":
            case "stringEncryptionStrength": case "mbaRewrite": case "sedVx": case "sedVxMaxSlices": case "sedVxBudget":
            case "jnicEplDriven": case "failOnNativeError": case "nativeCoverage": case "vmpCoverage":
            case "vmpHetero": case "vmpArchitectures": case "vmpArch": case "vmpCamouflage":
            case "vmpStateCoupling": case "vmpDynamicMutation": case "cc":
            case "nativeShell": case "protectNativeLibs": case "shieldNativeOutput": case "nativeSrox":
            case "nativeSroxLevel": case "nativeSroxReport": case "brainfuckMcHybrid": case "licPublicKey":
            case "licensePublicKey": case "licAppSecret": case "licenseAppSecret": case "neverFail":
            case "renamePackages": case "fixedXorKey": case "rollbackToOriginalBytes": case "autoKeepRules":
            case "quiet": case "suppressWarnings": case "keepAttributes": case "libraryPrefix": case "userPrefix":
            case "useDefaultLibraryPrefixes": case "keepPrefix": case "excludeControlFlow": case "keepMember":
            case "nativeMethod": case "jniPlatform": case "vmpMethod": case "bfvmMethod": case "nativeEligiblePrefix":
            case "nativeExcludePrefix": case "vmpExcludePrefix": case "vmpIncludePrefix": case "jnicExcludePrefix":
            case "jnicIncludePrefix": case "bodyExcludePrefix": case "entryPoint": case "encryptResource":
            case "excludeResource": case "encryptClassPrefix":
                return true;
            default:
                return false;
        }
    }
    private static boolean bool(String v) {
        if ("true".equalsIgnoreCase(v) || "1".equals(v) || "yes".equalsIgnoreCase(v)) return true;
        if ("false".equalsIgnoreCase(v) || "0".equals(v) || "no".equalsIgnoreCase(v)) return false;
        throw new KBoxException("not a valid boolean (expected true/false/1/0/yes/no)");
    }

    /** PL-13: strict integer parse — garbage now throws (aggregated by load)
     *  instead of silently falling back to the default. */
    private static int intVal(String v, int dflt) {
        try {
            return Integer.parseInt(v.trim());
        } catch (Exception e) {
            throw new KBoxException("not a valid integer (default would be " + dflt + ")");
        }
    }

    // ---- KRYPTON-X：复用 KxConfig 的解析器，非法值统一转成 KBoxException ----

    private static String kxMode(String v) {
        try {
            switch (com.kbox.kx.config.KxConfig.Mode.parse(v)) {
                case TRADITIONAL: return "traditional";
                case HYBRID: return "hybrid";
                case SEMANTIC_PROTECTION:
                default: return "semantic-protection";
            }
        } catch (IllegalArgumentException e) {
            throw new KBoxException(e.getMessage());
        }
    }

    private static String kxBackend(String v) {
        try {
            return com.kbox.kx.config.KxConfig.RuntimeBackend.parse(v)
                    .name().toLowerCase(java.util.Locale.ROOT);
        } catch (IllegalArgumentException e) {
            throw new KBoxException(e.getMessage());
        }
    }

    private static String kxProfile(String v) {
        String t = v.trim().toLowerCase(java.util.Locale.ROOT);
        if (!com.kbox.kx.config.KxConfig.PROFILE_APPROVED.equals(t)) {
            throw new KBoxException("kryptonX.cryptography.algorithmProfile 非法值: " + v
                    + "（仅支持 " + com.kbox.kx.config.KxConfig.PROFILE_APPROVED + "）");
        }
        return com.kbox.kx.config.KxConfig.PROFILE_APPROVED;
    }

    private static String kxDkgMode(String v) {
        try {
            return com.kbox.kx.config.KxConfig.DistributedKeyMode.parse(v)
                    .name().toLowerCase(java.util.Locale.ROOT);
        } catch (IllegalArgumentException e) {
            throw new KBoxException(e.getMessage());
    }
    }

    /**
     * Find the first inline comment marker ({@code #} or {@code ;}) that is
     * preceded by whitespace. Leading whole-line comment markers are handled
     * by the caller. Returns {@code -1} when there is no inline comment.
     */
    private static int indexOfInlineComment(String s) {
        for (int i = 1; i < s.length(); i++) {
            char c = s.charAt(i);
            if ((c == '#' || c == ';') && Character.isWhitespace(s.charAt(i - 1))) {
                return i;
            }
        }
        return -1;
    }

    /**
     * Normalizes user-friendly method specs into internal {@code owner#name#desc} format.
     * Supports both config-file format ({@code com.example.Class.method (I)V}) and
     * already-normalized {@code #}-separated format.
     */
    static void addNormalizedMethod(java.util.Set<String> target, String val) {
        for (String spec : val.split(",")) {
            spec = spec.trim();
            if (spec.isEmpty()) continue;

            // Already in normalized format (owner#name#desc)?
            if (spec.contains("#")) {
                target.add(spec);
                continue;
            }

            // Config format: "com.example.Class.method (L...;)V"
            int lastSpace = spec.lastIndexOf(' ');
            if (lastSpace <= 0) {
                com.kbox.core.log.KBoxLog.warn("config", "Invalid method spec (no space): " + spec);
                continue;
            }
            String desc = spec.substring(lastSpace + 1).trim();
            String ownerMethod = spec.substring(0, lastSpace).trim();

            // Split by last '.' to separate owner from method name
            int lastDot = ownerMethod.lastIndexOf('.');
            if (lastDot <= 0) {
                com.kbox.core.log.KBoxLog.warn("config", "Invalid method spec (no class.method separator): " + spec);
                continue;
            }
            String owner = ownerMethod.substring(0, lastDot).replace('.', '/');
            String name = ownerMethod.substring(lastDot + 1);

            target.add(com.kbox.core.config.ProtectionConfig.memberKey(owner, name, desc));
        }
    }

    private static void addAll(Set<String> target, String csv) {
        for (String p : csv.split(",")) {
            String t = p.trim();
            if (!t.isEmpty()) target.add(t);
        }
    }

    /** Helper for callers that already have a comma list. */
    public static Set<String> splitCsv(String csv) {
        Set<String> out = new LinkedHashSet<>();
        if (csv != null) addAll(out, csv);
        return out;
    }
}
