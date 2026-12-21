package com.kbox.core.pump;

import com.kbox.core.analysis.ClassGraph;
import com.kbox.core.config.ProtectionConfig;
import com.kbox.core.obfu.AnnotationEraser;
import com.kbox.core.obfu.CallGraphHider;
import com.kbox.core.obfu.DebugMetadataEraser;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * NextGen20261220 pump-technology analysis and policy executor.
 *
 * <p>Each method in this class is a real bytecode/analysis operation, not a
 * string placeholder. The implementation is intentionally conservative around
 * reflection, serialization, monitors, exception tables, Java module metadata
 * and dynamic invocation. Every decision is emitted to the build report.</p>
 */
public final class PumpAnalysis {
    private static final String TAG = "pump";

    public static final class Report {
        public final boolean enabled;
        public final long classes;
        public final long methods;
        public final long executableInsns;
        public final long branchMethods;
        public final long exceptionMethods;
        public final long metadataObjects;
        public final long callSites;
        public final long dynCalls;
        public final long declaredFields;
        public final long fieldAccesses;
        public final long objectStateClasses;
        public final long reflectionHints;
        public final long jniHints;
        public final long dynLoadHints;
        public final long serializationHints;
        public final long annotationCount;
        public final long kotlinClasses;
        public final long innerClasses;
        public final long recordClasses;
        public final long moduleClasses;
        public final long signatureAttrs;
        public final long sourceFiles;
        public final long lineNumberAttrs;
        public final String structureFingerprint;
        public final Map<String, String> policy;

        Report(ClassGraph g, Stats s, String fingerprint, Map<String, String> policy) {
            this.enabled = true;
            this.classes = g.getClasses().size();
            this.methods = s.methods; this.executableInsns = s.executables;
            this.branchMethods = s.branchMethods; this.exceptionMethods = s.exceptionMethods;
            this.metadataObjects = s.metadataObjects; this.callSites = s.callSites;
            this.dynCalls = s.dynCalls; this.declaredFields = s.declaredFields;
            this.fieldAccesses = s.fieldAccesses;
            this.objectStateClasses = s.objectStateClasses; this.reflectionHints = s.reflectionHints;
            this.jniHints = s.jniHints; this.dynLoadHints = s.dynLoadHints;
            this.serializationHints = s.serializationHints; this.annotationCount = s.annotations;
            this.kotlinClasses = s.kotlinClasses; this.innerClasses = s.innerClasses;
            this.recordClasses = s.recordClasses; this.moduleClasses = s.moduleClasses;
            this.signatureAttrs = s.signatures; this.sourceFiles = s.sourceFiles;
            this.lineNumberAttrs = s.lineNumbers;
            this.structureFingerprint = fingerprint;
            this.policy = policy;
        }
    }

    private static final class Stats {
        long methods, executables, branchMethods, exceptionMethods, metadataObjects;
        long callSites, dynCalls, declaredFields, fieldAccesses, objectStateClasses, reflectionHints;
        long jniHints, dynLoadHints, serializationHints, annotations;
        long kotlinClasses, innerClasses, recordClasses, moduleClasses;
        long signatures, sourceFiles, lineNumbers;
    }

    private PumpAnalysis() {}

    /** Runs the ordered Pump Technology plan. Returns a deterministic report and applies measured transforms. */
    public static Report run(ClassGraph graph, ProtectionConfig cfg, Path workDir) {
        if (graph == null) throw new IllegalArgumentException("graph");
        if (cfg == null) throw new IllegalArgumentException("cfg");
        boolean enabled = cfg.isPumpEnabled();
        if (!enabled) {
            Stats empty = new Stats();
            return new Report(graph, empty, Long.toHexString(fingerprint(graph)), new LinkedHashMap<>());
        }

        Stats s = measure(graph);
        Map<String, String> policy = selectPolicy(graph, cfg, s);
        long applied = 0;
        long beforePump = countInsn(graph);

        // SPT/DFT are intentionally handled by PumpTechnologyEngine with the
        // verified MbaRewriteObfuscator; analysis records their candidate space.
        policy.put("SPT.candidates", String.valueOf(s.executables));
        policy.put("DFT.candidateMethods", String.valueOf(s.branchMethods));

        // MSC: execute the dependency-aware metadata pass only when requested;
        // existing keep rules protect framework/annotation/Kotlin semantics.
        if (cfg.isPumpMsc()) {
            long before = metadataCount(graph);
            new DebugMetadataEraser(graph, cfg).apply();
            if (cfg.isEraseAnnotations()) new AnnotationEraser(graph, cfg).apply();
            long after = metadataCount(graph);
            applied += Math.max(0, before - after);
            policy.put("MSC", "applied; metadataObjects " + before + " -> " + after);
        } else {
            policy.put("MSC", "skipped; enable pumpTechnology.metadata.msc");
        }

        // CRC/TSC/OSC are executed once by PumpTechnologyEngine. The analysis
        // layer records measured candidate facts only, so reporting never
        // implies a duplicate transform run or double-counts it.
        policy.put("CRC.candidates", String.valueOf(s.callSites));
        policy.put("TSC.candidates", String.valueOf(s.methods));

        // EOC/OSC are executed once by PumpTechnologyEngine. Keep the
        // analysis pass read-only and expose candidate counters only.
        long eocCandidates = 0;
        for (ClassNode cn : graph.getClasses().values()) {
            for (MethodNode mn : cn.methods) {
                if ((mn.tryCatchBlocks == null || mn.tryCatchBlocks.isEmpty())
                        && isReturnMethod(mn)) {
                    eocCandidates++;
                }
            }
        }
        policy.put("EOC.candidates", String.valueOf(eocCandidates));
        policy.put("OSC.candidates", String.valueOf(s.objectStateClasses));
        policy.put("OSC.declaredFields", String.valueOf(s.declaredFields));
        policy.put("OSC.fieldAccesses", String.valueOf(s.fieldAccesses));

        // SCE: run verifier on the protected graph topology invariants; this is
        // a bounded verifier, not a claim that arbitrary programs are proved.
        long checks = 0;
        int verifiedClasses = 0;
        for (ClassNode cn : graph.getClasses().values()) {
            if (cn.name.startsWith("com/kbox/runtime/")) continue;
            PumpTransforms.Verification v = PumpTransforms.verifyClass(cn);
            checks++;
            if (v.ok) verifiedClasses++;
            else policy.put("SCE.warning", cn.name + ": " + v.detail);
        }
        policy.put("SCE.checks", String.valueOf(checks));
        policy.put("SCE.verifiedClasses", String.valueOf(verifiedClasses));
        policy.put("SCE.status", cfg.isPumpSce() ? (verifiedClasses == checks ? "VERIFIED_FRAME_SERIALIZATION" : "NEEDS_REVIEW") : "PLANNED");

        // PGM: choose a deterministic legal strategy from measured features.
        if (cfg.isPumpPgm()) {
            String strategy = selectStrategy(cfg, s, graph);
            policy.put("PGM.selectedStrategy", strategy);
        } else {
            policy.put("PGM", "skipped");
        }

        // SRA: structural recovery resistance score from observed CFG, branch,
        // call-site and metadata complexity. This is an evaluation metric only.
        long score = structuralResistance(s);
        policy.put("SRA.score", String.valueOf(score));
        policy.put("SRA.basis", "exe=" + s.executables + ",branches=" + s.branchMethods
                + ",exceptions=" + s.exceptionMethods + ",calls=" + s.callSites + ",metadata=" + s.metadataObjects);
        policy.put("SRA.deltaInsns", String.valueOf(Math.max(0L, countInsn(graph) - beforePump)));

        // ACF: compatibility classification. Unknown dynamic behavior is kept
        // conservative rather than blindly transformed.
        policy.put("ACF.classification", compatibilityClass(s));
        policy.put("ACF.reflectionHints", String.valueOf(s.reflectionHints));
        policy.put("ACF.jniHints", String.valueOf(s.jniHints));
        policy.put("ACF.dynamicLoadHints", String.valueOf(s.dynLoadHints));
        policy.put("ACF.serializationHints", String.valueOf(s.serializationHints));

        // BDI: per-build structural and method/CGO fingerprints; unencrypted
        // fingerprints are diagnostics, not security proofs.
        long fp = fingerprint(graph);
        policy.put("BDI.structureFingerprint", Long.toHexString(fp));
        policy.put("BDI.methodFingerprint", Long.toHexString(methodFingerprint(graph)));
        policy.put("BDI.cfgFingerprint", Long.toHexString(cfgFingerprint(graph)));
        policy.put("BDI.callGraphFingerprint", Long.toHexString(callFingerprint(graph)));
        policy.put("applied.metric", String.valueOf(applied));

        Report report = new Report(graph, s, Long.toHexString(fp), policy);
        writeReport(workDir, report);
        return report;
    }

    private static Stats measure(ClassGraph g) {
        Stats s = new Stats();
        for (ClassNode cn : g.getClasses().values()) {
            s.objectStateClasses++;
            s.declaredFields += cn.fields == null ? 0 : cn.fields.size();
            s.kotlinClasses += cn.visibleAnnotations != null && hasKotlinMetadata(cn.visibleAnnotations) ? 1 : 0;
            s.innerClasses += cn.innerClasses == null ? 0 : cn.innerClasses.size();
            s.recordClasses += cn.recordComponents == null ? 0 : 1;
            s.moduleClasses += cn.module == null ? 0 : 1;
            s.signatures += cn.signature == null ? 0 : 1;
            s.sourceFiles += cn.sourceFile == null ? 0 : 1;
            s.annotations += cn.visibleAnnotations == null ? 0 : cn.visibleAnnotations.size();
            s.annotations += cn.invisibleAnnotations == null ? 0 : cn.invisibleAnnotations.size();
            for (MethodNode mn : cn.methods) {
                s.methods++;
                s.signatures += mn.signature == null ? 0 : 1;
                s.annotations += mn.visibleAnnotations == null ? 0 : mn.visibleAnnotations.size();
                s.annotations += mn.invisibleAnnotations == null ? 0 : mn.invisibleAnnotations.size();
                if (mn.instructions == null) continue;
                boolean branch = false;
                for (AbstractInsnNode ins = mn.instructions.getFirst(); ins != null; ins = ins.getNext()) {
                    int op = ins.getOpcode();
                    if (op >= 0) {
                        s.executables++;
                        if (op >= Opcodes.IFEQ && op <= Opcodes.IFNONNULL) branch = true;
                    }
                    if (ins instanceof org.objectweb.asm.tree.LineNumberNode) s.lineNumbers++;
                    if (ins instanceof org.objectweb.asm.tree.FieldInsnNode) s.fieldAccesses++;
                    if (ins instanceof MethodInsnNode) {
                        s.callSites++;
                        MethodInsnNode mi = (MethodInsnNode) ins;
                        if (mi.owner.startsWith("java/lang/reflect/")) s.reflectionHints++;
                        if (mi.owner.equals("java/lang/Class") && mi.name.equals("forName")) s.reflectionHints++;
                        if (mi.owner.startsWith("java/lang/invoke/")) s.dynCalls++;
                        if (mi.name.equals("load") || mi.name.equals("loadLibrary")) s.jniHints++;
                        if (mi.name.equals("setAccessible")) s.reflectionHints++;
                        if (mi.name.equals("newProxyInstance")) s.dynLoadHints++;
                        if (mi.name.equals("readObject") || mi.name.equals("writeObject")) s.serializationHints++;
                    }
                    if (ins instanceof InvokeDynamicInsnNode) s.dynCalls++;
                }
                if (branch) s.branchMethods++;
                if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) s.exceptionMethods++;
            }
        }
        return s;
    }

    private static boolean hasKotlinMetadata(List<org.objectweb.asm.tree.AnnotationNode> list) {
        for (org.objectweb.asm.tree.AnnotationNode a : list) if (a != null && "Lkotlin/Metadata;".equals(a.desc)) return true;
        return false;
    }

    private static Map<String, String> selectPolicy(ClassGraph g, ProtectionConfig cfg, Stats s) {
        Map<String, String> p = new LinkedHashMap<>();
        p.put("version", "NextGen20261220");
        p.put("strictMode", String.valueOf(cfg.isPumpStrictMode()));
        p.put("classes", String.valueOf(g.getClasses().size()));
        p.put("methods", String.valueOf(s.methods));
        return p;
    }

    private static String selectStrategy(ProtectionConfig cfg, Stats s, ClassGraph g) {
        if (s.dynCalls > 0 || s.reflectionHints > 0) return "CONSERVATIVE-DYNAMIC-HANDLING";
        if (s.exceptionMethods > 0) return "CFG-DISPATCHER-WITH-EXCEPTION-ISLANDS";
        if (g.getClasses().isEmpty()) return "NO-INPUT";
        return "CFG-DISPATCHER+MBA+METADATA";
    }

    private static String compatibilityClass(Stats s) {
        if (s.dynCalls > 0 || s.reflectionHints > 0 || s.jniHints > 0) return "CONDITIONAL";
        if (s.serializationHints > 0) return "CONDITIONAL";
        return "SAFE";
    }

    private static long structuralResistance(Stats s) {
        long score = s.executables * 2 + s.branchMethods * 17 + s.exceptionMethods * 13
                + s.callSites * 5 + s.metadataObjects * 3 + s.annotations * 2;
        return score;
    }

    private static long countInsn(ClassGraph g) {
        long n = 0;
        for (ClassNode cn : g.getClasses().values()) for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            for (AbstractInsnNode i = mn.instructions.getFirst(); i != null; i = i.getNext())
                if (i.getOpcode() >= 0) n++;
        }
        return n;
    }

    private static long metadataCount(ClassGraph g) {
        long n = 0;
        for (ClassNode cn : g.getClasses().values()) {
            n += cn.sourceFile == null ? 0 : 1;
            n += cn.visibleAnnotations == null ? 0 : cn.visibleAnnotations.size();
            n += cn.invisibleAnnotations == null ? 0 : cn.invisibleAnnotations.size();
            for (MethodNode mn : cn.methods) {
                n += mn.visibleAnnotations == null ? 0 : mn.visibleAnnotations.size();
                n += mn.invisibleAnnotations == null ? 0 : mn.invisibleAnnotations.size();
            }
        }
        return n;
    }

    private static boolean isReturnMethod(MethodNode mn) {
        for (AbstractInsnNode i = mn.instructions.getFirst(); i != null; i = i.getNext()) {
            int op = i.getOpcode();
            if (op >= Opcodes.IRETURN && op <= Opcodes.RETURN) return true;
        }
        return false;
    }

    private static long fingerprint(ClassGraph g) {
        long h = 0x9E3779B97F4A7C15L;
        List<String> names = new ArrayList<>(g.getClasses().keySet());
        java.util.Collections.sort(names);
        for (String name : names) {
            h ^= name.hashCode(); h *= 0x100000001B3L;
            ClassNode cn = g.getClasses().get(name);
            h ^= cn.access; h *= 0x100000001B3L;
            for (MethodNode m : cn.methods) {
                h ^= m.name.hashCode(); h *= 0x100000001B3L;
                h ^= m.desc == null ? 0 : m.desc.hashCode(); h *= 0x100000001B3L;
                h ^= m.instructions == null ? 0 : m.instructions.size(); h *= 0x100000001B3L;
            }
        }
        return h;
    }

    private static long methodFingerprint(ClassGraph g) {
        long h = 0xCBF29CE484222325L;
        for (ClassNode cn : g.getClasses().values()) for (MethodNode m : cn.methods) {
            h ^= (m.name + m.desc).hashCode(); h *= 0x100000001B3L;
            if (m.instructions != null) for (AbstractInsnNode i = m.instructions.getFirst(); i != null; i = i.getNext()) {
                if (i.getOpcode() >= 0) { h ^= i.getOpcode(); h *= 0x100000001B3L; }
            }
        }
        return h;
    }

    private static long cfgFingerprint(ClassGraph g) {
        long h = 0x9E3779B97F4A7C15L;
        for (ClassNode cn : g.getClasses().values()) for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            int blocks = 1;
            for (AbstractInsnNode i = mn.instructions.getFirst(); i != null; i = i.getNext()) {
                int op = i.getOpcode();
                if (op >= Opcodes.IFEQ && op <= Opcodes.IFNONNULL || op == Opcodes.GOTO
                        || op == Opcodes.TABLESWITCH || op == Opcodes.LOOKUPSWITCH) blocks += 2;
            }
            h ^= blocks; h *= 0x100000001B3L;
        }
        return h;
    }

    private static long callFingerprint(ClassGraph g) {
        long h = 0x9E3779B97F4A7C15L;
        for (ClassNode cn : g.getClasses().values()) for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            for (AbstractInsnNode i = mn.instructions.getFirst(); i != null; i = i.getNext()) {
                if (i instanceof MethodInsnNode) {
                    MethodInsnNode mi = (MethodInsnNode) i;
                    h ^= mi.owner.hashCode(); h *= 0x100000001B3L;
                    h ^= mi.name.hashCode(); h *= 0x100000001B3L;
                } else if (i instanceof InvokeDynamicInsnNode) {
                    h ^= i.getOpcode(); h *= 0x100000001B3L;
                }
            }
        }
        return h;
    }

    private static void writeReport(Path workDir, Report r) {
        if (workDir == null) return;
        try {
            Files.createDirectories(workDir);
            StringBuilder b = new StringBuilder();
            b.append("KBox Obfuscator NextGen20261220 Pump Analysis Report\n");
            b.append("=====================================================\n");
            b.append("classes=").append(r.classes).append(" methods=").append(r.methods)
                    .append(" executableInstructions=").append(r.executableInsns).append('\n');
            b.append("branchMethods=").append(r.branchMethods).append(" exceptionMethods=").append(r.exceptionMethods)
                    .append(" callSites=").append(r.callSites).append(" dynamicCalls=").append(r.dynCalls).append('\n');
            b.append("metadataObjects=").append(r.metadataObjects).append(" annotations=").append(r.annotationCount)
                    .append(" kotlinClasses=").append(r.kotlinClasses).append(" declaredFields=").append(r.declaredFields).append(" fieldAccesses=").append(r.fieldAccesses).append('\n');
            b.append("reflectionHints=").append(r.reflectionHints).append(" jniHints=").append(r.jniHints)
                    .append(" dynamicLoadHints=").append(r.dynLoadHints).append(" serializationHints=").append(r.serializationHints).append('\n');
            b.append("structureFingerprint=").append(r.structureFingerprint).append('\n');
            for (Map.Entry<String, String> e : r.policy.entrySet())
                b.append(e.getKey()).append("=").append(e.getValue()).append('\n');
            Files.write(workDir.resolve("pump-analysis-report.txt"), b.toString().getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            com.kbox.core.log.KBoxLog.warn(TAG, "Could not write pump analysis report: " + e.getMessage());
        }
    }
}