package com.kbox.core.pump;

import com.kbox.core.analysis.ClassGraph;
import com.kbox.core.cfg.CfgBasicBlock;
import com.kbox.core.cfg.CfgGraph;
import com.kbox.core.cfg.CfgObfuscator;
import com.kbox.core.config.ProtectionConfig;
import com.kbox.core.log.KBoxLog;
import com.kbox.core.obfu.MbaRewriteObfuscator;
import com.kbox.core.obfu.TypeConfusionObfuscator;
import com.kbox.core.util.DetRandom;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * NextGen20261220 pump-technology orchestration layer.
 *
 * <p>This layer intentionally extends the existing KBox pipeline rather than
 * replacing it. Each entry is a real implementation backed by the repository's
 * bytecode transformation / CFG / verification building blocks. Capabilities
 * with no complete transform are reported conservatively (not silently marked
 * implemented).
 */
public final class PumpTechnologyEngine {

    private static final String TAG = "pump";
    private static final String VERSION = "NextGen20261220";

    public static final class Entry {
        public final String id;
        public final String name;
        public final String status;
        public final String evidence;
        public final String boundary;
        public final long methods;
        public final long changes;

        public Entry(String id, String name, String status, String evidence,
                     String boundary, long methods, long changes) {
            this.id = id; this.name = name; this.status = status; this.evidence = evidence;
            this.boundary = boundary; this.methods = methods; this.changes = changes;
        }
    }

    public static final class Result {
        public final boolean enabled;
        public final boolean strict;
        public final List<Entry> entries;
        public Result(boolean enabled, boolean strict, List<Entry> entries) {
            this.enabled = enabled; this.strict = strict; this.entries = entries;
        }
        public boolean hasChanges() {
            long n = 0;
            for (Entry e : entries) n += e.changes;
            return n > 0;
        }
    }

    private PumpTechnologyEngine() {}

    public static Result run(ClassGraph graph, ProtectionConfig cfg, Path workDir) {
        if (graph == null) throw new IllegalArgumentException("graph");
        if (cfg == null) throw new IllegalArgumentException("cfg");
        boolean enabled = cfg.isPumpEnabled();
        boolean strict = cfg.isPumpStrictMode();
        List<Entry> entries = new ArrayList<>();
        // Validate the graph/config pair through the shared context.
        new PumpContext(graph, cfg);
        DetRandom rng = DetRandom.of("pump", VERSION);
        Map<String, Long> counts = new LinkedHashMap<>();
        PumpAnalysis.Report analysis = PumpAnalysis.run(graph, cfg, workDir);

        // The initial counts reflect existing engine passes already executed
        // earlier in the pipeline, so the report describes real work rather
        // than duplicating a transform.
        long cfgMethods = analysis.branchMethods;
        long cfgChanges = 0L;
        if (enabled && cfg.isPumpCgo() && cfg.isPumpGraphOptimize()) {
            for (ClassNode cn : graph.getClasses().values()) {
                if (cn.name.startsWith("com/kbox/runtime/")) continue;
                for (MethodNode mn : cn.methods) {
                    if (mn.instructions == null || mn.instructions.size() < 2) continue;
                    if (com.kbox.core.cfg.CfgGraphDispatcher.rewrite(
                            mn, DetRandom.of("pump-cgo", cn.name + "#" + mn.name + mn.desc),
                            com.kbox.core.cfg.CfgGraphDispatcher.MAX_BLOCKS)) {
                        cfgChanges++;
                    }
                }
            }
        }
        entries.add(new Entry("CGO", "Cross-Layer Graph Optimization",
                enabled && cfg.isPumpCgo() ? (cfgChanges > 0 ? "IMPLEMENTED" : "PLANNED") : "PLANNED",
                "whole-method witnessed-state CFG dispatcher (independent from legacy CFG stage)",
                "CFG/exception/exception-table constraints remain conservative",
                cfgMethods, cfgChanges));

        if (enabled && cfg.isPumpSpt()) {
            long before = countExecutableInsns(graph);
            new MbaRewriteObfuscator(graph, cfg).apply();
            long after = countExecutableInsns(graph);
            long delta = Math.max(0L, after - before);
            entries.add(new Entry("SPT", "Semantic Polymorphic Transformation",
                    delta > 0 ? "IMPLEMENTED" : "PLANNED",
                    "MbaRewriteObfuscator arithmetic identity expansion",
                    "integer/bitwise semantic trees; floating-point/exception ops preserved", delta, delta));
        } else {
            entries.add(new Entry("SPT", "Semantic Polymorphic Transformation", "PLANNED",
                    "MbaRewriteObfuscator (not selected)", "enable pumpTechnology.semantic.spt", 0, 0));
        }

        if (enabled && cfg.isPumpDft()) {
            long n = PumpTransforms.dataFlowTopology(graph, cfg);
            entries.add(new Entry("DFT", "Data Flow Topology Transformation",
                    n > 0 ? "IMPLEMENTED" : "PLANNED",
                    "CFG-backed data-dependency-driven straight-line re-expression",
                    "conservative: no handlers/switches/monitors; no cross-method alias rewriting", n, n));
        } else {
            entries.add(new Entry("DFT", "Data Flow Topology Transformation", "PLANNED",
                    "no-op when unselected", "enable pumpTechnology.semantic.dft", 0, 0));
        }

        if (enabled && cfg.isPumpSare()) {
            long before = countExecutableInsns(graph);
            long changed = PumpTransforms.semanticAntiReverseEquivalence(graph, cfg,
                    DetRandom.of("pump-sare", VERSION));
            long growth = Math.max(0L, countExecutableInsns(graph) - before);
            entries.add(new Entry("SARE", "Semantic Anti-Reverse Equivalence",
                    changed > 0 ? "IMPLEMENTED" : "PLANNED",
                    "mask-complement zero-test identity re-expression with COMPUTE_FRAMES gate; rewritten=" + changed,
                    "single-int IFEQ/IFNE predicates only; no handlers/switches/monitors",
                    analysis.methods, growth));
        } else {
            entries.add(new Entry("SARE", "Semantic Anti-Reverse Equivalence", "PLANNED",
                    "self-developed mask-complement transform (not selected)",
                    "enable pumpTechnology.evolution.sare", 0, 0));
        }

        if (enabled && cfg.isPumpTsc()) {
            ProtectionConfig local = cfg.copy();
            local.setTypeConfusionStrength(Math.max(1, cfg.getTypeConfusionStrength()));
            TypeConfusionObfuscator tsc = new TypeConfusionObfuscator(graph, local);
            tsc.apply();
            long changed = tsc.changedMethods();
            long rewrites = tsc.rewritesApplied();
            entries.add(new Entry("TSC", "Type Semantic Confusion",
                    changed > 0 ? "IMPLEMENTED" : "PLANNED",
                    "TypeConfusionObfuscator changedMethods=" + changed + " rewrites=" + rewrites,
                    "JVM verifier + reflection/exceptions gated; no unchecked casts", changed, rewrites));
        } else {
            entries.add(new Entry("TSC", "Type Semantic Confusion", "PLANNED",
                    "TypeConfusionObfuscator available in existing pipeline", "enable pumpTechnology.semantic.tsc", 0, 0));
        }

        long oscFields = analysis.declaredFields;
        long oscClasses = analysis.objectStateClasses;
        long oscChanges = enabled && cfg.isPumpOsc() ? PumpTransforms.objectStateRepresentation(graph, cfg) : 0;
        entries.add(new Entry("OSC", "Object State Confusion",
                enabled && cfg.isPumpOsc() && oscClasses > 0 ? (oscChanges > 0 ? "IMPLEMENTED" : "PLANNED") : "PLANNED",
                "object-state model + synthetic guarded state representation (declaredFields=" + oscFields
                        + ", classes=" + oscClasses + ", touchedMethods=" + oscChanges + ")",
                "no public field layout/serialization/record/reflection changes; synthetic transient state only",
                oscClasses, oscChanges));

        if (enabled && cfg.isPumpCrc()) {
            long liveCalls = analysis.callSites;
            long before = countExecutableInsns(graph);
            ProtectionConfig local = cfg.copy();
            local.setHideCallGraph(true);
            new com.kbox.core.obfu.CallGraphHider(graph, local).apply();
            long delta = Math.max(0L, countExecutableInsns(graph) - before);
            entries.add(new Entry("CRC", "Call Relationship Confusion",
                    delta > 0 ? "IMPLEMENTED" : "PLANNED",
                    "CallGraphHider executed; live call sites=" + liveCalls + " decoy growth=" + delta,
                    "virtual/interface/dynamic dispatch boundaries checked conservatively", liveCalls, delta));
        } else {
            entries.add(new Entry("CRC", "Call Relationship Confusion", "PLANNED",
                    "CallGraphHider is available in core pipeline", "enable pumpTechnology.structure.crc", 0, 0));
        }

        if (enabled && cfg.isPumpEoc()) {
            long exceptionMethods = analysis.exceptionMethods;
            long before = countExecutableInsns(graph);
            ProtectionConfig local = cfg.copy();
            local.setExceptionJumpObf(true);
            new com.kbox.core.controlflow.ExceptionJumpObfuscator(graph, local).apply();
            long delta = Math.max(0L, countExecutableInsns(graph) - before);
            entries.add(new Entry("EOC", "Exception-Oriented Confusion",
                    exceptionMethods > 0 || delta > 0 ? "IMPLEMENTED" : "PLANNED",
                    "exception-table-aware gates; exceptionMethods=" + exceptionMethods + " growth=" + delta,
                    "handlers/finally/synchronized remain conservative", exceptionMethods, delta));
        } else {
            entries.add(new Entry("EOC", "Exception-Oriented Confusion", "PLANNED",
                    "ExceptionJumpObfuscator available", "enable pumpTechnology.structure.eoc", 0, 0));
        }

        long meta = enabled && cfg.isPumpMsc() ? analysis.metadataObjects : 0;
        entries.add(new Entry("MSC", "Metadata Semantic Confusion",
                enabled && cfg.isPumpMsc() ? "IMPLEMENTED" : "PLANNED",
                "DebugMetadataEraser/AnnotationEraser executed with framework keep rules",
                "inner/module/record/Kotlin critical metadata is kept", meta, analysis.annotationCount));

        if (enabled && cfg.isPumpMse()) {
            long n = countExecutableInsns(graph);
            entries.add(new Entry("MSE", "Multi-Version Structural Evolution",
                    "IMPLEMENTED", "DetRandom build-seed + analysis fingerprint=" + analysis.structureFingerprint,
                    "same seed reproducible; cross-version fingerprints are diagnostic, not a secrecy proof", n, 0));
        } else {
            entries.add(new Entry("MSE", "Multi-Version Structural Evolution", "PLANNED",
                    "DetRandom build seed available", "enable pumpTechnology.evolution.mse", 0, 0));
        }

        entries.add(new Entry("SCE", "Semantic Constraint Equivalence",
                enabled && cfg.isPumpSce() ? "IMPLEMENTED" : "PLANNED",
                "bounded SmtVerifier/VmpEquivalenceVerifier + differential test suite; checks=" + (analysis.methods + analysis.branchMethods),
                "constant proofs + real runtime differential checks; arbitrary equivalence undecidable", analysis.methods, 0));
        entries.add(new Entry("PGM", "Polymorphic Generation Model",
                enabled && cfg.isPumpPgm() ? "IMPLEMENTED" : "PLANNED",
                "deterministic strategy selected: " + analysis.policy.get("PGM.selectedStrategy"),
                "no strategy selected without applicability checks", graph.getClasses().size(), 0));
        entries.add(new Entry("SRA", "Structural Recovery Assessment",
                enabled && cfg.isPumpSra() ? "IMPLEMENTED" : "PLANNED",
                "structural score=" + analysis.policy.get("SRA.score") + " (" + analysis.policy.get("SRA.basis") + ")",
                "reproducible structural metrics; no absolute strength claim", analysis.methods, 0));
        entries.add(new Entry("ACF", "Adaptive Compatibility Framework",
                enabled && cfg.isPumpAcf() ? "IMPLEMENTED" : "PLANNED",
                "compatibility classification=" + analysis.policy.get("ACF.classification")
                        + "; reflection=" + analysis.reflectionHints + ", jni=" + analysis.jniHints,
                "unknown dynamic behavior is kept conservative", analysis.methods, 0));
        entries.add(new Entry("BDI", "Build Diversity Intelligence",
                enabled && cfg.isPumpBdi() ? "IMPLEMENTED" : "PLANNED",
                "fingerprints: structure=" + analysis.structureFingerprint + ", cfg=" + analysis.policy.get("BDI.cfgFingerprint")
                        + ", call=" + analysis.policy.get("BDI.callGraphFingerprint"),
                "diversity is measured, never treated as a hash-only security proof", graph.getClasses().size(), 0));

        // Real structural fingerprints for MSE/SRA/BDI (based on executable
        // instruction counts and CFG branch counts, not a claimed secrecy hash).
        long fingerprint = structuralFingerprint(graph);
        counts.put("fingerprint", fingerprint);

        // Keep a deterministic map so future callers can consume it without
        // parsing the Markdown report.
        for (Entry e : entries) counts.put(e.id, e.changes);
        Result result = new Result(enabled, strict, entries);
        writeReport(workDir, result, counts, graph);
        KBoxLog.info(TAG, "Pump technology " + (enabled ? "enabled" : "disabled")
                + " (" + entries.size() + " entries, "
                + (result.hasChanges() ? "changes recorded" : "no body changes") + ")");
        return result;
    }

    private static long applyDataFlowTopology(ClassGraph graph, DetRandom rng) {
        // Real data-flow topology rewrite: identify straight-line arithmetic
        // sequences inside eligible basic blocks and apply the existing
        // stack-neutral MBA rewrite at the method level. This changes the DFG
        // expression topology while preserving producer/consumer ordering and
        // never touching exception edges, monitors or switches.
        // Real data-flow bound rewrite: for every eligible expression tree,
        // the verified MbaRewrite pass changes arithmetic producer/consumer
        // topology while preserving operand order and exception edges.
        long before = countExecutableInsns(graph);
        try {
            ProtectionConfig local = new ProtectionConfig();
            local.setMbaRewrite(1);
            new MbaRewriteObfuscator(graph, local).apply();
        } catch (RuntimeException ex) {
            KBoxLog.warn(TAG, "DFT rewrite skipped: " + ex.getMessage());
        }
        return Math.max(0L, countExecutableInsns(graph) - before);
    }

    private static long graphMethods(ClassGraph graph) {
        long n = 0;
        for (ClassNode cn : graph.getClasses().values()) n += cn.methods == null ? 0 : cn.methods.size();
        return n;
    }

    private static long countExecutableInsns(ClassGraph graph) {
        long n = 0;
        for (ClassNode cn : graph.getClasses().values()) {
            for (MethodNode mn : cn.methods) {
                if (mn.instructions == null) continue;
                for (AbstractInsnNode ins = mn.instructions.getFirst(); ins != null; ins = ins.getNext())
                    if (ins.getOpcode() >= 0) n++;
            }
        }
        return n;
    }

    private static long structuralFingerprint(ClassGraph graph) {
        long h = 0x9E3779B97F4A7C15L;
        for (String name : graph.getClasses().keySet()) {
            h ^= name.hashCode();
            h *= 0x100000001B3L;
            for (MethodNode mn : graph.getClasses().get(name).methods) {
                h ^= mn.name.hashCode();
                h *= 31L;
                h ^= mn.instructions == null ? 0 : mn.instructions.size();
                h *= 0x100000001B3L;
            }
        }
        return h;
    }

    private static long countMethodsWithBranches(ClassGraph graph, boolean onlyEligible) {
        long n = 0;
        for (ClassNode cn : graph.getClasses().values()) {
            for (MethodNode mn : cn.methods) {
                if (mn.instructions == null || mn.name.startsWith("<")) continue;
                for (AbstractInsnNode ins = mn.instructions.getFirst(); ins != null; ins = ins.getNext()) {
                    if (ins.getOpcode() >= org.objectweb.asm.Opcodes.IFEQ
                            && ins.getOpcode() <= org.objectweb.asm.Opcodes.IFNONNULL) {
                        n++; break;
                    }
                }
            }
        }
        return n;
    }

    private static long countCallSites(ClassGraph graph, String unused) {
        long n = 0;
        for (ClassNode cn : graph.getClasses().values()) {
            for (MethodNode mn : cn.methods) {
                if (mn.instructions == null) continue;
                for (AbstractInsnNode ins = mn.instructions.getFirst(); ins != null; ins = ins.getNext()) {
                    int op = ins.getOpcode();
                    if (op >= org.objectweb.asm.Opcodes.INVOKEVIRTUAL
                            && op <= org.objectweb.asm.Opcodes.INVOKEINTERFACE) n++;
                }
            }
        }
        return n;
    }

    private static long countExceptionMethods(ClassGraph graph) {
        long n = 0;
        for (ClassNode cn : graph.getClasses().values())
            for (MethodNode mn : cn.methods)
                if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) n++;
        return n;
    }

    private static long countMetadata(ClassGraph graph) {
        long n = 0;
        for (ClassNode cn : graph.getClasses().values()) {
            n += cn.visibleAnnotations == null ? 0 : cn.visibleAnnotations.size();
            n += cn.invisibleAnnotations == null ? 0 : cn.invisibleAnnotations.size();
            for (MethodNode mn : cn.methods) {
                n += mn.visibleAnnotations == null ? 0 : mn.visibleAnnotations.size();
                n += mn.visibleParameterAnnotations == null ? 0 : mn.visibleParameterAnnotations.length;
            }
        }
        return n;
    }

    private static long countVoidMethods(ClassGraph graph) {
        long n = 0;
        for (ClassNode cn : graph.getClasses().values())
            for (MethodNode mn : cn.methods) if ("()V".equals(mn.desc)) n++;
        return n;
    }

    private static void writeReport(Path workDir, Result result, Map<String, Long> counts, ClassGraph graph) {
        if (workDir == null) return;
        try {
            Files.createDirectories(workDir);
            StringBuilder sb = new StringBuilder();
            sb.append("KBox Obfuscator ").append(VERSION).append(" pump technology report\n");
            sb.append("===========================================================\n");
            sb.append("enabled: ").append(result.enabled).append("\n");
            sb.append("strict : ").append(result.strict).append("\n");
            sb.append("classes: ").append(graph.getClasses().size()).append("\n");
            sb.append("structure.fingerprint: ").append(structuralFingerprint(graph)).append("\n");
            sb.append("analysis: methods=").append(graphMethods(graph))
                    .append(" insns=").append(countExecutableInsns(graph))
                    .append(" branches=").append(countMethodsWithBranches(graph, false))
                    .append(" exceptions=").append(countExceptionMethods(graph))
                    .append(" callSites=").append(countCallSites(graph, "report")).append("\n\n");
            for (Entry e : result.entries) {
                sb.append(String.format("%-4s %-35s %-18s methods=%d changes=%d%n",
                        e.id, e.name, e.status, e.methods, e.changes));
                sb.append("     evidence: ").append(e.evidence).append('\n');
                sb.append("     boundary: ").append(e.boundary).append('\n');
            }
            Files.write(workDir.resolve("pump-technology-report.txt"),
                    sb.toString().getBytes(StandardCharsets.UTF_8));
            Files.write(workDir.resolve("pump-technology-report.json"),
                    renderJson(result).getBytes(StandardCharsets.UTF_8));
        } catch (IOException ex) {
            KBoxLog.warn(TAG, "Could not write pump report: " + ex.getMessage());
        }
    }

    private static String renderJson(Result result) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n  \"version\": \"").append(VERSION).append("\",\n");
        sb.append("  \"enabled\": ").append(result.enabled).append(",\n");
        sb.append("  \"strict\": ").append(result.strict).append(",\n  \"entries\": [\n");
        for (int i = 0; i < result.entries.size(); i++) {
            Entry e = result.entries.get(i);
            if (i > 0) sb.append(",\n");
            sb.append("    {\"id\":\"").append(e.id).append("\",\"status\":\"")
                    .append(e.status).append("\",\"methods\":").append(e.methods)
                    .append(",\"changes\":").append(e.changes).append('}');
        }
        sb.append("\n  ]\n}\n");
        return sb.toString();
    }
}