package com.kbox.isr.contract;

import com.kbox.isr.analysis.cfg.ControlFlowGraph;
import com.kbox.isr.analysis.effect.EffectIr;
import com.kbox.isr.analysis.effect.EffectKind;
import com.kbox.isr.analysis.effect.EffectSite;
import com.kbox.isr.analysis.effect.SideEffectClass;
import com.kbox.isr.analysis.identity.AllocationSite;
import com.kbox.isr.analysis.identity.IdentityIr;
import com.kbox.isr.analysis.identity.IdentityOperation;
import com.kbox.isr.frontend.IsrInstruction;
import com.kbox.isr.frontend.IsrMethod;
import com.kbox.isr.sdg.SdgBuilder;
import com.kbox.isr.sdg.SdgEdge;
import com.kbox.isr.sdg.SdgGraph;
import com.kbox.isr.sdg.SdgNode;

import java.nio.charset.Charset;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Canonical semantic summary of one method, derived from the P1 instruction
 * model and the P2/P3 analysis artifacts.
 *
 * <p>The digest is a list of named facts grouped into {@link Category} buckets
 * plus a SHA-256 over their canonical text. It records what is <em>measurable
 * from the model</em>; it does not evaluate the method, so a mismatch means
 * "preservation was not proven", never "behaviour is definitely broken".</p>
 *
 * <p>Facts are emitted in a fixed order and every set-valued fact is sorted, so
 * two analyses of the same method produce byte-identical canonical text.</p>
 */
public final class SemanticDigest {

    /** Whether the digest rests on an exact, usable model. */
    public enum Status {
        /** Exact instruction offsets, usable CFG and usable SDG. */
        OK,
        /** Abstract / native method: there is nothing to compare. */
        NO_CODE,
        /** The model could not be built exactly; the digest is not usable as proof. */
        INCOMPLETE
    }

    /** Bucket of a semantic fact; contracts enforce or observe whole buckets. */
    public enum Category {
        /** Method descriptor, semantic access flags, declared exceptions. */
        SIGNATURE,
        /** Exception table shape and throwing instruction count. */
        EXCEPTIONS,
        /** Effect kind / side-effect class profile and effect ordering. */
        EFFECT_PROFILE,
        /** Symbolic targets touched by effects and allocations. */
        EFFECT_TARGETS,
        /** Allocation and identity-operation profile. */
        IDENTITY_PROFILE,
        /** Instruction mix, local slots, block/loop shape. */
        CONTROL_SHAPE,
        /** Dependency-graph and coverage counters. */
        DEPENDENCY_SHAPE
    }

    /** One named semantic fact. */
    public static final class Fact {
        private final Category category;
        private final String id;
        private final String value;

        Fact(Category category, String id, String value) {
            this.category = category;
            this.id = id;
            this.value = value;
        }

        public Category getCategory() {
            return category;
        }

        /** Globally unique fact id inside one digest, e.g. {@code effect.VIRTUAL_CALL}. */
        public String getId() {
            return id;
        }

        public String getValue() {
            return value;
        }

        @Override
        public String toString() {
            return category + "|" + id + "|" + value;
        }
    }

    private static final Charset UTF8 = Charset.forName("UTF-8");

    private final String methodKey;
    private final Status status;
    private final List<Fact> facts;
    private final Map<String, Fact> factsById;
    private final String canonicalText;
    private final String hex;
    private final List<String> problems;

    private SemanticDigest(String methodKey, Status status, List<Fact> facts,
                           List<String> problems) {
        this.methodKey = methodKey;
        this.status = status;
        this.facts = Collections.unmodifiableList(new ArrayList<Fact>(facts));
        this.problems = Collections.unmodifiableList(new ArrayList<String>(problems));
        Map<String, Fact> byId = new LinkedHashMap<String, Fact>();
        for (int i = 0; i < this.facts.size(); i++) {
            Fact fact = this.facts.get(i);
            byId.put(fact.getId(), fact);
        }
        this.factsById = Collections.unmodifiableMap(byId);

        StringBuilder text = new StringBuilder();
        for (int i = 0; i < this.facts.size(); i++) {
            Fact fact = this.facts.get(i);
            if (i > 0) {
                text.append('\n');
            }
            text.append(fact.getCategory()).append('|')
                    .append(fact.getId()).append('|')
                    .append(fact.getValue());
        }
        this.canonicalText = text.toString();
        this.hex = sha256Hex(this.canonicalText);
    }

    /**
     * Builds every required analysis artifact for the method and then the
     * digest. Never throws for malformed bytecode: model failures become
     * {@link Status#INCOMPLETE}.
     */
    public static SemanticDigest of(IsrMethod method) {
        if (method == null) {
            throw new IllegalArgumentException("method is required");
        }
        ControlFlowGraph cfg = ControlFlowGraph.build(method);
        EffectIr effectIr = EffectIr.build(method);
        IdentityIr identityIr = IdentityIr.build(method, cfg);
        SdgGraph sdg = SdgBuilder.build(method);
        return of(method, cfg, effectIr, identityIr, sdg);
    }

    /** Digest of an already-built set of artifacts (keeps one analysis pass reusable). */
    public static SemanticDigest of(IsrMethod method, ControlFlowGraph cfg,
                                    EffectIr effectIr, IdentityIr identityIr,
                                    SdgGraph sdg) {
        if (method == null || cfg == null || effectIr == null
                || identityIr == null || sdg == null) {
            throw new IllegalArgumentException("method and all artifacts are required");
        }
        List<String> problems = new ArrayList<String>();
        boolean hasCode = method.hasCode() && !method.getInstructions().isEmpty();
        Status status;
        if (!hasCode) {
            status = Status.NO_CODE;
        } else if (!method.isBciExact() || !cfg.isUsable() || !sdg.isUsable()) {
            status = Status.INCOMPLETE;
            if (!method.isBciExact()) {
                problems.add("bytecode offsets are not exact");
            }
            if (!cfg.isUsable()) {
                problems.add("control-flow graph is " + cfg.getStatus());
            }
            if (!sdg.isUsable()) {
                problems.add("semantic dependency graph is " + sdg.getStatus());
            }
        } else {
            status = Status.OK;
        }

        List<Fact> facts = new ArrayList<Fact>();
        addSignature(facts, method);
        addExceptions(facts, method);
        addEffectProfile(facts, effectIr);
        addEffectTargets(facts, effectIr, identityIr);
        addIdentityProfile(facts, identityIr);
        addControlShape(facts, method, cfg);
        addDependencyShape(facts, cfg, sdg);

        return new SemanticDigest(method.getName() + method.getDescriptor(),
                status, facts, problems);
    }

    // ------------------------------------------------------------------
    // Fact groups
    // ------------------------------------------------------------------

    private static void addSignature(List<Fact> facts, IsrMethod method) {
        facts.add(new Fact(Category.SIGNATURE, "descriptor", method.getDescriptor()));
        facts.add(new Fact(Category.SIGNATURE, "access", accessFlags(method.getAccess())));
        facts.add(new Fact(Category.SIGNATURE, "declaredExceptions",
                joinSorted(method.getDeclaredExceptions())));
    }

    private static void addExceptions(List<Fact> facts, IsrMethod method) {
        List<String> handlerTypes = new ArrayList<String>();
        for (int i = 0; i < method.getExceptionTable().size(); i++) {
            IsrMethod.TryCatch entry = method.getExceptionTable().get(i);
            handlerTypes.add(entry.getType() == null ? "any" : entry.getType());
        }
        facts.add(new Fact(Category.EXCEPTIONS, "handlerTypes", joinSorted(handlerTypes)));
        facts.add(new Fact(Category.EXCEPTIONS, "tryCatchEntries",
                String.valueOf(method.getExceptionTable().size())));
        facts.add(new Fact(Category.EXCEPTIONS, "throwingInstructions",
                String.valueOf(method.getThrowingInstructionCount())));
    }

    private static void addEffectProfile(List<Fact> facts, EffectIr effectIr) {
        EffectKind[] kinds = EffectKind.values();
        for (int i = 0; i < kinds.length; i++) {
            facts.add(new Fact(Category.EFFECT_PROFILE, "effect." + kinds[i].name(),
                    String.valueOf(effectIr.getCount(kinds[i]))));
        }
        SideEffectClass[] classes = SideEffectClass.values();
        for (int i = 0; i < classes.length; i++) {
            facts.add(new Fact(Category.EFFECT_PROFILE, "sideEffect." + classes[i].name(),
                    String.valueOf(countSideEffect(effectIr, classes[i]))));
        }
        facts.add(new Fact(Category.EFFECT_PROFILE, "heuristicEffects",
                String.valueOf(effectIr.getHeuristicSiteCount())));
        facts.add(new Fact(Category.EFFECT_PROFILE, "throwingEffectSites",
                String.valueOf(effectIr.getThrowingSiteCount())));
        facts.add(new Fact(Category.EFFECT_PROFILE, "orderingLinks",
                String.valueOf(countOrderingLinks(effectIr))));
    }

    private static void addEffectTargets(List<Fact> facts, EffectIr effectIr,
                                         IdentityIr identityIr) {
        Set<String> fieldReads = new TreeSet<String>();
        Set<String> fieldWrites = new TreeSet<String>();
        Set<String> staticReads = new TreeSet<String>();
        Set<String> staticWrites = new TreeSet<String>();
        Set<String> calls = new TreeSet<String>();
        for (int i = 0; i < effectIr.getSites().size(); i++) {
            EffectSite site = effectIr.getSites().get(i);
            String target = target(site);
            switch (site.getKind()) {
                case FIELD_READ:
                    fieldReads.add(target);
                    break;
                case FIELD_WRITE:
                    fieldWrites.add(target);
                    break;
                case STATIC_FIELD_READ:
                    staticReads.add(target);
                    break;
                case STATIC_FIELD_WRITE:
                    staticWrites.add(target);
                    break;
                case VIRTUAL_CALL:
                case SPECIAL_CALL:
                case STATIC_CALL:
                case INTERFACE_CALL:
                case DYNAMIC_CALL:
                    calls.add(target);
                    break;
                default:
                    break;
            }
        }
        facts.add(new Fact(Category.EFFECT_TARGETS, "fieldReads", joinSorted(fieldReads)));
        facts.add(new Fact(Category.EFFECT_TARGETS, "fieldWrites", joinSorted(fieldWrites)));
        facts.add(new Fact(Category.EFFECT_TARGETS, "staticReads", joinSorted(staticReads)));
        facts.add(new Fact(Category.EFFECT_TARGETS, "staticWrites", joinSorted(staticWrites)));
        facts.add(new Fact(Category.EFFECT_TARGETS, "calls", joinSorted(calls)));

        Set<String> allocationTypes = new TreeSet<String>();
        for (int i = 0; i < identityIr.getAllocations().size(); i++) {
            AllocationSite allocation = identityIr.getAllocations().get(i);
            allocationTypes.add(String.valueOf(allocation.getType()));
        }
        facts.add(new Fact(Category.EFFECT_TARGETS, "allocationTypes",
                joinSorted(allocationTypes)));
        AllocationSite.Kind[] allocationKinds = AllocationSite.Kind.values();
        for (int i = 0; i < allocationKinds.length; i++) {
            facts.add(new Fact(Category.EFFECT_TARGETS,
                    "allocationKind." + allocationKinds[i].name(),
                    String.valueOf(countAllocationKind(identityIr, allocationKinds[i]))));
        }
    }

    private static void addIdentityProfile(List<Fact> facts, IdentityIr identityIr) {
        facts.add(new Fact(Category.IDENTITY_PROFILE, "allocations",
                String.valueOf(identityIr.getAllocationCount())));
        facts.add(new Fact(Category.IDENTITY_PROFILE, "nonEscaping",
                String.valueOf(identityIr.getProvenNonEscapingAllocationCount())));
        facts.add(new Fact(Category.IDENTITY_PROFILE, "identitySensitive",
                identityIr.isIdentitySensitive() ? "true" : "false"));
        IdentityOperation.Kind[] kinds = IdentityOperation.Kind.values();
        for (int i = 0; i < kinds.length; i++) {
            facts.add(new Fact(Category.IDENTITY_PROFILE,
                    "operation." + kinds[i].name(),
                    String.valueOf(countIdentityOperation(identityIr, kinds[i]))));
        }
        facts.add(new Fact(Category.IDENTITY_PROFILE, "heuristicOperations",
                String.valueOf(countHeuristicOperations(identityIr))));
    }

    private static void addControlShape(List<Fact> facts, IsrMethod method,
                                        ControlFlowGraph cfg) {
        List<IsrInstruction> instructions = method.getInstructions();
        facts.add(new Fact(Category.CONTROL_SHAPE, "instructions",
                String.valueOf(instructions.size())));
        IsrInstruction.Kind[] kinds = IsrInstruction.Kind.values();
        for (int i = 0; i < kinds.length; i++) {
            facts.add(new Fact(Category.CONTROL_SHAPE,
                    "instruction." + kinds[i].name(),
                    String.valueOf(countInstructionKind(instructions, kinds[i]))));
        }
        Set<String> slots = new TreeSet<String>();
        for (int i = 0; i < instructions.size(); i++) {
            int varIndex = instructions.get(i).getVarIndex();
            if (varIndex >= 0) {
                slots.add(String.valueOf(varIndex));
            }
        }
        facts.add(new Fact(Category.CONTROL_SHAPE, "localSlots", joinSorted(slots)));
        facts.add(new Fact(Category.CONTROL_SHAPE, "blocks",
                String.valueOf(cfg.getBlockCount())));
        facts.add(new Fact(Category.CONTROL_SHAPE, "reachableBlocks",
                String.valueOf(cfg.getReachableBlockCount())));
        facts.add(new Fact(Category.CONTROL_SHAPE, "backEdges",
                String.valueOf(cfg.getBackEdgeCount())));
        facts.add(new Fact(Category.CONTROL_SHAPE, "loop",
                cfg.hasLoop() ? "true" : "false"));
    }

    private static void addDependencyShape(List<Fact> facts, ControlFlowGraph cfg,
                                           SdgGraph sdg) {
        facts.add(new Fact(Category.DEPENDENCY_SHAPE, "cfgStatus", cfg.getStatus().name()));
        facts.add(new Fact(Category.DEPENDENCY_SHAPE, "sdgStatus", sdg.getStatus().name()));
        facts.add(new Fact(Category.DEPENDENCY_SHAPE, "sdgNodes",
                String.valueOf(sdg.getNodeCount())));
        SdgNode.Kind[] nodeKinds = SdgNode.Kind.values();
        for (int i = 0; i < nodeKinds.length; i++) {
            facts.add(new Fact(Category.DEPENDENCY_SHAPE,
                    "sdgNode." + nodeKinds[i].name(),
                    String.valueOf(sdg.getNodesOfKind(nodeKinds[i]).size())));
        }
        facts.add(new Fact(Category.DEPENDENCY_SHAPE, "sdgEdges",
                String.valueOf(sdg.getEdgeCount())));
        SdgEdge.Kind[] edgeKinds = SdgEdge.Kind.values();
        for (int i = 0; i < edgeKinds.length; i++) {
            facts.add(new Fact(Category.DEPENDENCY_SHAPE,
                    "sdgEdge." + edgeKinds[i].name(),
                    String.valueOf(sdg.getEdgeCount(edgeKinds[i]))));
        }
        SdgGraph.Coverage coverage = sdg.getCoverage();
        facts.add(new Fact(Category.DEPENDENCY_SHAPE, "coverage.instructionCount",
                String.valueOf(coverage.getInstructionCount())));
        facts.add(new Fact(Category.DEPENDENCY_SHAPE, "coverage.instructionNodes",
                String.valueOf(coverage.getInstructionNodes())));
        facts.add(new Fact(Category.DEPENDENCY_SHAPE, "coverage.effectSites",
                String.valueOf(coverage.getEffectSites())));
        facts.add(new Fact(Category.DEPENDENCY_SHAPE, "coverage.effectSitesMapped",
                String.valueOf(coverage.getEffectSitesMapped())));
        facts.add(new Fact(Category.DEPENDENCY_SHAPE, "coverage.localReadSites",
                String.valueOf(coverage.getLocalReadSites())));
        facts.add(new Fact(Category.DEPENDENCY_SHAPE, "coverage.localReadSitesWithDefinition",
                String.valueOf(coverage.getLocalReadSitesWithDefinition())));
        facts.add(new Fact(Category.DEPENDENCY_SHAPE, "coverage.protectedThrowingSites",
                String.valueOf(coverage.getProtectedThrowingSites())));
        facts.add(new Fact(Category.DEPENDENCY_SHAPE,
                "coverage.protectedThrowingSitesWithEdge",
                String.valueOf(coverage.getProtectedThrowingSitesWithEdge())));
        facts.add(new Fact(Category.DEPENDENCY_SHAPE, "coverage.allocationCount",
                String.valueOf(coverage.getAllocationCount())));
        facts.add(new Fact(Category.DEPENDENCY_SHAPE, "coverage.allocationsMapped",
                String.valueOf(coverage.getAllocationsMapped())));
        facts.add(new Fact(Category.DEPENDENCY_SHAPE, "coverage.identityOperationCount",
                String.valueOf(coverage.getIdentityOperationCount())));
        facts.add(new Fact(Category.DEPENDENCY_SHAPE, "coverage.identityOperationsMapped",
                String.valueOf(coverage.getIdentityOperationsMapped())));
    }

    // ------------------------------------------------------------------
    // Queries
    // ------------------------------------------------------------------

    public String getMethodKey() {
        return methodKey;
    }

    public Status getStatus() {
        return status;
    }

    public boolean isUsable() {
        return status == Status.OK;
    }

    public List<Fact> getFacts() {
        return facts;
    }

    public List<Fact> getFacts(Category category) {
        List<Fact> result = new ArrayList<Fact>();
        for (int i = 0; i < facts.size(); i++) {
            if (facts.get(i).getCategory() == category) {
                result.add(facts.get(i));
            }
        }
        return result;
    }

    /** Fact with the given id, or {@code null}. */
    public Fact getFact(String id) {
        return factsById.get(id);
    }

    /** Value of the given fact, or {@code null}. */
    public String getFactValue(String id) {
        Fact fact = factsById.get(id);
        return fact == null ? null : fact.getValue();
    }

    /** Canonical text the SHA-256 is computed over. */
    public String getCanonicalText() {
        return canonicalText;
    }

    /** Lower-case hex SHA-256 of {@link #getCanonicalText()}. */
    public String getHex() {
        return hex;
    }

    public List<String> getProblems() {
        return problems;
    }

    public String format() {
        StringBuilder sb = new StringBuilder();
        sb.append("DIGEST ").append(methodKey).append(' ').append(status)
                .append(" facts=").append(facts.size())
                .append(" sha256=").append(hex);
        for (int i = 0; i < problems.size(); i++) {
            sb.append("\n  ! ").append(problems.get(i));
        }
        return sb.toString();
    }

    @Override
    public String toString() {
        return format();
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    static String sha256Hex(String text) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] bytes = digest.digest(text.getBytes(UTF8));
            StringBuilder sb = new StringBuilder(bytes.length * 2);
            for (int i = 0; i < bytes.length; i++) {
                int value = bytes[i] & 0xFF;
                if (value < 0x10) {
                    sb.append('0');
                }
                sb.append(Integer.toHexString(value));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    private static String accessFlags(int access) {
        List<String> flags = new ArrayList<String>();
        if ((access & org.objectweb.asm.Opcodes.ACC_STATIC) != 0) {
            flags.add("STATIC");
        }
        if ((access & org.objectweb.asm.Opcodes.ACC_SYNCHRONIZED) != 0) {
            flags.add("SYNCHRONIZED");
        }
        if ((access & org.objectweb.asm.Opcodes.ACC_NATIVE) != 0) {
            flags.add("NATIVE");
        }
        if ((access & org.objectweb.asm.Opcodes.ACC_ABSTRACT) != 0) {
            flags.add("ABSTRACT");
        }
        if ((access & org.objectweb.asm.Opcodes.ACC_VARARGS) != 0) {
            flags.add("VARARGS");
        }
        if ((access & org.objectweb.asm.Opcodes.ACC_STRICT) != 0) {
            flags.add("STRICTFP");
        }
        return flags.isEmpty() ? "none" : joinSorted(flags);
    }

    private static String target(EffectSite site) {
        String owner = site.getOwner() == null ? "-" : site.getOwner();
        String name = site.getName() == null ? "-" : site.getName();
        String desc = site.getDescriptor() == null ? "-" : site.getDescriptor();
        return owner + "." + name + ":" + desc;
    }

    private static String joinSorted(java.util.Collection<String> values) {
        List<String> sorted = new ArrayList<String>(values);
        Collections.sort(sorted);
        if (sorted.isEmpty()) {
            return "none";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < sorted.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(sorted.get(i));
        }
        return sb.toString();
    }

    private static int countSideEffect(EffectIr effectIr, SideEffectClass wanted) {
        int n = 0;
        for (int i = 0; i < effectIr.getSites().size(); i++) {
            if (effectIr.getSites().get(i).getSideEffectClass() == wanted) {
                n++;
            }
        }
        return n;
    }

    private static int countOrderingLinks(EffectIr effectIr) {
        int n = 0;
        for (int i = 0; i < effectIr.getSites().size(); i++) {
            n += effectIr.getSites().get(i).getOrderingDependencies().size();
        }
        return n;
    }

    private static int countAllocationKind(IdentityIr identityIr,
                                           AllocationSite.Kind wanted) {
        int n = 0;
        for (int i = 0; i < identityIr.getAllocations().size(); i++) {
            if (identityIr.getAllocations().get(i).getKind() == wanted) {
                n++;
            }
        }
        return n;
    }

    private static int countIdentityOperation(IdentityIr identityIr,
                                              IdentityOperation.Kind wanted) {
        int n = 0;
        for (int i = 0; i < identityIr.getOperations().size(); i++) {
            if (identityIr.getOperations().get(i).getKind() == wanted) {
                n++;
            }
        }
        return n;
    }

    private static int countHeuristicOperations(IdentityIr identityIr) {
        int n = 0;
        for (int i = 0; i < identityIr.getOperations().size(); i++) {
            if (identityIr.getOperations().get(i).isHeuristic()) {
                n++;
            }
        }
        return n;
    }

    private static int countInstructionKind(List<IsrInstruction> instructions,
                                            IsrInstruction.Kind wanted) {
        int n = 0;
        for (int i = 0; i < instructions.size(); i++) {
            if (instructions.get(i).getKind() == wanted) {
                n++;
            }
        }
        return n;
    }
}
