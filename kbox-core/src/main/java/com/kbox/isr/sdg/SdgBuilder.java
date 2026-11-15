package com.kbox.isr.sdg;

import com.kbox.isr.analysis.cfg.BasicBlock;
import com.kbox.isr.analysis.cfg.CfgEdge;
import com.kbox.isr.analysis.cfg.ControlFlowGraph;
import com.kbox.isr.analysis.cfg.PostDominators;
import com.kbox.isr.analysis.effect.EffectIr;
import com.kbox.isr.analysis.effect.EffectKind;
import com.kbox.isr.analysis.effect.EffectSite;
import com.kbox.isr.analysis.identity.AllocationSite;
import com.kbox.isr.analysis.identity.IdentityIr;
import com.kbox.isr.analysis.identity.IdentityOperation;
import com.kbox.isr.analysis.type.IsrType;
import com.kbox.isr.frontend.IsrInstruction;
import com.kbox.isr.frontend.IsrMethod;

import org.objectweb.asm.Opcodes;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Builds the semantic dependency graph of one method.
 *
 * <p>Five dependency families are produced, each from facts the P1/P2 layers
 * already established:</p>
 * <ul>
 *   <li><b>data (locals)</b>: reaching definitions over the CFG, including
 *       parameters as entry definitions; the intra-block portion is resolved
 *       instruction by instruction, so a use sees exactly the definitions that
 *       reach it;</li>
 *   <li><b>data (memory)</b>: fields and statics use the exact symbolic target
 *       known from the effect IR; arrays collapse into one symbolic location
 *       because two arrays may alias without points-to information;</li>
 *   <li><b>control</b>: block-level dependencies computed from the
 *       post-dominator tree (Ferrante-Ottenstein-Warren walk); each edge runs
 *       from the branch instruction to the first instruction of the dependent
 *       block;</li>
 *   <li><b>effect order</b>: same-target effect ordering from the effect IR
 *       plus a conservative program-order chain over all array accesses;</li>
 *   <li><b>identity</b>: allocation to identity-sensitive operation when the
 *       allocation precedes the operation, or unconditionally when the method
 *       contains a loop;</li>
 *   <li><b>exception</b>: every throwing instruction inside a protected range
 *       to the handler entry instruction, carrying the caught type.</li>
 * </ul>
 *
 * <p>The builder never throws for malformed input and never fabricates an edge
 * without an evidence string. When the CFG is not usable it returns a graph
 * whose status is {@link SdgGraph.Status#UNUSABLE_CFG} and whose node/edge
 * sets are empty.</p>
 */
public final class SdgBuilder {

    private final IsrMethod method;
    private final ControlFlowGraph cfg;
    private final EffectIr effectIr;
    private final IdentityIr identityIr;
    private final String methodKey;

    private final List<SdgNode> nodes = new ArrayList<SdgNode>();
    private final List<SdgEdge> edges = new ArrayList<SdgEdge>();
    private final Set<String> edgeKeys = new HashSet<String>();
    private final Map<Integer, Integer> instructionNodeIds =
            new HashMap<Integer, Integer>();
    private final Map<String, Integer> memoryNodeIds =
            new LinkedHashMap<String, Integer>();
    private final Map<Integer, Integer> slotOfDefinition =
            new HashMap<Integer, Integer>();
    private final List<String> problems = new ArrayList<String>();
    private final SdgGraph.Coverage coverage = new SdgGraph.Coverage();

    private SdgBuilder(IsrMethod method) {
        this.method = method;
        this.methodKey = method.getName() + method.getDescriptor();
        this.cfg = ControlFlowGraph.build(method);
        this.effectIr = EffectIr.build(method);
        this.identityIr = IdentityIr.build(method, cfg);
    }

    /** Builds the graph of one method; never throws for malformed input. */
    public static SdgGraph build(IsrMethod method) {
        return new SdgBuilder(method).buildInternal();
    }

    private SdgGraph buildInternal() {
        if (!method.hasCode() || method.getInstructions().isEmpty()) {
            problems.add("method has no code; semantic dependency graph is empty");
            return new SdgGraph(methodKey, SdgGraph.Status.NO_CODE, problems,
                    nodes, edges, coverage);
        }
        coverage.instructionCount = method.getInstructions().size();

        if (!method.isBciExact() || !cfg.isUsable()) {
            problems.add("control-flow graph is " + cfg.getStatus()
                    + "; dependencies are not built");
            return new SdgGraph(methodKey, SdgGraph.Status.UNUSABLE_CFG, problems,
                    nodes, edges, coverage);
        }
        for (int i = 0; i < cfg.getProblems().size(); i++) {
            problems.add("cfg: " + cfg.getProblems().get(i));
        }

        addNode(SdgNode.Kind.METHOD_ENTRY, -1, -1, -1, null, null, null,
                "method entry");
        buildParameters();
        buildInstructionNodes();
        buildLocalDataFlow();
        buildMemoryDependencies();
        buildEffectOrdering();
        buildIdentityDependencies();
        buildExceptionDependencies();
        buildControlDependencies();

        coverage.instructionNodes = instructionNodeIds.size();
        return new SdgGraph(methodKey, SdgGraph.Status.OK, problems,
                nodes, edges, coverage);
    }

    // ------------------------------------------------------------------
    // Nodes
    // ------------------------------------------------------------------

    private int addNode(SdgNode.Kind kind, int bci, int blockId, int varIndex,
                        String owner, String name, String descriptor,
                        String label) {
        int id = nodes.size();
        nodes.add(new SdgNode(id, kind, methodKey, bci, blockId, varIndex,
                owner, name, descriptor, label));
        return id;
    }

    private void buildParameters() {
        boolean isStatic = (method.getAccess() & Opcodes.ACC_STATIC) != 0;
        int slot = 0;
        if (!isStatic) {
            int id = addNode(SdgNode.Kind.PARAMETER, -1, -1, 0, null, "this",
                    "Lthis;", "this:v0");
            slotOfDefinition.put(Integer.valueOf(id), Integer.valueOf(0));
            slot = 1;
        }
        IsrType.MethodDescriptor descriptor =
                IsrType.parseMethodDescriptor(method.getDescriptor());
        if (!descriptor.isValid()) {
            problems.add("method descriptor cannot be parsed: "
                    + method.getDescriptor());
            return;
        }
        for (int i = 0; i < descriptor.getParameterTypes().size(); i++) {
            IsrType type = descriptor.getParameterTypes().get(i);
            int id = addNode(SdgNode.Kind.PARAMETER, -1, -1, slot, null,
                    "p" + slot, type.getDescriptor(),
                    "p" + slot + ":" + type.getDescriptor());
            slotOfDefinition.put(Integer.valueOf(id), Integer.valueOf(slot));
            slot += type.getSlots();
        }
    }

    private void buildInstructionNodes() {
        List<IsrInstruction> instructions = method.getInstructions();
        for (int i = 0; i < instructions.size(); i++) {
            IsrInstruction ins = instructions.get(i);
            BasicBlock block = cfg.getBlockAtBci(ins.getBci());
            int blockId = block == null ? -1 : block.getId();
            int id = addNode(SdgNode.Kind.INSTRUCTION, ins.getBci(), blockId,
                    ins.getVarIndex(), ins.getOwner(), ins.getName(),
                    ins.getDesc(), ins.describe());
            instructionNodeIds.put(Integer.valueOf(ins.getBci()),
                    Integer.valueOf(id));
        }
    }

    private int memoryNode(SdgNode.Kind kind, String key, String owner,
                           String name, String descriptor, String label) {
        Integer existing = memoryNodeIds.get(key);
        if (existing != null) {
            return existing.intValue();
        }
        int id = addNode(kind, -1, -1, -1, owner, name, descriptor, label);
        memoryNodeIds.put(key, Integer.valueOf(id));
        return id;
    }

    private int instanceFieldNode(EffectSite site) {
        String key = "F:" + site.getOwner() + "." + site.getName()
                + ":" + site.getDescriptor();
        return memoryNode(SdgNode.Kind.FIELD, key, site.getOwner(),
                site.getName(), site.getDescriptor(),
                "instance:" + site.getOwner() + "." + site.getName());
    }

    private int staticFieldNode(EffectSite site) {
        String key = "S:" + site.getOwner() + "." + site.getName()
                + ":" + site.getDescriptor();
        return memoryNode(SdgNode.Kind.STATIC_FIELD, key, site.getOwner(),
                site.getName(), site.getDescriptor(),
                "static:" + site.getOwner() + "." + site.getName());
    }

    private int arrayNode() {
        return memoryNode(SdgNode.Kind.ARRAY, "A:*", null, "*", null,
                "array:*");
    }

    private void addEdge(int sourceId, int targetId, SdgEdge.Kind kind,
                         String evidence) {
        if (sourceId < 0 || targetId < 0) {
            problems.add("dropped " + kind + " edge between invalid node ids "
                    + sourceId + " and " + targetId);
            return;
        }
        String key = sourceId + "|" + targetId + "|" + kind + "|" + evidence;
        if (edgeKeys.add(key)) {
            edges.add(new SdgEdge(sourceId, targetId, kind, evidence));
        }
    }

    private int nodeIdAt(int bci) {
        Integer id = instructionNodeIds.get(Integer.valueOf(bci));
        return id == null ? -1 : id.intValue();
    }

    // ------------------------------------------------------------------
    // Local-variable data flow
    // ------------------------------------------------------------------

    private void buildLocalDataFlow() {
        List<BasicBlock> blocks = cfg.getBlocks();
        BasicBlock entry = cfg.getEntryBlock();

        Map<Integer, Map<Integer, Integer>> exitDefs =
                new HashMap<Integer, Map<Integer, Integer>>();
        Map<Integer, Set<Integer>> killedSlots =
                new HashMap<Integer, Set<Integer>>();
        for (int b = 0; b < blocks.size(); b++) {
            BasicBlock block = blocks.get(b);
            if (!block.isReachable()) {
                continue;
            }
            Map<Integer, Integer> lastBySlot = new LinkedHashMap<Integer, Integer>();
            Set<Integer> killed = new TreeSet<Integer>();
            List<IsrInstruction> instructions = block.getInstructions();
            for (int i = 0; i < instructions.size(); i++) {
                IsrInstruction ins = instructions.get(i);
                if (isDefinition(ins)) {
                    int slot = ins.getVarIndex();
                    int nodeId = nodeIdAt(ins.getBci());
                    if (slot < 0 || nodeId < 0) {
                        continue;
                    }
                    lastBySlot.put(Integer.valueOf(slot), Integer.valueOf(nodeId));
                    killed.add(Integer.valueOf(slot));
                    slotOfDefinition.put(Integer.valueOf(nodeId),
                            Integer.valueOf(slot));
                }
            }
            exitDefs.put(Integer.valueOf(block.getId()), lastBySlot);
            killedSlots.put(Integer.valueOf(block.getId()), killed);
        }

        Map<Integer, TreeSet<Integer>> in =
                new HashMap<Integer, TreeSet<Integer>>();
        Map<Integer, TreeSet<Integer>> out =
                new HashMap<Integer, TreeSet<Integer>>();
        for (int b = 0; b < blocks.size(); b++) {
            BasicBlock block = blocks.get(b);
            if (!block.isReachable()) {
                continue;
            }
            in.put(Integer.valueOf(block.getId()), new TreeSet<Integer>());
            out.put(Integer.valueOf(block.getId()), new TreeSet<Integer>());
        }

        TreeSet<Integer> entryDefinitions = new TreeSet<Integer>();
        for (Map.Entry<Integer, Integer> def : slotOfDefinition.entrySet()) {
            if (nodes.get(def.getKey().intValue()).getKind()
                    == SdgNode.Kind.PARAMETER) {
                entryDefinitions.add(def.getKey());
            }
        }
        if (entry != null) {
            TreeSet<Integer> entryIn = in.get(Integer.valueOf(entry.getId()));
            if (entryIn == null) {
                entryIn = new TreeSet<Integer>();
                in.put(Integer.valueOf(entry.getId()), entryIn);
            }
            entryIn.addAll(entryDefinitions);
        }

        boolean changed = true;
        int guard = 0;
        while (changed && guard++ <= 1000) {
            changed = false;
            for (int b = 0; b < blocks.size(); b++) {
                BasicBlock block = blocks.get(b);
                if (!block.isReachable()) {
                    continue;
                }
                TreeSet<Integer> newIn = new TreeSet<Integer>();
                List<CfgEdge> incoming = block.getIncomingEdges();
                for (int e = 0; e < incoming.size(); e++) {
                    CfgEdge edge = incoming.get(e);
                    TreeSet<Integer> predOut =
                            out.get(Integer.valueOf(edge.getSourceBlockId()));
                    if (predOut != null) {
                        newIn.addAll(predOut);
                    }
                }
                if (entry != null && block.getId() == entry.getId()) {
                    newIn.addAll(entryDefinitions);
                }
                TreeSet<Integer> currentIn =
                        in.get(Integer.valueOf(block.getId()));
                if (!currentIn.equals(newIn)) {
                    currentIn.clear();
                    currentIn.addAll(newIn);
                    changed = true;
                }
                TreeSet<Integer> currentOut =
                        out.get(Integer.valueOf(block.getId()));
                TreeSet<Integer> newOut = transfer(newIn,
                        exitDefs.get(Integer.valueOf(block.getId())),
                        killedSlots.get(Integer.valueOf(block.getId())));
                if (!currentOut.equals(newOut)) {
                    currentOut.clear();
                    currentOut.addAll(newOut);
                    changed = true;
                }
            }
        }

        for (int b = 0; b < blocks.size(); b++) {
            BasicBlock block = blocks.get(b);
            if (!block.isReachable()) {
                continue;
            }
            TreeSet<Integer> current = new TreeSet<Integer>(
                    in.get(Integer.valueOf(block.getId())));
            List<IsrInstruction> instructions = block.getInstructions();
            for (int i = 0; i < instructions.size(); i++) {
                IsrInstruction ins = instructions.get(i);
                int nodeId = nodeIdAt(ins.getBci());
                int useSlot = useSlot(ins);
                if (useSlot >= 0 && nodeId >= 0) {
                    coverage.localReadSites++;
                    boolean defined = false;
                    for (Integer definition : current) {
                        if (definition.intValue() == nodeId) {
                            // A read-modify-write instruction (IINC) can see the
                            // definition issued by its own previous iteration
                            // through the back edge. A static self edge is not a
                            // dependency, so it is not emitted.
                            continue;
                        }
                        Integer definitionSlot = slotOfDefinition.get(definition);
                        if (definitionSlot != null
                                && definitionSlot.intValue() == useSlot) {
                            addEdge(definition.intValue(), nodeId,
                                    SdgEdge.Kind.DATA_LOCAL,
                                    "local v" + useSlot
                                            + " reaching definition at bci "
                                            + ins.getBci());
                            defined = true;
                        }
                    }
                    if (defined) {
                        coverage.localReadSitesWithDefinition++;
                    } else {
                        problems.add("local v" + useSlot + " read at bci "
                                + ins.getBci() + " has no reaching definition");
                    }
                }
                if (isDefinition(ins)) {
                    int slot = ins.getVarIndex();
                    removeDefinitionsOfSlot(current, slot);
                    if (nodeId >= 0) {
                        current.add(Integer.valueOf(nodeId));
                        slotOfDefinition.put(Integer.valueOf(nodeId),
                                Integer.valueOf(slot));
                    }
                }
            }
        }
    }

    private TreeSet<Integer> transfer(TreeSet<Integer> in,
                                      Map<Integer, Integer> blockExitDefs,
                                      Set<Integer> blockKilledSlots) {
        TreeSet<Integer> result = new TreeSet<Integer>(in);
        List<Integer> snapshot = new ArrayList<Integer>(result);
        for (int i = 0; i < snapshot.size(); i++) {
            Integer definition = snapshot.get(i);
            Integer slot = slotOfDefinition.get(definition);
            if (slot != null && blockKilledSlots != null
                    && blockKilledSlots.contains(slot)) {
                result.remove(definition);
            }
        }
        if (blockExitDefs != null) {
            result.addAll(blockExitDefs.values());
        }
        return result;
    }

    private void removeDefinitionsOfSlot(Set<Integer> definitions, int slot) {
        List<Integer> snapshot = new ArrayList<Integer>(definitions);
        for (int i = 0; i < snapshot.size(); i++) {
            Integer definition = snapshot.get(i);
            Integer definitionSlot = slotOfDefinition.get(definition);
            if (definitionSlot != null && definitionSlot.intValue() == slot) {
                definitions.remove(definition);
            }
        }
    }

    private static boolean isDefinition(IsrInstruction ins) {
        int op = ins.getOpcode();
        return (op >= Opcodes.ISTORE && op <= Opcodes.ASTORE)
                || op == Opcodes.IINC;
    }

    private static int useSlot(IsrInstruction ins) {
        int op = ins.getOpcode();
        if ((op >= Opcodes.ILOAD && op <= Opcodes.ALOAD)
                || op == Opcodes.IINC || op == Opcodes.RET) {
            return ins.getVarIndex();
        }
        return -1;
    }

    // ------------------------------------------------------------------
    // Memory dependencies
    // ------------------------------------------------------------------

    private void buildMemoryDependencies() {
        List<EffectSite> sites = effectIr.getSites();
        for (int i = 0; i < sites.size(); i++) {
            EffectSite site = sites.get(i);
            coverage.effectSites++;
            int nodeId = nodeIdAt(site.getBci());
            if (nodeId < 0) {
                problems.add("effect site " + site.getId()
                        + " has no instruction node at bci " + site.getBci());
                continue;
            }
            coverage.effectSitesMapped++;
            EffectKind kind = site.getKind();
            switch (kind) {
                case FIELD_READ: {
                    int field = instanceFieldNode(site);
                    addEdge(field, nodeId, SdgEdge.Kind.DATA_FIELD_READ,
                            "instance field read " + target(site));
                    break;
                }
                case FIELD_WRITE: {
                    int field = instanceFieldNode(site);
                    addEdge(nodeId, field, SdgEdge.Kind.DATA_FIELD_WRITE,
                            "instance field write " + target(site));
                    break;
                }
                case STATIC_FIELD_READ: {
                    int field = staticFieldNode(site);
                    addEdge(field, nodeId, SdgEdge.Kind.DATA_STATIC_READ,
                            "static field read " + target(site));
                    break;
                }
                case STATIC_FIELD_WRITE: {
                    int field = staticFieldNode(site);
                    addEdge(nodeId, field, SdgEdge.Kind.DATA_STATIC_WRITE,
                            "static field write " + target(site));
                    break;
                }
                case ARRAY_READ: {
                    int array = arrayNode();
                    addEdge(array, nodeId, SdgEdge.Kind.DATA_ARRAY_READ,
                            "array read; every array may alias");
                    break;
                }
                case ARRAY_WRITE: {
                    int array = arrayNode();
                    addEdge(nodeId, array, SdgEdge.Kind.DATA_ARRAY_WRITE,
                            "array write; every array may alias");
                    break;
                }
                default:
                    break;
            }
        }
    }

    private static String target(EffectSite site) {
        if (site.getOwner() == null) {
            return site.getKind().toString();
        }
        return site.getOwner() + "." + site.getName();
    }

    // ------------------------------------------------------------------
    // Effect ordering
    // ------------------------------------------------------------------

    private void buildEffectOrdering() {
        List<EffectSite> sites = effectIr.getSites();
        for (int i = 0; i < sites.size(); i++) {
            EffectSite site = sites.get(i);
            List<Integer> dependencies = site.getOrderingDependencies();
            for (int d = 0; d < dependencies.size(); d++) {
                int previousId = dependencies.get(d).intValue();
                if (previousId < 0 || previousId >= sites.size()) {
                    problems.add("effect site " + site.getId()
                            + " references missing site " + previousId);
                    continue;
                }
                EffectSite previous = sites.get(previousId);
                addEdge(nodeIdAt(previous.getBci()), nodeIdAt(site.getBci()),
                        SdgEdge.Kind.EFFECT_ORDER,
                        "same target (" + target(previous) + ") program order "
                                + previous.getBci() + " -> " + site.getBci());
            }
        }

        int lastArrayAccess = -1;
        for (int i = 0; i < sites.size(); i++) {
            EffectSite site = sites.get(i);
            if (site.getKind() != EffectKind.ARRAY_READ
                    && site.getKind() != EffectKind.ARRAY_WRITE) {
                continue;
            }
            int nodeId = nodeIdAt(site.getBci());
            if (lastArrayAccess >= 0) {
                addEdge(lastArrayAccess, nodeId, SdgEdge.Kind.EFFECT_ORDER,
                        "conservative array alias ordering "
                                + site.getKind() + " at bci " + site.getBci());
            }
            lastArrayAccess = nodeId;
        }
    }

    // ------------------------------------------------------------------
    // Identity dependencies
    // ------------------------------------------------------------------

    private void buildIdentityDependencies() {
        List<AllocationSite> allocations = identityIr.getAllocations();
        List<IdentityOperation> operations = identityIr.getOperations();
        coverage.allocationCount = allocations.size();
        coverage.identityOperationCount = operations.size();

        boolean loop = cfg.hasLoop();
        for (int a = 0; a < allocations.size(); a++) {
            AllocationSite allocation = allocations.get(a);
            int allocationNode = nodeIdAt(allocation.getBci());
            if (allocationNode < 0) {
                problems.add("allocation at bci " + allocation.getBci()
                        + " has no instruction node");
                continue;
            }
            coverage.allocationsMapped++;
            for (int o = 0; o < operations.size(); o++) {
                IdentityOperation operation = operations.get(o);
                int operationNode = nodeIdAt(operation.getBci());
                if (operationNode < 0) {
                    continue;
                }
                if (allocation.getBci() < operation.getBci() || loop) {
                    addEdge(allocationNode, operationNode,
                            SdgEdge.Kind.IDENTITY,
                            "identity operation " + operation.getKind()
                                    + " at bci " + operation.getBci()
                                    + " may observe allocation at bci "
                                    + allocation.getBci()
                                    + (loop ? " (method has loops)" : ""));
                }
            }
        }

        for (int o = 0; o < operations.size(); o++) {
            if (nodeIdAt(operations.get(o).getBci()) >= 0) {
                coverage.identityOperationsMapped++;
            } else {
                problems.add("identity operation at bci "
                        + operations.get(o).getBci()
                        + " has no instruction node");
            }
        }
    }

    // ------------------------------------------------------------------
    // Exception dependencies
    // ------------------------------------------------------------------

    private void buildExceptionDependencies() {
        List<IsrInstruction> instructions = method.getInstructions();
        List<IsrMethod.TryCatch> table = method.getExceptionTable();
        for (int i = 0; i < instructions.size(); i++) {
            IsrInstruction ins = instructions.get(i);
            if (!ins.mayThrow()) {
                continue;
            }
            int source = nodeIdAt(ins.getBci());
            if (source < 0) {
                continue;
            }
            boolean protectedSite = false;
            boolean edgeAdded = false;
            for (int t = 0; t < table.size(); t++) {
                IsrMethod.TryCatch tc = table.get(t);
                if (ins.getBci() < tc.getStartBci()
                        || ins.getBci() >= tc.getEndBci()) {
                    continue;
                }
                protectedSite = true;
                int handler = nodeIdAt(tc.getHandlerBci());
                if (handler < 0) {
                    problems.add("handler bci " + tc.getHandlerBci()
                            + " has no instruction node");
                    continue;
                }
                addEdge(source, handler, SdgEdge.Kind.EXCEPTION,
                        "bci " + ins.getBci() + " protected by ["
                                + tc.getStartBci() + "," + tc.getEndBci()
                                + ") catching "
                                + (tc.getType() == null ? "any" : tc.getType()));
                edgeAdded = true;
            }
            if (protectedSite) {
                coverage.protectedThrowingSites++;
                if (edgeAdded) {
                    coverage.protectedThrowingSitesWithEdge++;
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Control dependencies
    // ------------------------------------------------------------------

    private void buildControlDependencies() {
        PostDominators postDominators = PostDominators.compute(cfg);
        List<BasicBlock> blocks = cfg.getBlocks();
        for (int b = 0; b < blocks.size(); b++) {
            BasicBlock block = blocks.get(b);
            if (!block.isReachable() || block.getTerminator() == null) {
                continue;
            }
            List<Integer> successors = new ArrayList<Integer>();
            List<CfgEdge> outgoing = block.getOutgoingEdges();
            for (int e = 0; e < outgoing.size(); e++) {
                CfgEdge edge = outgoing.get(e);
                if (edge.isExceptionEdge()) {
                    continue;
                }
                Integer target = Integer.valueOf(edge.getTargetBlockId());
                if (!successors.contains(target)) {
                    successors.add(target);
                }
            }
            if (successors.size() < 2) {
                continue;
            }
            int source = nodeIdAt(block.getTerminator().getBci());
            if (source < 0) {
                continue;
            }
            int stop = postDominators.getImmediatePostDominator(block.getId());
            for (int s = 0; s < successors.size(); s++) {
                int runner = successors.get(s).intValue();
                if (runner == block.getId()
                        || postDominators.postDominates(runner, block.getId())) {
                    continue;
                }
                int guard = 0;
                while (runner != -1 && runner != stop
                        && guard++ <= blocks.size()) {
                    BasicBlock dependent = blocks.get(runner);
                    if (!dependent.isReachable()) {
                        break;
                    }
                    IsrInstruction first = dependent.getFirstInstruction();
                    if (first != null) {
                        int target = nodeIdAt(first.getBci());
                        addEdge(source, target, SdgEdge.Kind.CONTROL,
                                "block B" + runner
                                        + " is control-dependent on branch at bci "
                                        + block.getTerminator().getBci());
                    }
                    int next = postDominators.getImmediatePostDominator(runner);
                    if (next == -1 || next == runner) {
                        break;
                    }
                    runner = next;
                }
            }
        }
    }
}
