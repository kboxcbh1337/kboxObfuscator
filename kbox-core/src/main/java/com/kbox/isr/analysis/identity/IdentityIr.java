package com.kbox.isr.analysis.identity;

import com.kbox.isr.analysis.cfg.ControlFlowGraph;
import com.kbox.isr.analysis.type.IsrType;
import com.kbox.isr.frontend.IsrInstruction;
import com.kbox.isr.frontend.IsrMethod;

import org.objectweb.asm.Opcodes;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Identity IR of one method: allocation sites, identity-sensitive operations,
 * escape states and derived lifetime scopes.
 *
 * <p>Object identity is never approximated by object content. The IR only
 * records where identity is observed and which reference producers exist, so a
 * later layer can decide whether a transformation preserves identity.</p>
 */
public final class IdentityIr {

    private final String methodName;
    private final String methodDescriptor;
    private final List<AllocationSite> allocations;
    private final List<IdentityOperation> operations;
    private final EscapeAnalysis.Result escapeResult;
    private final ControlFlowGraph.Status cfgStatus;

    private IdentityIr(String methodName, String methodDescriptor,
                       List<AllocationSite> allocations,
                       List<IdentityOperation> operations,
                       EscapeAnalysis.Result escapeResult,
                       ControlFlowGraph.Status cfgStatus) {
        this.methodName = methodName;
        this.methodDescriptor = methodDescriptor;
        this.allocations = Collections.unmodifiableList(allocations);
        this.operations = Collections.unmodifiableList(operations);
        this.escapeResult = escapeResult;
        this.cfgStatus = cfgStatus;
    }

    private static final class Probe {
        final int bci;
        final AllocationSite.Kind kind;
        final IsrType type;

        Probe(int bci, AllocationSite.Kind kind, IsrType type) {
            this.bci = bci;
            this.kind = kind;
            this.type = type;
        }
    }

    public static IdentityIr build(IsrMethod method, ControlFlowGraph cfg) {
        List<Probe> probes = new ArrayList<Probe>();
        for (int i = 0; i < method.getInstructions().size(); i++) {
            Probe probe = probeAllocation(method.getInstructions().get(i));
            if (probe != null) {
                probes.add(probe);
            }
        }

        int[] bcis = new int[probes.size()];
        for (int i = 0; i < probes.size(); i++) {
            bcis[i] = probes.get(i).bci;
        }
        EscapeAnalysis.Result escape = EscapeAnalysis.analyze(method, bcis);
        boolean cfgUsable = cfg != null && cfg.isUsable();

        List<AllocationSite> allocations = new ArrayList<AllocationSite>();
        for (int i = 0; i < probes.size(); i++) {
            Probe probe = probes.get(i);
            int blockId = -1;
            if (cfgUsable) {
                com.kbox.isr.analysis.cfg.BasicBlock block = cfg.getBlockAtBci(probe.bci);
                if (block != null) {
                    blockId = block.getId();
                }
            }
            EscapeState state = escape.getState(probe.bci);
            AllocationSite.LifetimeScope lifetime = AllocationSite.LifetimeScope.UNKNOWN;
            if (state == EscapeState.NO_ESCAPE) {
                lifetime = cfgUsable && cfg.getBlockCount() == 1
                        ? AllocationSite.LifetimeScope.BLOCK
                        : AllocationSite.LifetimeScope.METHOD;
            }
            allocations.add(new AllocationSite(i, probe.bci, blockId, probe.kind,
                    probe.type, state, lifetime));
        }

        List<IdentityOperation> operations = new ArrayList<IdentityOperation>();
        int id = 0;
        for (int i = 0; i < method.getInstructions().size(); i++) {
            IsrInstruction ins = method.getInstructions().get(i);
            IdentityOperation.Kind kind = classify(ins);
            if (kind == null) {
                continue;
            }
            String detail = ins.getOwner() == null ? null
                    : ins.getOwner() + "." + ins.getName();
            boolean heuristic = ins.getOwner() != null;
            operations.add(new IdentityOperation(id, ins.getBci(), kind, detail, heuristic));
            id++;
        }

        ControlFlowGraph.Status status = cfg == null
                ? ControlFlowGraph.Status.NO_CODE : cfg.getStatus();
        return new IdentityIr(method.getName(), method.getDescriptor(),
                allocations, operations, escape, status);
    }

    private static Probe probeAllocation(IsrInstruction ins) {
        int op = ins.getOpcode();
        if (op == Opcodes.NEW) {
            return new Probe(ins.getBci(), AllocationSite.Kind.OBJECT,
                    IsrType.object(ins.getDesc()));
        }
        if (op == Opcodes.NEWARRAY) {
            return new Probe(ins.getBci(), AllocationSite.Kind.PRIMITIVE_ARRAY,
                    primitiveArrayType(ins.getIntOperand()));
        }
        if (op == Opcodes.ANEWARRAY) {
            return new Probe(ins.getBci(), AllocationSite.Kind.REFERENCE_ARRAY,
                    referenceArrayType(ins.getDesc()));
        }
        if (op == Opcodes.MULTIANEWARRAY) {
            return new Probe(ins.getBci(), AllocationSite.Kind.MULTI_ARRAY,
                    IsrType.parse(ins.getDesc()));
        }
        return null;
    }

    private static IsrType primitiveArrayType(int operand) {
        IsrType base;
        switch (operand) {
            case Opcodes.T_BOOLEAN:
                base = IsrType.BOOLEAN;
                break;
            case Opcodes.T_CHAR:
                base = IsrType.CHAR;
                break;
            case Opcodes.T_FLOAT:
                base = IsrType.FLOAT;
                break;
            case Opcodes.T_DOUBLE:
                base = IsrType.DOUBLE;
                break;
            case Opcodes.T_BYTE:
                base = IsrType.BYTE;
                break;
            case Opcodes.T_SHORT:
                base = IsrType.SHORT;
                break;
            case Opcodes.T_INT:
                base = IsrType.INT;
                break;
            case Opcodes.T_LONG:
                base = IsrType.LONG;
                break;
            default:
                return IsrType.UNKNOWN;
        }
        return IsrType.arrayOf(base);
    }

    private static IsrType referenceArrayType(String desc) {
        if (desc == null || desc.isEmpty()) {
            return IsrType.UNKNOWN;
        }
        if (desc.charAt(0) == '[') {
            return IsrType.parse("[" + desc);
        }
        return IsrType.arrayOf(IsrType.object(desc));
    }

    private static IdentityOperation.Kind classify(IsrInstruction ins) {
        int op = ins.getOpcode();
        if (op == Opcodes.IF_ACMPEQ || op == Opcodes.IF_ACMPNE) {
            return IdentityOperation.Kind.REFERENCE_COMPARE;
        }
        if (op == Opcodes.MONITORENTER) {
            return IdentityOperation.Kind.MONITOR_ENTER;
        }
        if (op == Opcodes.MONITOREXIT) {
            return IdentityOperation.Kind.MONITOR_EXIT;
        }
        if (op != Opcodes.INVOKEVIRTUAL && op != Opcodes.INVOKESPECIAL
                && op != Opcodes.INVOKESTATIC && op != Opcodes.INVOKEINTERFACE) {
            return null;
        }
        String owner = ins.getOwner();
        String name = ins.getName();
        if (owner == null) {
            return null;
        }
        if ("java/lang/System".equals(owner) && "identityHashCode".equals(name)) {
            return IdentityOperation.Kind.IDENTITY_HASH_CODE;
        }
        if ("java/util/IdentityHashMap".equals(owner)) {
            return IdentityOperation.Kind.IDENTITY_MAP;
        }
        if ("java/lang/ref/WeakReference".equals(owner)) {
            return IdentityOperation.Kind.WEAK_REFERENCE;
        }
        if ("java/lang/ref/SoftReference".equals(owner)) {
            return IdentityOperation.Kind.SOFT_REFERENCE;
        }
        if ("java/lang/ref/PhantomReference".equals(owner)) {
            return IdentityOperation.Kind.PHANTOM_REFERENCE;
        }
        if ("java/lang/ref/ReferenceQueue".equals(owner)) {
            return IdentityOperation.Kind.REFERENCE_QUEUE;
        }
        if (owner.startsWith("java/lang/ref/")) {
            return IdentityOperation.Kind.REFERENCE_OBJECT;
        }
        return null;
    }

    public String getMethodName() {
        return methodName;
    }

    public String getMethodDescriptor() {
        return methodDescriptor;
    }

    public List<AllocationSite> getAllocations() {
        return allocations;
    }

    public int getAllocationCount() {
        return allocations.size();
    }

    public List<IdentityOperation> getOperations() {
        return operations;
    }

    public int getIdentityOperationCount() {
        return operations.size();
    }

    public boolean isIdentitySensitive() {
        return !operations.isEmpty();
    }

    public EscapeAnalysis.Result getEscapeResult() {
        return escapeResult;
    }

    public ControlFlowGraph.Status getCfgStatus() {
        return cfgStatus;
    }

    public int getProvenNonEscapingAllocationCount() {
        int n = 0;
        for (int i = 0; i < allocations.size(); i++) {
            if (allocations.get(i).getEscapeState().isProvenNonEscaping()) {
                n++;
            }
        }
        return n;
    }

    /** First operation of the given kind, or {@code null}. */
    public IdentityOperation findOperation(IdentityOperation.Kind kind) {
        for (int i = 0; i < operations.size(); i++) {
            if (operations.get(i).getKind() == kind) {
                return operations.get(i);
            }
        }
        return null;
    }

    @Override
    public String toString() {
        return "IdentityIr(" + methodName + methodDescriptor + ", "
                + allocations.size() + " allocations, "
                + operations.size() + " identity operations)";
    }
}
