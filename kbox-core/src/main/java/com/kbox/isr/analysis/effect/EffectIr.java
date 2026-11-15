package com.kbox.isr.analysis.effect;

import com.kbox.isr.frontend.IsrInstruction;
import com.kbox.isr.frontend.IsrMethod;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Effect IR of one method: every observable side effect in program order.
 *
 * <p>All sites are derived from the unified instruction model. No class path
 * is consulted, therefore:</p>
 * <ul>
 *   <li>reflection / I/O / class-loading calls are classified by owner-name
 *       heuristic and explicitly flagged ({@link EffectSite#isHeuristic()});</li>
 *   <li>{@code volatile} semantics and native-method detection are not
 *       claimed; they require field/method resolution that P2 does not
 *       perform.</li>
 * </ul>
 */
public final class EffectIr {

    private final String methodName;
    private final String methodDescriptor;
    private final List<EffectSite> sites;
    private final Map<EffectKind, Integer> counts;

    private EffectIr(String methodName, String methodDescriptor,
                     List<EffectSite> sites) {
        this.methodName = methodName;
        this.methodDescriptor = methodDescriptor;
        this.sites = Collections.unmodifiableList(sites);
        Map<EffectKind, Integer> map = new EnumMap<EffectKind, Integer>(EffectKind.class);
        for (int i = 0; i < sites.size(); i++) {
            EffectKind kind = sites.get(i).getKind();
            Integer previous = map.get(kind);
            map.put(kind, Integer.valueOf(previous == null ? 1 : previous.intValue() + 1));
        }
        this.counts = Collections.unmodifiableMap(map);
    }

    public static EffectIr build(IsrMethod method) {
        List<EffectSite> sites = new ArrayList<EffectSite>();
        Map<String, Integer> lastSiteByTarget = new HashMap<String, Integer>();
        int id = 0;
        for (int i = 0; i < method.getInstructions().size(); i++) {
            IsrInstruction ins = method.getInstructions().get(i);
            EffectKind kind = classify(ins.getOpcode());
            if (kind == null) {
                continue;
            }
            if (kind == EffectKind.CLASS_LITERAL_LOAD && !isClassLiteral(ins)) {
                continue; // string / numeric constants are pure
            }
            String owner = kind.isFieldAccess() || kind.isCall() ? ins.getOwner() : null;
            String name = kind.isFieldAccess() || kind.isCall() ? ins.getName() : null;
            String descriptor = kind.isFieldAccess() || kind.isCall()
                    || kind == EffectKind.ALLOCATION ? ins.getDesc() : null;
            EffectSite.HeuristicDomain domain =
                    kind.isCall() ? domainOf(owner, name) : EffectSite.HeuristicDomain.NONE;

            List<Integer> dependencies = new ArrayList<Integer>();
            String targetKey = targetKey(kind, owner, name);
            if (targetKey != null) {
                Integer previous = lastSiteByTarget.get(targetKey);
                if (previous != null) {
                    dependencies.add(previous);
                }
                lastSiteByTarget.put(targetKey, Integer.valueOf(id));
            }

            String[] implicit = ins.getImplicitExceptions();
            List<String> exceptions = new ArrayList<String>();
            for (int e = 0; e < implicit.length; e++) {
                exceptions.add(implicit[e]);
            }
            sites.add(new EffectSite(id, kind, ins.getBci(), ins.getSourceLine(),
                    owner, name, descriptor, domain, ins.mayThrow(), exceptions,
                    dependencies));
            id++;
        }
        return new EffectIr(method.getName(), method.getDescriptor(), sites);
    }

    /** Maps an opcode to an effect, or {@code null} for pure instructions. */
    private static EffectKind classify(int opcode) {
        switch (opcode) {
            case Opcodes.GETFIELD:
                return EffectKind.FIELD_READ;
            case Opcodes.PUTFIELD:
                return EffectKind.FIELD_WRITE;
            case Opcodes.GETSTATIC:
                return EffectKind.STATIC_FIELD_READ;
            case Opcodes.PUTSTATIC:
                return EffectKind.STATIC_FIELD_WRITE;
            case Opcodes.INVOKEVIRTUAL:
                return EffectKind.VIRTUAL_CALL;
            case Opcodes.INVOKESPECIAL:
                return EffectKind.SPECIAL_CALL;
            case Opcodes.INVOKESTATIC:
                return EffectKind.STATIC_CALL;
            case Opcodes.INVOKEINTERFACE:
                return EffectKind.INTERFACE_CALL;
            case Opcodes.INVOKEDYNAMIC:
                return EffectKind.DYNAMIC_CALL;
            case Opcodes.NEW:
            case Opcodes.NEWARRAY:
            case Opcodes.ANEWARRAY:
            case Opcodes.MULTIANEWARRAY:
                return EffectKind.ALLOCATION;
            case Opcodes.IALOAD:
            case Opcodes.LALOAD:
            case Opcodes.FALOAD:
            case Opcodes.DALOAD:
            case Opcodes.AALOAD:
            case Opcodes.BALOAD:
            case Opcodes.CALOAD:
            case Opcodes.SALOAD:
                return EffectKind.ARRAY_READ;
            case Opcodes.IASTORE:
            case Opcodes.LASTORE:
            case Opcodes.FASTORE:
            case Opcodes.DASTORE:
            case Opcodes.AASTORE:
            case Opcodes.BASTORE:
            case Opcodes.CASTORE:
            case Opcodes.SASTORE:
                return EffectKind.ARRAY_WRITE;
            case Opcodes.ATHROW:
                return EffectKind.THROW;
            case Opcodes.MONITORENTER:
                return EffectKind.MONITOR_ENTER;
            case Opcodes.MONITOREXIT:
                return EffectKind.MONITOR_EXIT;
            case Opcodes.LDC:
                return EffectKind.CLASS_LITERAL_LOAD;
            default:
                return null;
        }
    }

    /**
     * LDC is only an effect when it loads a class literal; primitive and
     * string constants are pure. {@link #build(IsrMethod)} filters this case
     * through {@link #isClassLiteral(IsrInstruction)}.
     */
    private static boolean isClassLiteral(IsrInstruction ins) {
        return ins.getConstant() instanceof Type;
    }

    private static String targetKey(EffectKind kind, String owner, String name) {
        switch (kind) {
            case FIELD_READ:
            case FIELD_WRITE:
                return "instance:" + owner + "." + name;
            case STATIC_FIELD_READ:
            case STATIC_FIELD_WRITE:
                return "static:" + owner + "." + name;
            case MONITOR_ENTER:
            case MONITOR_EXIT:
                return "monitor";
            default:
                return null;
        }
    }

    private static EffectSite.HeuristicDomain domainOf(String owner, String name) {
        if (owner == null) {
            return EffectSite.HeuristicDomain.NONE;
        }
        if ("java/io/ObjectInputStream".equals(owner)
                || "java/io/ObjectOutputStream".equals(owner)) {
            return EffectSite.HeuristicDomain.SERIALIZATION;
        }
        if (owner.startsWith("java/io/") || owner.startsWith("java/nio/")
                || owner.startsWith("java/net/")) {
            return EffectSite.HeuristicDomain.IO;
        }
        if (owner.startsWith("java/lang/reflect/")) {
            return EffectSite.HeuristicDomain.REFLECTION;
        }
        if (owner.startsWith("java/lang/invoke/")) {
            return EffectSite.HeuristicDomain.METHOD_HANDLE;
        }
        if ("java/lang/ClassLoader".equals(owner)) {
            return EffectSite.HeuristicDomain.CLASS_LOADING;
        }
        if ("java/lang/Class".equals(owner) && "forName".equals(name)) {
            return EffectSite.HeuristicDomain.CLASS_LOADING;
        }
        return EffectSite.HeuristicDomain.NONE;
    }

    public String getMethodName() {
        return methodName;
    }

    public String getMethodDescriptor() {
        return methodDescriptor;
    }

    public List<EffectSite> getSites() {
        return sites;
    }

    public int getSiteCount() {
        return sites.size();
    }

    public int getCount(EffectKind kind) {
        Integer n = counts.get(kind);
        return n == null ? 0 : n.intValue();
    }

    public boolean hasKind(EffectKind kind) {
        return getCount(kind) > 0;
    }

    public List<EffectSite> getSitesOfKind(EffectKind kind) {
        List<EffectSite> result = new ArrayList<EffectSite>();
        for (int i = 0; i < sites.size(); i++) {
            if (sites.get(i).getKind() == kind) {
                result.add(sites.get(i));
            }
        }
        return result;
    }

    public int getCallCount() {
        int n = 0;
        for (int i = 0; i < sites.size(); i++) {
            if (sites.get(i).getKind().isCall()) {
                n++;
            }
        }
        return n;
    }

    public int getWriteCount() {
        int n = 0;
        for (int i = 0; i < sites.size(); i++) {
            if (sites.get(i).getKind().isWrite()) {
                n++;
            }
        }
        return n;
    }

    public int getHeuristicSiteCount() {
        int n = 0;
        for (int i = 0; i < sites.size(); i++) {
            if (sites.get(i).isHeuristic()) {
                n++;
            }
        }
        return n;
    }

    public int getThrowingSiteCount() {
        int n = 0;
        for (int i = 0; i < sites.size(); i++) {
            if (sites.get(i).canThrow()) {
                n++;
            }
        }
        return n;
    }

    /** Site at {@code bci}, or {@code null}. */
    public EffectSite findSite(int bci) {
        for (int i = 0; i < sites.size(); i++) {
            if (sites.get(i).getBci() == bci) {
                return sites.get(i);
            }
        }
        return null;
    }

    @Override
    public String toString() {
        return "EffectIr(" + methodName + methodDescriptor + ", "
                + sites.size() + " sites)";
    }
}
