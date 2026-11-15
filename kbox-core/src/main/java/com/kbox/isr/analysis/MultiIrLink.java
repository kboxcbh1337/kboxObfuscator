package com.kbox.isr.analysis;

import com.kbox.isr.analysis.cfg.ControlFlowGraph;
import com.kbox.isr.analysis.effect.EffectIr;
import com.kbox.isr.analysis.effect.EffectKind;
import com.kbox.isr.analysis.effect.EffectSite;
import com.kbox.isr.analysis.identity.AllocationSite;
import com.kbox.isr.analysis.identity.IdentityIr;
import com.kbox.isr.analysis.identity.IdentityOperation;
import com.kbox.isr.analysis.type.TypeHierarchy;
import com.kbox.isr.analysis.type.TypeIr;
import com.kbox.isr.frontend.IsrClassFile;
import com.kbox.isr.frontend.IsrInstruction;
import com.kbox.isr.frontend.IsrMethod;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Binds the three P2 IRs of one class together and records what each
 * projection preserved, lost and validated.
 *
 * <p>The link is also the cross-IR validator: every allocation must have a
 * matching {@link EffectKind#ALLOCATION} site, every call/monitor identity
 * operation must have a matching effect site, and every CFG must cover all
 * instructions. Violations are reported instead of being repaired silently.</p>
 */
public final class MultiIrLink {

    private final IsrClassFile classFile;
    private final TypeIr typeIr;
    private final TypeHierarchy typeHierarchy;
    private final Map<String, ControlFlowGraph> controlFlowGraphs =
            new LinkedHashMap<String, ControlFlowGraph>();
    private final Map<String, EffectIr> effectIrs =
            new LinkedHashMap<String, EffectIr>();
    private final Map<String, IdentityIr> identityIrs =
            new LinkedHashMap<String, IdentityIr>();
    private final List<IrPreservation> records = new ArrayList<IrPreservation>();
    private final List<String> consistencyProblems = new ArrayList<String>();

    private MultiIrLink(IsrClassFile classFile) {
        this.classFile = classFile;
        this.typeIr = TypeIr.build(classFile);
        this.typeHierarchy = new TypeHierarchy.Builder().add(classFile).build();
    }

    public static MultiIrLink build(IsrClassFile classFile) {
        MultiIrLink link = new MultiIrLink(classFile);
        link.analyze();
        return link;
    }

    public static String key(IsrMethod method) {
        return method.getName() + method.getDescriptor();
    }

    private void analyze() {
        if (typeIr.getMethodTypes().size() != classFile.getMethods().size()) {
            consistencyProblems.add("class: TypeIr method count "
                    + typeIr.getMethodTypes().size() + " != frontend method count "
                    + classFile.getMethods().size());
        }

        for (int i = 0; i < classFile.getMethods().size(); i++) {
            IsrMethod method = classFile.getMethods().get(i);
            String key = key(method);
            ControlFlowGraph cfg = ControlFlowGraph.build(method);
            EffectIr effectIr = EffectIr.build(method);
            IdentityIr identityIr = IdentityIr.build(method, cfg);

            controlFlowGraphs.put(key, cfg);
            effectIrs.put(key, effectIr);
            identityIrs.put(key, identityIr);

            int problemsBefore = consistencyProblems.size();
            validateMethod(method, key, cfg, effectIr, identityIr);
            boolean methodConsistent = consistencyProblems.size() == problemsBefore;

            addRecords(method, key, cfg, effectIr, identityIr, methodConsistent);
        }
    }

    private void validateMethod(IsrMethod method, String key, ControlFlowGraph cfg,
                                EffectIr effectIr, IdentityIr identityIr) {
        Set<Integer> instructionBcis = new HashSet<Integer>();
        for (int i = 0; i < method.getInstructions().size(); i++) {
            instructionBcis.add(Integer.valueOf(method.getInstructions().get(i).getBci()));
        }

        for (int i = 0; i < effectIr.getSites().size(); i++) {
            EffectSite site = effectIr.getSites().get(i);
            if (!instructionBcis.contains(Integer.valueOf(site.getBci()))) {
                consistencyProblems.add(key + ": effect site " + site.getId()
                        + " points to missing BCI " + site.getBci());
            }
        }

        for (int i = 0; i < identityIr.getAllocations().size(); i++) {
            AllocationSite allocation = identityIr.getAllocations().get(i);
            EffectSite site = effectIr.findSite(allocation.getBci());
            if (site == null || site.getKind() != EffectKind.ALLOCATION) {
                consistencyProblems.add(key + ": allocation at " + allocation.getBci()
                        + " has no matching ALLOCATION effect site");
            }
        }

        for (int i = 0; i < identityIr.getOperations().size(); i++) {
            IdentityOperation op = identityIr.getOperations().get(i);
            if (op.getKind() == IdentityOperation.Kind.REFERENCE_COMPARE) {
                continue; // pure comparison, never an effect site
            }
            EffectSite site = effectIr.findSite(op.getBci());
            if (site == null) {
                consistencyProblems.add(key + ": identity operation " + op.getKind()
                        + " at " + op.getBci() + " has no effect site");
            }
        }

        if (method.hasCode()) {
            if (cfg.getStatus() == ControlFlowGraph.Status.INCONSISTENT
                    || cfg.getStatus() == ControlFlowGraph.Status.INEXACT_BCI) {
                consistencyProblems.add(key + ": control-flow graph is "
                        + cfg.getStatus() + " for a method with code");
            } else if (cfg.isUsable()
                    && cfg.getInstructionCount() != method.getInstructions().size()) {
                consistencyProblems.add(key + ": CFG covers "
                        + cfg.getInstructionCount() + " of "
                        + method.getInstructions().size() + " instructions");
            }
        }
    }

    private void addRecords(IsrMethod method, String key, ControlFlowGraph cfg,
                            EffectIr effectIr, IdentityIr identityIr,
                            boolean methodConsistent) {
        List<String> typePreserved = new ArrayList<String>();
        typePreserved.add("erased parameter / return / field descriptors");
        typePreserved.add("effect sites keep owner, name and descriptor verbatim");

        List<String> typeLost = new ArrayList<String>();
        if (typeIr.getUnknownTypeCount() > 0) {
            typeLost.add("descriptors that could not be parsed are UNKNOWN ("
                    + typeIr.getUnknownTypeCount() + " class-wide)");
        }
        List<String> typeMetadata = new ArrayList<String>();
        typeMetadata.add("generic signature="
                + (method.getSignature() == null ? "-" : method.getSignature()));
        typeMetadata.add("cfg=" + cfg.getStatus());

        records.add(new IrPreservation(IrKind.TYPE, IrKind.EFFECT, key,
                typePreserved, typeLost, typeMetadata,
                typeLost.isEmpty() ? IrPreservation.Status.PRESERVED
                        : IrPreservation.Status.PARTIAL));

        List<String> identityPreserved = new ArrayList<String>();
        identityPreserved.add("static type of every allocation site");
        identityPreserved.add("identity-operation targets by symbolic owner");

        List<String> identityLost = new ArrayList<String>();
        identityLost.add("dynamic types of parameters and field values (no points-to)");
        identityLost.add("aliasing between unrelated references");

        List<String> identityMetadata = new ArrayList<String>();
        identityMetadata.add("allocations=" + identityIr.getAllocationCount());
        identityMetadata.add("identityOperations=" + identityIr.getIdentityOperationCount());
        identityMetadata.add("provenNonEscaping="
                + identityIr.getProvenNonEscapingAllocationCount());

        records.add(new IrPreservation(IrKind.TYPE, IrKind.IDENTITY, key,
                identityPreserved, identityLost, identityMetadata,
                identityIr.getAllocationCount() == 0
                        ? IrPreservation.Status.PRESERVED
                        : IrPreservation.Status.PARTIAL));

        List<String> effectPreserved = new ArrayList<String>();
        effectPreserved.add("program order shared through exact BCIs");
        effectPreserved.add("identity-relevant calls and monitors are effect sites");

        List<String> effectLost = new ArrayList<String>();
        effectLost.add("heap points-to and alias-driven effect ordering");

        List<String> effectMetadata = new ArrayList<String>();
        effectMetadata.add("effects=" + effectIr.getSiteCount());
        effectMetadata.add("heuristicEffects=" + effectIr.getHeuristicSiteCount());

        records.add(new IrPreservation(IrKind.EFFECT, IrKind.IDENTITY, key,
                effectPreserved, effectLost, effectMetadata,
                methodConsistent ? IrPreservation.Status.PRESERVED
                        : IrPreservation.Status.FAILED));
    }

    public IsrClassFile getClassFile() {
        return classFile;
    }

    public TypeIr getTypeIr() {
        return typeIr;
    }

    public TypeHierarchy getTypeHierarchy() {
        return typeHierarchy;
    }

    public List<String> getMethodKeys() {
        return Collections.unmodifiableList(
                new ArrayList<String>(controlFlowGraphs.keySet()));
    }

    public ControlFlowGraph getControlFlowGraph(String methodName, String descriptor) {
        return controlFlowGraphs.get(methodName + descriptor);
    }

    public EffectIr getEffectIr(String methodName, String descriptor) {
        return effectIrs.get(methodName + descriptor);
    }

    public IdentityIr getIdentityIr(String methodName, String descriptor) {
        return identityIrs.get(methodName + descriptor);
    }

    public List<IrPreservation> getRecords() {
        return Collections.unmodifiableList(records);
    }

    public List<String> getConsistencyProblems() {
        return Collections.unmodifiableList(consistencyProblems);
    }

    public boolean isConsistent() {
        return consistencyProblems.isEmpty();
    }

    public int getFailedRecordCount() {
        int n = 0;
        for (int i = 0; i < records.size(); i++) {
            if (records.get(i).getValidationResult() == IrPreservation.Status.FAILED) {
                n++;
            }
        }
        return n;
    }

    /** Multi-line report used by the self-test and by diagnostics. */
    public String describe() {
        StringBuilder sb = new StringBuilder();
        sb.append("MultiIrLink ").append(classFile.getName())
                .append(": ").append(controlFlowGraphs.size()).append(" methods, ")
                .append(records.size()).append(" preservation records, ")
                .append(consistencyProblems.size()).append(" consistency problems");
        for (int i = 0; i < consistencyProblems.size(); i++) {
            sb.append("\n  ! ").append(consistencyProblems.get(i));
        }
        return sb.toString();
    }

    @Override
    public String toString() {
        return "MultiIrLink(" + classFile.getName() + ")";
    }
}
