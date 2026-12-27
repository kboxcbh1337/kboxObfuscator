package com.kbox.core.vmp;

import com.kbox.runtime.HeteroVmpRuntime;

/**
 * Build-side package for a heterogeneous VMP method: canonical backend bundle +
 * architecture plan + initial hetero envelope.
 */
final class HeteroVmpProgram {
    final byte[] envelope;
    final String plan;
    final int backendKind;
    final HeteroVmp.Plan meta;

    private HeteroVmpProgram(byte[] envelope, String plan, int backendKind,
                             HeteroVmp.Plan meta) {
        this.envelope = envelope;
        this.plan = plan;
        this.backendKind = backendKind;
        this.meta = meta;
    }

    static HeteroVmpProgram fromV1(VmpMethodInjector.EncryptedProgram ep,
                                   String owner, String name, String desc,
                                   HeteroVmp.Plan p) {
        byte[] canonical = HeteroVmpRuntime.packBackend(
                HeteroVmp.BACKEND_V1, owner, name, desc,
                ep.maxLocals, ep.maxStack, ep.argCount, ep.retSort,
                0, null, ep.exceptions, ep.cpRaw,
                ep.code, ep.wrappedK, new byte[0], new byte[0]);
        p.backendKind = HeteroVmp.BACKEND_V1;
        HeteroVmpRuntime.Prepared prep = HeteroVmpRuntime.prepare(
                canonical, p.arch.id, p.role, p.backendKind, p.seed,
                p.dynamicMutation, p.couplingDepth, p.schedule);
        return new HeteroVmpProgram(prep.envelope, prep.plan, p.backendKind, p);
    }

    static HeteroVmpProgram fromV2(VmpMethodInjector.EncryptedV2Program ep,
                                   HeteroVmp.Plan p) {
        byte[] canonical = HeteroVmpRuntime.packBackend(
                HeteroVmp.BACKEND_V2, ep.owner, ep.name, ep.desc,
                ep.maxLocals, ep.maxStack, ep.argCount, ep.retSort,
                0, ep.argSorts, null, null,
                ep.cipher, ep.wrappedKey, ep.nonce, ep.tag);
        p.backendKind = HeteroVmp.BACKEND_V2;
        HeteroVmpRuntime.Prepared prep = HeteroVmpRuntime.prepare(
                canonical, p.arch.id, p.role, p.backendKind, p.seed,
                p.dynamicMutation, p.couplingDepth, p.schedule);
        return new HeteroVmpProgram(prep.envelope, prep.plan, p.backendKind, p);
    }

    static HeteroVmpProgram fromV3(VmpMethodInjector.EncryptedV3Program ep,
                                   HeteroVmp.Plan p) {
        byte[] canonical = HeteroVmpRuntime.packBackend(
                HeteroVmp.BACKEND_V3, ep.owner, ep.name, ep.desc,
                ep.maxLocals, ep.maxStack, ep.argCount, ep.retSort,
                ep.registerCount, ep.argSorts, null, null,
                ep.cipher, ep.wrappedKey, ep.nonce, ep.tag);
        p.backendKind = HeteroVmp.BACKEND_V3;
        HeteroVmpRuntime.Prepared prep = HeteroVmpRuntime.prepare(
                canonical, p.arch.id, p.role, p.backendKind, p.seed,
                p.dynamicMutation, p.couplingDepth, p.schedule);
        return new HeteroVmpProgram(prep.envelope, prep.plan, p.backendKind, p);
    }

    /** Builds a KH2 bundle containing seven independent VM-A..VM-G images. */
    static HeteroVmpProgram fromIndependent(VmpTranslator.Result r,
                                            String owner, String name, String desc,
                                            HeteroVmp.Plan p) {
        if (r == null || p == null) throw new IllegalArgumentException("independent hetero input");
        p.backendKind = 0;
        byte[] canonical = HeteroVmImageEncoder.encode(r, owner, name, desc, p.seed);
        HeteroVmpRuntime.Prepared prep = HeteroVmpRuntime.prepareIndependent(
                canonical, p.arch.id, p.role, p.seed,
                p.dynamicMutation, p.couplingDepth, p.schedule);
        return new HeteroVmpProgram(prep.envelope, prep.plan, 0, p);
    }
}
