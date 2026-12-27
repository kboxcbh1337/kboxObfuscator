package com.kbox.core.shield;

import org.junit.Test;

import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

public class HeteroVmTest {

    private static Ir.IrFunc arithmetic() {
        Ir.IrFunc f = new Ir.IrFunc();
        f.entry = 0;
        f.frameSlots = 2;
        Ir.IrInsn a = new Ir.IrInsn();
        a.op = Ir.IR_MOVI; a.width = 32; a.dst = 16; a.imm = 7;
        Ir.IrInsn b = new Ir.IrInsn();
        b.op = Ir.IR_MOVI; b.width = 32; b.dst = 17; b.imm = 5;
        Ir.IrInsn add = new Ir.IrInsn();
        add.op = Ir.IR_BIN; add.width = 32; add.dst = 0; add.a = 16; add.b = 17; add.sub = Ir.IRB_ADD;
        Ir.IrInsn mul = new Ir.IrInsn();
        mul.op = Ir.IR_BIN; mul.width = 32; mul.dst = 0; mul.a = 0; mul.b = 17; mul.sub = Ir.IRB_MUL;
        Ir.IrInsn ret = new Ir.IrInsn();
        ret.op = Ir.IR_RET; ret.width = 32;
        f.insns.add(a); f.insns.add(b); f.insns.add(add); f.insns.add(mul); f.insns.add(ret);
        return f;
    }

    @Test
    public void allSevenArchitecturesCompileAndExecute() {
        Ir.IrFunc fn = arithmetic();
        long seed = 0x1234ABCDL;
        int expected = 60;
        for (HeteroVm.Arch arch : HeteroVm.Arch.values()) {
            ShieldOptions opts = new ShieldOptions()
                    .vmArchitectures(arch.key)
                    .srox(false).dynamicVm(false)
                    .vmCamouflage(2).vmStateCoupling(2);
            SroxEngine.Chosen chosen = SroxEngine.legacy(fn, opts, seed, 0x1010 + arch.id);
            assertNotNull("compile failed for " + arch, chosen);
            assertNotNull("plan missing for " + arch, chosen.plan);
            assertEquals(arch, chosen.plan.arch);
            HeteroVm.stampHeader(chosen.image, chosen.plan, 2, seed);

            long[] gprs = new long[VmIsa.VM_MACH_GPRS];
            int[] out = new int[1];
            int rc = VmEngine.vmExecMach(chosen.image, chosen.image.length, gprs, out, null);
            assertEquals("VM return code for " + arch, VmIsa.VM_OK, rc);
            assertEquals("VM result for " + arch, expected, out[0]);
            assertEquals("header arch stamp for " + arch, arch, HeteroVm.archOfImage(chosen.image));
            assertTrue("image non-empty for " + arch, chosen.image.length > VmIsa.VM_HEADER_SIZE);
        }
    }

    @Test
    public void perImageMetaCouplingRejectsMismatchedInnerState() {
        Ir.IrFunc fn = arithmetic();
        long buildSeed = 0x55AA33CCL;
        ShieldOptions opts = new ShieldOptions().vmArchitectures("stack")
                .srox(false).dynamicVm(false).vmStateCoupling(2);
        SroxEngine.Chosen chosen = SroxEngine.legacy(fn, opts, buildSeed, 0x2020);
        assertNotNull(chosen);
        HeteroVm.stampHeader(chosen.image, chosen.plan, 2, buildSeed);
        int metaSeed = 0x13572469;
        int coupling = HeteroVm.couplingToken(buildSeed, 0x2020,
                chosen.plan.arch.id, metaSeed);
        Bin.w32(chosen.image, VmInnerState.IH_COUPLING, coupling);
        VmMeta.MetaBuildResult meta = MetaInner.vmBuildInnerMeta(metaSeed, coupling);
        assertTrue(meta.ok);
        assertNotNull(meta.image);

        byte[] goodInner = chosen.image.clone();
        int[] out = new int[1];
        int rc = MetaInner.vmExecInnerNested(goodInner, goodInner.length,
                new long[VmIsa.VM_MACH_GPRS], out, meta.image);
        assertEquals(VmIsaM.M_OK, rc);
        assertEquals(60, out[0]);
        assertTrue(Arrays.equals(chosen.image, goodInner));

        byte[] badInner = chosen.image.clone();
        Bin.w32(badInner, VmInnerState.IH_COUPLING, coupling ^ 0x5A5A5A5A);
        int badRc = MetaInner.vmExecInnerNested(badInner, badInner.length,
                new long[VmIsa.VM_MACH_GPRS], out, meta.image);
        assertEquals(VmIsaM.M_ERR_BAD_MAGIC, badRc);

        VmMeta.MetaBuildResult unbound = MetaInner.vmBuildInnerMeta(metaSeed);
        assertTrue(unbound.ok);
        byte[] boundInner = chosen.image.clone();
        int unboundRc = MetaInner.vmExecInnerNested(boundInner, boundInner.length,
                new long[VmIsa.VM_MACH_GPRS], out, unbound.image);
        assertEquals(VmIsaM.M_ERR_BAD_MAGIC, unboundRc);
    }

    @Test
    public void dataflowAndTokenTransformsPreserveBoundedSemantics() {
        Ir.IrFunc fn = arithmetic();
        long seed = 0xCAFEBABEL;
        Ir.IrFunc df = SroxTransforms.copy(fn);
        SroxTransforms.dataflowSchedule(df, seed);
        assertTrue(SroxSemantics.equivalent(fn, df, seed, 8, 10000, null));

        Ir.IrFunc tok = SroxTransforms.copy(fn);
        SroxTransforms.splitConstants(tok, seed, 2);
        SroxTransforms.tokenPreamble(tok, seed);
        assertTrue(SroxSemantics.equivalent(fn, tok, seed, 8, 10000, null));

        Ir.IrFunc flat = SroxTransforms.copy(fn);
        IrFlatten.flattenEncoded(flat, seed);
        assertTrue(SroxSemantics.equivalent(fn, flat, seed, 8, 10000, null));
    }

    @Test
    public void autoArchitectureSelectionChangesAcrossBuildSeeds() {
        ShieldOptions opts = new ShieldOptions().vmArchitectures("auto").dynamicVm(true);
        List<HeteroVm.Arch> a = HeteroVm.enabledForBuild(opts, 0x1111L);
        List<HeteroVm.Arch> a2 = HeteroVm.enabledForBuild(opts, 0x1111L);
        assertEquals(a, a2);
        boolean differs = false;
        for (long s = 0x2000; s < 0x2040; s++) {
            if (!a.equals(HeteroVm.enabledForBuild(opts, s))) {
                differs = true;
                break;
            }
        }
        assertTrue("dynamic selection must vary across seeds", differs);

        opts.dynamicVm(false);
        List<HeteroVm.Arch> stable1 = HeteroVm.enabledForBuild(opts, 0x1111L);
        List<HeteroVm.Arch> stable2 = HeteroVm.enabledForBuild(opts, 0x9999L);
        assertEquals(stable1, stable2);
    }

    @Test
    public void reverseDifficultyScoreReflectsProtectionLayers() {
        int[] one = new int[HeteroVm.ARCH_COUNT];
        one[0] = 1;
        ShieldOptions weak = new ShieldOptions().vmArchitectures("stack")
                .srox(false).sroxLevel(0).dynamicVm(false)
                .vmCamouflage(0).vmStateCoupling(0).runtimeIntegrity(false);
        ReverseDifficulty.Assessment wa = ReverseDifficulty.assess(
                weak, one, 1, 2, 1, 0, false);

        int[] all = new int[HeteroVm.ARCH_COUNT];
        for (int i = 0; i < all.length; i++) all[i] = 2;
        ShieldOptions strong = new ShieldOptions().vmArchitectures("all")
                .srox(true).sroxLevel(3).dynamicVm(true)
                .vmCamouflage(2).vmStateCoupling(2).runtimeIntegrity(true);
        ReverseDifficulty.Assessment sa = ReverseDifficulty.assess(
                strong, all, 14, 14, 0, 14, true);

        assertTrue("strong configuration should score clearly higher",
                sa.score >= wa.score + 30);
        assertFalse(sa.components.isEmpty());
        assertTrue(sa.toText().contains("heuristic_score"));
    }
}
