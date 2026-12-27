package com.kbox.core.vmp;

import com.kbox.core.BuildStateScope;
import com.kbox.runtime.HeteroVmpRuntime;
import com.kbox.runtime.VmEngineA;
import com.kbox.runtime.VmEngineB;
import com.kbox.runtime.VmEngineC;
import com.kbox.runtime.VmEngineD;
import com.kbox.runtime.VmEngineE;
import com.kbox.runtime.VmEngineF;
import com.kbox.runtime.VmEngineG;
import com.kbox.runtime.VmLinkRegistry;
import org.junit.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.HashSet;
import java.util.Set;
import java.lang.invoke.MethodHandles;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

public class HeteroVmpIntegrationTest {

    private static MethodNode calc() {
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "calc", "(II)I", null, null);
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new InsnNode(Opcodes.IMUL));
        mn.instructions.add(new InsnNode(Opcodes.ICONST_3));
        mn.instructions.add(new InsnNode(Opcodes.IADD));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        mn.maxLocals = 2;
        mn.maxStack = 3;
        return mn;
    }

    @Test
    public void allSevenHeteroArchitecturesExecuteThroughV3Backend() throws Throwable {
        synchronized (com.kbox.core.ProtectionPipeline.class) {
            try (BuildStateScope state = new BuildStateScope()) {
                byte[] seed = new byte[32];
                Arrays.fill(seed, (byte) 0x5A);
                com.kbox.runtime.HardwareKeyRing.attachBuildSeed(seed);

                String key = "example/Calc#calc#(II)I";
                VmpTranslator.Result r = VmpTranslatorV3.translate("example/Calc", calc(), 0);
                VmpMethodInjector.EncryptedV3Program ep =
                        VmpMethodInjector.encryptV3(r, "example/Calc", "calc", "(II)I");
                List<HeteroVmp.Arch> all = new ArrayList<HeteroVmp.Arch>();
                for (HeteroVmp.Arch a : HeteroVmp.Arch.values()) all.add(a);

                for (HeteroVmp.Arch arch : HeteroVmp.Arch.values()) {
                    HeteroVmp.Plan plan = HeteroVmp.plan(arch, key, 0x12345678L,
                            true, 2, 2, all);
                    HeteroVmpProgram hp = HeteroVmpProgram.fromV3(ep, plan);
                    HeteroVmpRuntime.HeteroMethod hm =
                            new HeteroVmpRuntime.HeteroMethod(hp.envelope, hp.plan);
                    for (int call = 0; call < 8; call++) {
                        Object got = HeteroVmpRuntime.executeState(
                                hm, null, new Object[] { Integer.valueOf(10 + call), Integer.valueOf(7) });
                        assertEquals("arch " + arch + " call " + call,
                                Integer.valueOf((10 + call) * 7 + 3), got);
                    }
                    assertTrue("runtime epoch must advance", HeteroVmpRuntime.runtimeEpoch(hm) >= 8);
                }
            }
        }
    }

    @Test
    public void v1AndV2BackendsAreSerializedAndExecutedByHeteroShell() throws Throwable {
        synchronized (com.kbox.core.ProtectionPipeline.class) {
            try (BuildStateScope state = new BuildStateScope()) {
                byte[] seed = new byte[32];
                Arrays.fill(seed, (byte) 0x6B);
                com.kbox.runtime.HardwareKeyRing.attachBuildSeed(seed);

                String key = "example/Calc#calc#(II)I";
                List<HeteroVmp.Arch> enabled = new ArrayList<HeteroVmp.Arch>();
                enabled.add(HeteroVmp.Arch.TOKEN);

                VmpTranslator.Result r1 = VmpTranslator.translate(calc(), 0);
                VmpMethodInjector.EncryptedProgram ep1 =
                        VmpMethodInjector.encrypt(r1, 0, 0, key);
                HeteroVmp.Plan p1 = HeteroVmp.plan(HeteroVmp.Arch.TOKEN, key,
                        0x2222, true, 2, 2, enabled);
                HeteroVmpProgram hp1 = HeteroVmpProgram.fromV1(ep1,
                        "example/Calc", "calc", "(II)I", p1);
                HeteroVmpRuntime.HeteroMethod hm1 =
                        new HeteroVmpRuntime.HeteroMethod(hp1.envelope, hp1.plan);
                assertEquals(Integer.valueOf(73),
                        HeteroVmpRuntime.executeToken(hm1, null,
                                new Object[] { Integer.valueOf(10), Integer.valueOf(7) }));

                VmpTranslator.Result r2 = VmpTranslatorV2.translate(calc(), 0);
                VmpMethodInjector.EncryptedV2Program ep2 =
                        VmpMethodInjector.encryptV2(r2, "example/Calc", "calc", "(II)I");
                HeteroVmp.Plan p2 = HeteroVmp.plan(HeteroVmp.Arch.DATAFLOW, key,
                        0x3333, true, 2, 2, enabled);
                HeteroVmpProgram hp2 = HeteroVmpProgram.fromV2(ep2, p2);
                HeteroVmpRuntime.HeteroMethod hm2 =
                        new HeteroVmpRuntime.HeteroMethod(hp2.envelope, hp2.plan);
                assertEquals(Integer.valueOf(73),
                        HeteroVmpRuntime.executeData(hm2, null,
                                new Object[] { Integer.valueOf(10), Integer.valueOf(7) }));
            }
        }
    }

    @Test
    public void allSevenIndependentEnginesExecuteAndHoldDistinctWireFormats() throws Throwable {
        synchronized (com.kbox.core.ProtectionPipeline.class) {
            try (BuildStateScope state = new BuildStateScope()) {
                byte[] seed = new byte[32];
                Arrays.fill(seed, (byte) 0x7C);
                com.kbox.runtime.HardwareKeyRing.attachBuildSeed(seed);

                ClassNode cn = fixtureClass();
                MethodNode calc = method(cn, "calc", "(II)I");
                String owner = "com/kbox/core/vmp/HeteroChainFixture";
                String key = owner + "#calc#(II)I";
                VmpTranslator.Result r = VmpTranslatorV3.translate(owner, calc, 0);
                List<HeteroVmp.Arch> all = new ArrayList<HeteroVmp.Arch>();
                for (HeteroVmp.Arch a : HeteroVmp.Arch.values()) all.add(a);

                Set<Integer> opcodes = new HashSet<Integer>();
                Set<Integer> magics = new HashSet<Integer>();
                for (HeteroVmp.Arch arch : HeteroVmp.Arch.values()) {
                    HeteroVmp.Plan plan = HeteroVmp.plan(arch, key, 0x51525354L,
                            true, 2, 2, all);
                    HeteroVmpProgram hp = HeteroVmpProgram.fromIndependent(
                            r, owner, "calc", "(II)I", plan);
                    HeteroVmpRuntime.HeteroMethod hm =
                            new HeteroVmpRuntime.HeteroMethod(hp.envelope, hp.plan);
                    HeteroVmpRuntime.bindOwner(hm, HeteroChainFixture.class, owner,
                            MethodHandles.lookup(), "calc", "(II)I");
                    for (int call = 0; call < 8; call++) {
                        int a = 10 + call, b = 7;
                        assertEquals("arch " + arch + " call " + call,
                                Integer.valueOf(a * 7 + b * 3 - 5),
                                HeteroVmpRuntime.executeState(hm, null,
                                        new Object[] { Integer.valueOf(a), Integer.valueOf(b) }));
                    }
                    assertTrue(HeteroVmpRuntime.runtimeEpoch(hm) >= 8);
                }

                int seedValue = 0x13572468;
                opcodes.add(Integer.valueOf(VmEngineA.wireOpcode(0x30, seedValue, 3)));
                opcodes.add(Integer.valueOf(VmEngineB.wireOpcode(0x30, seedValue, 3)));
                opcodes.add(Integer.valueOf(VmEngineC.wireOpcode(0x30, seedValue, 3)));
                opcodes.add(Integer.valueOf(VmEngineD.wireOpcode(0x30, seedValue, 3)));
                opcodes.add(Integer.valueOf(VmEngineE.wireOpcode(0x30, seedValue, 3)));
                opcodes.add(Integer.valueOf(VmEngineF.wireOpcode(0x30, seedValue, 3)));
                opcodes.add(Integer.valueOf(VmEngineG.wireOpcode(0x30, seedValue, 3)));
                assertEquals("each VM must have its own wire opcode map", 7, opcodes.size());

                magics.add(Integer.valueOf(VmEngineA.CONTAINER_MAGIC));
                magics.add(Integer.valueOf(VmEngineB.CONTAINER_MAGIC));
                magics.add(Integer.valueOf(VmEngineC.CONTAINER_MAGIC));
                magics.add(Integer.valueOf(VmEngineD.CONTAINER_MAGIC));
                magics.add(Integer.valueOf(VmEngineE.CONTAINER_MAGIC));
                magics.add(Integer.valueOf(VmEngineF.CONTAINER_MAGIC));
                magics.add(Integer.valueOf(VmEngineG.CONTAINER_MAGIC));
                assertEquals("each VM must have its own container magic", 7, magics.size());
                assertNotEquals(VmEngineA.AAD_DOMAIN, VmEngineB.AAD_DOMAIN);
                assertNotEquals(VmEngineF.MAGIC, VmEngineG.MAGIC);
            }
        }
    }

    @Test
    public void crossEngineChainRunsAndCouplesAllSevenStates() throws Throwable {
        synchronized (com.kbox.core.ProtectionPipeline.class) {
            try (BuildStateScope state = new BuildStateScope()) {
                byte[] seed = new byte[32];
                Arrays.fill(seed, (byte) 0x6D);
                com.kbox.runtime.HardwareKeyRing.attachBuildSeed(seed);
                VmLinkRegistry.clear();

                ClassNode cn = fixtureClass();
                String owner = "com/kbox/core/vmp/HeteroChainFixture";
                List<HeteroVmp.Arch> all = new ArrayList<HeteroVmp.Arch>();
                for (HeteroVmp.Arch a : HeteroVmp.Arch.values()) all.add(a);
                Map<String, HeteroVmpRuntime.HeteroMethod> methods =
                        new HashMap<String, HeteroVmpRuntime.HeteroMethod>();
                String[] names = { "chainA", "chainB", "chainC", "chainD", "chainE", "chainF", "chainG" };
                HeteroVmp.Arch[] arches = HeteroVmp.Arch.values();
                for (int i = 0; i < names.length; i++) {
                    MethodNode mn = method(cn, names[i], "(I)I");
                    VmpTranslator.Result r = VmpTranslatorV3.translate(owner, mn, 0);
                    HeteroVmp.Plan plan = HeteroVmp.plan(arches[i],
                            owner + "#" + names[i] + "#(I)I", 0x7000L + i,
                            false, 0, 2, all);
                    HeteroVmpProgram hp = HeteroVmpProgram.fromIndependent(
                            r, owner, names[i], "(I)I", plan);
                    HeteroVmpRuntime.HeteroMethod hm =
                            new HeteroVmpRuntime.HeteroMethod(hp.envelope, hp.plan);
                    HeteroVmpRuntime.bindOwner(hm, HeteroChainFixture.class, owner,
                            MethodHandles.lookup(), names[i], "(I)I");
                    methods.put(names[i], hm);
                }
                int input = 9;
                Object got = HeteroVmpRuntime.executeBusiness(methods.get("chainA"),
                        null, new Object[] { Integer.valueOf(input) });
                int expected = ((input + 1) * 2 + 3 - 1) ^ 7;
                expected = (expected + 4) * 3;
                assertEquals(Integer.valueOf(expected), got);
                for (String name : names) {
                    HeteroVmpRuntime.HeteroMethod hm = methods.get(name);
                    assertTrue(name + " must advance for own execution and link coupling",
                            HeteroVmpRuntime.runtimeEpoch(hm) >= 2);
                    byte[] canonical = HeteroVmpRuntime.materialize(hm);
                    assertTrue(canonical.length > 64);
                }
                VmLinkRegistry.clear();
            }
        }
    }

    private static ClassNode fixtureClass() throws Exception {
        ClassNode cn = new ClassNode();
        new ClassReader(HeteroChainFixture.class.getName()).accept(cn, ClassReader.SKIP_DEBUG);
        return cn;
    }

    private static MethodNode method(ClassNode cn, String name, String desc) {
        for (MethodNode mn : cn.methods) {
            if (name.equals(mn.name) && desc.equals(mn.desc)) return mn;
        }
        throw new AssertionError("fixture method missing: " + name + desc);
    }

    @Test
    public void tamperedIndependentEngineImageIsRejected() throws Throwable {
        synchronized (com.kbox.core.ProtectionPipeline.class) {
            try (BuildStateScope state = new BuildStateScope()) {
                byte[] seed = new byte[32];
                Arrays.fill(seed, (byte) 0x3E);
                com.kbox.runtime.HardwareKeyRing.attachBuildSeed(seed);
                ClassNode cn = fixtureClass();
                MethodNode calc = method(cn, "calc", "(II)I");
                String owner = "com/kbox/core/vmp/HeteroChainFixture";
                VmpTranslator.Result r = VmpTranslatorV3.translate(owner, calc, 0);
                List<HeteroVmp.Arch> all = new ArrayList<HeteroVmp.Arch>();
                for (HeteroVmp.Arch a : HeteroVmp.Arch.values()) all.add(a);
                byte[] bundle = HeteroVmImageEncoder.encode(r, owner, "calc", "(II)I", 0x778899);
                int firstCipher = 12 + (4 + owner.length()) + (4 + 4) + (4 + 5)
                        + 28 + 4 + 8 + 4;
                bundle[firstCipher + 24] ^= 0x40;
                HeteroVmp.Plan plan = HeteroVmp.plan(HeteroVmp.Arch.STACK,
                        owner + "#calc#(II)I", 0x778899L, false, 0, 0, all);
                HeteroVmpRuntime.Prepared prep = HeteroVmpRuntime.prepareIndependent(
                        bundle, plan.arch.id, plan.role, plan.seed, false, 0, plan.schedule);
                HeteroVmpRuntime.HeteroMethod hm =
                        new HeteroVmpRuntime.HeteroMethod(prep.envelope, prep.plan);
                try {
                    HeteroVmpRuntime.executeBusiness(hm, null,
                            new Object[] { Integer.valueOf(3), Integer.valueOf(4) });
                    fail("tampered VM-A image must fail AEAD authentication");
                } catch (RuntimeException expected) {
                    assertTrue(expected.getMessage(), expected.getMessage().contains("VM-A"));
                }
            }
        }
    }
}
