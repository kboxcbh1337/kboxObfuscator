package com.kbox.core.minecraft;

import com.kbox.core.analysis.ClassGraph;
import com.kbox.core.config.ProtectionConfig;
import org.junit.Test;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;

import java.nio.charset.StandardCharsets;

import static org.junit.Assert.*;

/** Minecraft loader auto-detection and conservative self-compatibility rules. */
public class MinecraftModDetectorTest {
    private static byte[] emptyClass(String name) {
        ClassNode cn = new ClassNode();
        cn.version = 52; cn.access = Opcodes.ACC_PUBLIC;
        cn.name = name; cn.superName = "java/lang/Object";
        ClassWriter cw = new ClassWriter(0);
        cn.accept(cw);
        return cw.toByteArray();
    }
    private static ClassGraph graph() {
        ClassGraph g = new ClassGraph();
        for (String n : new String[]{"com/example/mod/Main", "com/example/mod/MixinImpl"}) {
            g.addClass(n, new ClassNode(), emptyClass(n));
        }
        return g;
    }

    @Test public void fabricEntryPointsMixinAndResourcesAreKept() {
        ClassGraph g = graph();
        g.getResources().put("fabric.mod.json", ("{\"entrypoints\":{\"main\":[\"com.example.mod.Main\"]}," +
                "\"mixins\":[\"mod.mixins.json\"]}").getBytes(StandardCharsets.UTF_8));
        g.getResources().put("mod.mixins.json", ("{\"package\":\"com.example.mod.mixin\"}").getBytes(StandardCharsets.UTF_8));
        ProtectionConfig cfg = new ProtectionConfig();
        MinecraftModDetector d = new MinecraftModDetector(g, cfg);
        MinecraftModDetector.Result r = d.detect();
        assertTrue(r.isMod());
        assertEquals(MinecraftModPresets.ModLoader.FABRIC, r.loader);
        assertTrue(r.entryClasses.contains("com/example/mod/Main"));
        assertTrue(r.protectedResources.contains("fabric.mod.json"));
        assertTrue(r.protectedResources.contains("mod.mixins.json"));
        d.apply(r);
        assertTrue(cfg.getKeepPrefixes().contains("com.example.mod.Main"));
        assertTrue(cfg.getBodyProtectExcludePrefixes().contains("com/example/mod/Main"));
        assertTrue(cfg.getExcludeResourcePatterns().contains("fabric.mod.json"));
        assertFalse(cfg.isEnableVmp());
        assertFalse(cfg.isEncryptClasses());
        assertFalse(cfg.isBrainfuckLoader());
    }

    @Test public void bukkitEntryIsDetectedAndPreserved() {
        ClassGraph g = graph();
        g.getResources().put("plugin.yml", ("main: com.example.mod.Main\n").getBytes(StandardCharsets.UTF_8));
        ProtectionConfig cfg = new ProtectionConfig();
        MinecraftModDetector d = new MinecraftModDetector(g, cfg);
        MinecraftModDetector.Result r = d.detect();
        assertEquals(MinecraftModPresets.ModLoader.BUKKIT, r.loader);
        assertTrue(r.entryClasses.contains("com/example/mod/Main"));
        d.apply(r);
        assertTrue(cfg.getKeepPrefixes().contains("com.example.mod.Main"));
        assertTrue(cfg.getBodyProtectExcludePrefixes().contains("com/example/mod/Main"));
    }
    @Test public void forgeLikeModKeepsEventHandlerAndEntryBodiesVerbatim() {
        ClassGraph g = graph();
        com.kbox.core.config.ProtectionConfig cfg = new com.kbox.core.config.ProtectionConfig();
        g.getResources().put("META-INF/mods.toml", ("modLoader=\"javafml\"\nloaderVersion=\"[1,)\"\nmodId=\"demo\"\n").getBytes(StandardCharsets.UTF_8));
        g.getResources().put("mcmod.info", ("[{\"modid\":\"demo\",\"class\":\"com.example.mod.Main\"}]").getBytes(StandardCharsets.UTF_8));
        // Build a @Mod entry class with an annotated event method using ASM only.
        ClassNode entry = new ClassNode();
        entry.version = 52; entry.access = Opcodes.ACC_PUBLIC;
        entry.name = "com/example/mod/Main"; entry.superName = "java/lang/Object";
        org.objectweb.asm.tree.AnnotationNode mod = new org.objectweb.asm.tree.AnnotationNode("Lnet/minecraftforge/fml/common/Mod;");
        mod.values = new java.util.ArrayList<Object>();
        mod.values.add("modid"); mod.values.add("demo");
        entry.visibleAnnotations = new java.util.ArrayList<org.objectweb.asm.tree.AnnotationNode>();
        entry.visibleAnnotations.add(mod);
        org.objectweb.asm.tree.MethodNode handler = new org.objectweb.asm.tree.MethodNode(
                Opcodes.ACC_PUBLIC, "onEvent", "()V", null, null);
        org.objectweb.asm.tree.AnnotationNode ev = new org.objectweb.asm.tree.AnnotationNode("Lnet/minecraftforge/fml/common/eventhandler/SubscribeEvent;");
        handler.visibleAnnotations = new java.util.ArrayList<org.objectweb.asm.tree.AnnotationNode>();
        handler.visibleAnnotations.add(ev);
        entry.methods.add(handler);
        ClassWriter cw = new ClassWriter(0); entry.accept(cw);
        g.addClass(entry.name, entry, cw.toByteArray());

        MinecraftModDetector.Result r = new MinecraftModDetector(g, cfg).detect();
        assertTrue(r.isMod());
        new MinecraftModDetector(g, cfg).apply(r);
        assertTrue(cfg.getKeepPrefixes().contains("com.example.mod.Main"));
        assertTrue(cfg.getBodyProtectExcludePrefixes().contains("com/example/mod/Main"));
        assertTrue("members=" + cfg.getKeepMembers(), cfg.getKeepMembers().contains("com.example.mod.Main#onEvent#()V"));
        assertTrue(cfg.getExcludeResourcePatterns().contains("META-INF/mods.toml"));
    }

}