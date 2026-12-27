package com.kbox.cli;

import com.kbox.core.config.ConfigLoader;
import com.kbox.core.config.ProtectionConfig;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.Assert.*;

/** CLI must be able to override every ProtectionConfig capability without a config file. */
public class ProtectorCliConfigCoverageTest {

    @Test public void applySettingAcceptsAllNextGenKeysAndRejectsUnknownKeys() {
        ProtectionConfig cfg = new ProtectionConfig();
        ConfigLoader.applySetting(cfg, "enableVmp", "true", true);
        ConfigLoader.applySetting(cfg, "vmpIsa", "3", true);
        ConfigLoader.applySetting(cfg, "enableJnic", "true", true);
        ConfigLoader.applySetting(cfg, "jnicIsa", "4", true);
        ConfigLoader.applySetting(cfg, "pumpTechnology.enabled", "true", true);
        ConfigLoader.applySetting(cfg, "pumpTechnology.semantic.spt", "true", true);
        ConfigLoader.applySetting(cfg, "pumpTechnology.structure.crc", "true", true);
        ConfigLoader.applySetting(cfg, "pumpTechnology.evolution.sare", "true", true);
        ConfigLoader.applySetting(cfg, "controlFlowStrength", "3", true);
        ConfigLoader.applySetting(cfg, "vmpHetero", "true", true);
        ConfigLoader.applySetting(cfg, "vmpArchitectures", "a,b,g", true);
        ConfigLoader.applySetting(cfg, "vmpCamouflage", "2", true);
        ConfigLoader.applySetting(cfg, "vmpStateCoupling", "2", true);
        ConfigLoader.applySetting(cfg, "vmpDynamicMutation", "false", true);
        assertTrue(cfg.isEnableVmp());
        assertEquals(3, cfg.getVmpIsa());
        assertTrue(cfg.isEnableJnic());
        assertEquals(4, cfg.getJnicIsa());
        assertTrue(cfg.isPumpEnabled());
        assertTrue(cfg.isPumpSpt());
        assertTrue(cfg.isPumpCrc());
        assertTrue(cfg.isPumpSare());
        assertEquals(3, cfg.getControlFlowStrength());
        assertTrue(cfg.isVmpHetero());
        assertEquals("a,b,g", cfg.getVmpArchitectures());
        assertEquals(2, cfg.getVmpCamouflage());
        assertEquals(2, cfg.getVmpStateCoupling());
        assertFalse(cfg.isVmpDynamicMutation());
        try {
            ConfigLoader.applySetting(cfg, "noSuchOption", "true", true);
            fail("strict unknown key must be rejected");
        } catch (RuntimeException expected) {
            assertTrue(expected.getMessage().contains("unknown configuration key"));
        }
    }

    @Test public void configFileThenSetOverrideOrderIsDeterministic() throws Exception {
        Path tmp = Files.createTempFile("kbox-cli-cover-", ".conf");
        try {
            Files.write(tmp, ("enableVmp = false\n" +
                    "vmpIsa = 2\n" +
                    "pumpTechnology.enabled = false\n" +
                    "controlFlowStrength = 1\n" +
                    "vmpHetero = false\n" +
                    "vmpArchitectures = a\n" +
                    "vmpCamouflage = 0\n" +
                    "vmpStateCoupling = 0\n" +
                    "vmpDynamicMutation = true\n").getBytes("UTF-8"));
            ProtectionConfig cfg = ConfigLoader.load(tmp);
            ConfigLoader.applySetting(cfg, "enableVmp", "true", true);
            ConfigLoader.applySetting(cfg, "vmpIsa", "3", true);
            ConfigLoader.applySetting(cfg, "pumpTechnology.enabled", "true", true);
            ConfigLoader.applySetting(cfg, "controlFlowStrength", "2", true);
            ConfigLoader.applySetting(cfg, "vmpHetero", "true", true);
            ConfigLoader.applySetting(cfg, "vmpArchitectures", "b,c", true);
            ConfigLoader.applySetting(cfg, "vmpCamouflage", "2", true);
            ConfigLoader.applySetting(cfg, "vmpStateCoupling", "2", true);
            ConfigLoader.applySetting(cfg, "vmpDynamicMutation", "false", true);
            assertTrue(cfg.isEnableVmp());
            assertEquals(3, cfg.getVmpIsa());
            assertTrue(cfg.isPumpEnabled());
            assertEquals(2, cfg.getControlFlowStrength());
            assertTrue(cfg.isVmpHetero());
            assertEquals("b,c", cfg.getVmpArchitectures());
            assertEquals(2, cfg.getVmpCamouflage());
            assertEquals(2, cfg.getVmpStateCoupling());
            assertFalse(cfg.isVmpDynamicMutation());
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    @Test public void helpDocumentsGenericAndShortcutOverrides() throws Exception {
        String help = new String(Files.readAllBytes(java.nio.file.Paths.get("src/main/java/com/kbox/cli/ProtectorCli.java")), "UTF-8");
        assertTrue(help.contains("--set KEY=VALUE"));
        assertTrue(help.contains("--vmp-isa"));
        assertTrue(help.contains("--jnic-isa"));
        assertTrue(help.contains("--pump"));
        assertTrue(help.contains("--vmp-full"));
        assertTrue(help.contains("--jnic-full"));
        assertTrue(help.contains("--vmp-hetero"));
        assertTrue(help.contains("--no-vmp-hetero"));
        assertTrue(help.contains("--vmp-arch"));
        assertTrue(help.contains("--vmp-camouflage"));
        assertTrue(help.contains("--vmp-state-coupling"));
        assertTrue(help.contains("--vmp-mutation"));
        assertTrue(help.contains("--vmp-no-mutation"));
    }
}