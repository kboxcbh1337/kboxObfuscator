package com.kbox.core.pump;

import org.junit.Test;

import static org.junit.Assert.*;
import com.kbox.core.analysis.ClassGraph;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.ClassNode;
import java.io.File;
import java.nio.file.Files;

public class PumpConfigTest {
    @Test public void namespaceParsesAndAllMaxEnablesAllHardenedEntries() throws Exception {
        java.nio.file.Path p = java.nio.file.Files.createTempFile("pump", ".conf");
        java.nio.file.Files.write(p, (""
                + "pumpTechnology.enabled=true\n"
                + "pumpTechnology.compatibility.strictMode=true\n"
                + "pumpTechnology.semantic.spt=true\n"
                + "pumpTechnology.semantic.dft=true\n"
                + "pumpTechnology.semantic.tsc=true\n"
                + "pumpTechnology.object.osc=true\n"
                + "pumpTechnology.structure.crc=true\n"
                + "pumpTechnology.structure.eoc=true\n"
                + "pumpTechnology.structure.cgo=true\n"
                + "pumpTechnology.metadata.msc=true\n"
                + "pumpTechnology.evolution.mse=true\n"
                + "pumpTechnology.evolution.pgm=true\n"
                + "pumpTechnology.evolution.bdi=true\n"
                + "pumpTechnology.evolution.sare=true\n"
                + "pumpTechnology.verification.sce=true\n"
                + "pumpTechnology.assessment.sra=true\n"
                + "pumpTechnology.compatibilityEngine.acf=true\n"
                + "cfgGraphDispatcher=false\n").getBytes("UTF-8"));
        com.kbox.core.config.ProtectionConfig cfg =
                com.kbox.core.config.ConfigLoader.load(p);
        assertTrue(cfg.isPumpEnabled());
        assertTrue(cfg.isPumpAdvanced());
        assertFalse(cfg.isCfgGraphDispatcher());

        com.kbox.core.config.ProtectionConfig max = new com.kbox.core.config.ProtectionConfig();
        max.applyMaxStrength();
        assertTrue(max.isPumpAdvanced());
        assertTrue(max.isObfuscateControlFlow());
    }
}