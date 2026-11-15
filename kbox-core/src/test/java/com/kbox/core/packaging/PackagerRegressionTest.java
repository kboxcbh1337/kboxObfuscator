package com.kbox.core.packaging;

import com.kbox.core.analysis.ClassGraph;
import com.kbox.core.name.Mapping;
import org.junit.Test;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;

import java.io.IOException;
import java.util.Collections;

import static org.junit.Assert.*;

public class PackagerRegressionTest {

    @Test public void missingPreparedClassFailsClosed() {
        IOException error = assertThrows(IOException.class,
                () -> Packager.requirePreparedClass(null, "example/Target.class"));
        assertTrue(error.getMessage().contains("refusing to emit an incomplete jar"));
    }

    @Test public void preparedClassWithoutBytesFailsClosed() {
        Packager.PreparedClass prepared = new Packager.PreparedClass();
        prepared.newInternal = "example/Target";
        IOException error = assertThrows(IOException.class,
                () -> Packager.requirePreparedClass(prepared, "example/Target.class"));
        assertTrue(error.getMessage().contains("no safe rollback bytes"));
    }

    @Test public void rollbackRemapUsesMappedClassName() {
        byte[] source = classBytes("example/Original");
        Mapping mapping = new Mapping();
        mapping.mapClass("example/Original", "obf/A");

        byte[] remapped = Packager.remapRollbackBytes(source, mapping,
                new ClassGraph(), Collections.<String, String>emptyMap());

        assertEquals("obf/A", new org.objectweb.asm.ClassReader(remapped).getClassName());
    }

    @Test public void rollbackRemapRejectsUnexpectedClassName() {
        IllegalStateException error = assertThrows(IllegalStateException.class,
                () -> Packager.verifyRollbackClassName("unexpected/Name", "expected/Name"));
        assertTrue(error.getMessage().contains("unexpected/Name"));
        assertTrue(error.getMessage().contains("expected/Name"));
    }

    private static byte[] classBytes(String internalName) {
        ClassWriter writer = new ClassWriter(0);
        writer.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName,
                null, "java/lang/Object", null);
        writer.visitEnd();
        return writer.toByteArray();
    }
}
