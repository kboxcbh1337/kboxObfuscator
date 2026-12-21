package com.kbox.core.cfg;

import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.LabelNode;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** A contiguous, single-entry basic block in a JVM method CFG. */
public final class CfgBasicBlock {
    public final int id;
    public final int startIndex;
    public final int endIndex; // inclusive instruction-list index
    public final LabelNode entry;
    public final List<CfgBasicBlock> successors = new ArrayList<>();
    public final List<CfgBasicBlock> predecessors = new ArrayList<>();
    public final List<CfgBasicBlock> exceptionSuccessors = new ArrayList<>();
    public final List<CfgBasicBlock> exceptionPredecessors = new ArrayList<>();
    public final List<AbstractInsnNode> instructions = new ArrayList<>();

    CfgBasicBlock(int id, int startIndex, int endIndex, LabelNode entry) {
        this.id = id;
        this.startIndex = startIndex;
        this.endIndex = endIndex;
        this.entry = entry;
    }

    public boolean isEntry() { return id == 0; }
    public boolean isTerminal() {
        if (instructions.isEmpty()) return true;
        AbstractInsnNode last = instructions.get(instructions.size() - 1);
        int op = last.getOpcode();
        return op == org.objectweb.asm.Opcodes.RETURN || op == org.objectweb.asm.Opcodes.IRETURN
                || op == org.objectweb.asm.Opcodes.LRETURN || op == org.objectweb.asm.Opcodes.FRETURN
                || op == org.objectweb.asm.Opcodes.DRETURN || op == org.objectweb.asm.Opcodes.ARETURN
                || op == org.objectweb.asm.Opcodes.ATHROW
                || last instanceof org.objectweb.asm.tree.JumpInsnNode
                || (last instanceof org.objectweb.asm.tree.TableSwitchInsnNode || last instanceof org.objectweb.asm.tree.LookupSwitchInsnNode);
    }

    public boolean hasFallThrough() {
        if (instructions.isEmpty()) return true;
        AbstractInsnNode last = instructions.get(instructions.size() - 1);
        if (last instanceof org.objectweb.asm.tree.JumpInsnNode
                && last.getOpcode() == org.objectweb.asm.Opcodes.GOTO) return false;
        if ((last instanceof org.objectweb.asm.tree.TableSwitchInsnNode || last instanceof org.objectweb.asm.tree.LookupSwitchInsnNode)) return false;
        int op = last.getOpcode();
        return op != org.objectweb.asm.Opcodes.RETURN && op != org.objectweb.asm.Opcodes.IRETURN
                && op != org.objectweb.asm.Opcodes.LRETURN && op != org.objectweb.asm.Opcodes.FRETURN
                && op != org.objectweb.asm.Opcodes.DRETURN && op != org.objectweb.asm.Opcodes.ARETURN
                && op != org.objectweb.asm.Opcodes.ATHROW;
    }

    public int opcodeCount() {
        int n = 0;
        for (AbstractInsnNode i : instructions) if (i.getOpcode() >= 0) n++;
        return n;
    }
}


