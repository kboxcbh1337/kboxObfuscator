package com.kbox.core.vmp;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.CRC32;

/**
 * NextGen1219 VMP ISA v2 translator.
 *
 * <p>Differences from V1 are structural, not a random opcode remap:
 * <ul>
 *   <li>fixed 16-byte records and a self-describing 20-byte header;</li>
 *   <li>typed constant-pool strings ({@code S:}, {@code C:}, {@code M:});</li>
 *   <li>branch and exception targets are record indices, not byte offsets;</li>
 *   <li>AArch64-style explicit upper/lower halves for wide constants;</li>
 *   <li>strict fail-closed validation in the V2 interpreter.</li>
 * </ul>
 * Switches and 1-2 dimensional MULTIANEWARRAY are lowered by
 * {@link VmpLowering} before translation, exactly as in V1; unsupported input
 * raises {@code UnsupportedOpcodeException} instead of being silently skipped.
 */
public final class VmpTranslatorV2 {

    private VmpTranslatorV2() {}

    /** Result is kept in V1's Result type so the pipeline carries one shape. */
    public static VmpTranslator.Result translate(MethodNode mn) {
        return translate(mn, 0);
    }

    public static VmpTranslator.Result translate(MethodNode mn, int interleaveStrength) {
        if (mn == null) throw new IllegalArgumentException("V2 method node must not be null");
        if (VmpLowering.needsLowering(mn)) {
            try {
                mn = VmpLowering.lowerV2(mn);
            } catch (VmpLowering.Unsupported ex) {
                throw new VmpTranslator.UnsupportedOpcodeException(-1, ex.getMessage());
            }
        }
        // Pass 1: record index of every label. This MUST mirror the exact filler-NOP
        // schedule used by Pass 2; otherwise every label after the first instruction
        // shifts and branch/exception targets become wrong when interleaving is on.
        Map<LabelNode, Integer> labelRec = new HashMap<>();
        int rec = 0;
        long seq = 0;
        int effectiveStrength = Math.max(0, Math.min(interleaveStrength, 4));
        for (AbstractInsnNode n = mn.instructions.getFirst(); n != null; n = n.getNext()) {
            if (n instanceof LabelNode) {
                labelRec.put((LabelNode) n, rec);
            } else if (isRealInstruction(n)) {
                rec++;
                if (effectiveStrength > 0) {
                    rec += fillerNops(seq++, effectiveStrength);
                }
            } else if (n.getOpcode() >= 0) {
                // An unknown non-label node with an opcode would be lost; fail hard.
                throw new VmpTranslator.UnsupportedOpcodeException(n.getOpcode());
            }
        }

        ConstantPool cp = new ConstantPool();
        List<Rec> records = new ArrayList<>();
        seq = 0;
        for (AbstractInsnNode n = mn.instructions.getFirst(); n != null; n = n.getNext()) {
            if (!isRealInstruction(n)) continue;
            records.add(encode(n, cp, labelRec));
            int filler = interleaveStrength <= 0 ? 0
                    : fillerNops(seq++, effectiveStrength);
            for (int i = 0; i < filler; i++) records.add(new Rec(VmpOpV2.NOP, 0, 0, 0));
        }
        records.add(new Rec(VmpOpV2.END, 0, 0, 0));
        if (records.size() > 0x3FFFFFFF) {
            throw new VmpTranslator.UnsupportedOpcodeException(-1, "too many V2 records");
        }

        int[][] ex = null;
        if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) {
            ex = new int[mn.tryCatchBlocks.size()][];
            for (int i = 0; i < mn.tryCatchBlocks.size(); i++) {
                org.objectweb.asm.tree.TryCatchBlockNode tcb = mn.tryCatchBlocks.get(i);
                Integer start = labelRec.get(tcb.start);
                Integer end = labelRec.get(tcb.end);
                Integer handler = labelRec.get(tcb.handler);
                if (start == null || end == null || handler == null) {
                    throw new VmpTranslator.UnsupportedOpcodeException(-1,
                            "exception table label missing (start=" + (start != null)
                                    + ", end=" + (end != null) + ", handler=" + (handler != null) + ")");
                }
                int catchCp = tcb.type == null ? -1 : cp.classRef(tcb.type);
                ex[i] = new int[]{start, end, handler, catchCp};
            }
        }

        int maxLocalsSeen = mn.maxLocals;
        for (Rec rr : records) { if ((rr.op == VmpOpV2.ILOAD || rr.op == VmpOpV2.FLOAD || rr.op == VmpOpV2.ALOAD || rr.op == VmpOpV2.ISTORE || rr.op == VmpOpV2.FSTORE || rr.op == VmpOpV2.ASTORE || rr.op == VmpOpV2.IINC) && rr.a0 >= maxLocalsSeen) maxLocalsSeen = rr.a0 + 1; if ((rr.op == VmpOpV2.LLOAD || rr.op == VmpOpV2.DLOAD || rr.op == VmpOpV2.LSTORE || rr.op == VmpOpV2.DSTORE) && rr.a0 + 1 >= maxLocalsSeen) maxLocalsSeen = rr.a0 + 2; }
        byte[] code = writeProgram(records);
        return new VmpTranslator.Result(code, cp.toArray(), maxLocalsSeen, mn.maxStack,
                Type.getArgumentTypes(mn.desc).length, ex,
                Type.getReturnType(mn.desc).getSort(), VmpOpV2.VERSION);
    }

    /** Returns true only when the whole method can be translated without dropping semantics. */
    public static boolean isSupported(MethodNode mn) {
        if (mn == null) return false;
        try {
            translate(mn, 0);
            return true;
        } catch (VmpTranslator.UnsupportedOpcodeException e) {
            return false;
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static boolean isRealInstruction(AbstractInsnNode n) {
        return !(n instanceof LabelNode)
                && !(n instanceof org.objectweb.asm.tree.LineNumberNode)
                && !(n instanceof org.objectweb.asm.tree.FrameNode)
                && n.getOpcode() >= 0;
    }

    private static Rec encode(AbstractInsnNode n, ConstantPool cp, Map<LabelNode, Integer> labelRec) {
        int op = n.getOpcode();
        if (n instanceof InsnNode) {
            if (op == Opcodes.ICONST_M1) return new Rec(VmpOpV2.ICONST, -1, 0, 0);
            if (op >= Opcodes.ICONST_0 && op <= Opcodes.ICONST_5) {
                return new Rec(VmpOpV2.ICONST, op - Opcodes.ICONST_0, 0, 0);
            }
            if (op == Opcodes.LCONST_0 || op == Opcodes.LCONST_1) {
                return new Rec(VmpOpV2.LCONST, 0, op - Opcodes.LCONST_0, 0);
            }
            if (op == Opcodes.FCONST_0 || op == Opcodes.FCONST_1 || op == Opcodes.FCONST_2) {
                float fv = (float) (op - Opcodes.FCONST_0);
                return new Rec(VmpOpV2.FCONST, Float.floatToRawIntBits(fv), 0, 0);
            }
            if (op == Opcodes.DCONST_0 || op == Opcodes.DCONST_1) {
                double dv = (double) (op - Opcodes.DCONST_0);
                long dbits = Double.doubleToRawLongBits(dv);
                return new Rec(VmpOpV2.DCONST, (int) (dbits >>> 32), (int) dbits, 0);
            }
            int v = insnOpcode(op);
            if (v < 0) throw new VmpTranslator.UnsupportedOpcodeException(op);
            return new Rec(v, 0, 0, 0);
        }
        if (n instanceof IntInsnNode) {
            IntInsnNode i = (IntInsnNode) n;
            if (op == Opcodes.BIPUSH || op == Opcodes.SIPUSH) return new Rec(VmpOpV2.ICONST, i.operand, 0, 0);
            if (op == Opcodes.NEWARRAY) return new Rec(VmpOpV2.NEWARRAY, i.operand, 0, 0);
            throw new VmpTranslator.UnsupportedOpcodeException(op);
        }
        if (n instanceof LdcInsnNode) {
            LdcInsnNode ldc = (LdcInsnNode) n;
            if (ldc.cst instanceof String) return new Rec(VmpOpV2.STRING, cp.stringRef((String) ldc.cst), 0, 0);
            if (ldc.cst instanceof Type) {
                return new Rec(VmpOpV2.CLASS, cp.classRef(((Type) ldc.cst).getInternalName()), 0, 0);
            }
            if (ldc.cst instanceof Integer) return new Rec(VmpOpV2.ICONST, (Integer) ldc.cst, 0, 0);
            if (ldc.cst instanceof Float) return new Rec(VmpOpV2.FCONST, Float.floatToRawIntBits((Float) ldc.cst), 0, 0);
            if (ldc.cst instanceof Long) {
                long l = (Long) ldc.cst;
                return new Rec(VmpOpV2.LCONST, (int) (l >>> 32), (int) l, 0);
            }
            if (ldc.cst instanceof Double) {
                long l = Double.doubleToRawLongBits((Double) ldc.cst);
                return new Rec(VmpOpV2.DCONST, (int) (l >>> 32), (int) l, 0);
            }
            throw new VmpTranslator.UnsupportedOpcodeException(op);
        }
        if (n instanceof VarInsnNode) {
            VarInsnNode v = (VarInsnNode) n;
            int vop;
            switch (op) {
                case Opcodes.ILOAD: vop = VmpOpV2.ILOAD; break;
                case Opcodes.LLOAD: vop = VmpOpV2.LLOAD; break;
                case Opcodes.FLOAD: vop = VmpOpV2.FLOAD; break;
                case Opcodes.DLOAD: vop = VmpOpV2.DLOAD; break;
                case Opcodes.ALOAD: vop = VmpOpV2.ALOAD; break;
                case Opcodes.ISTORE: vop = VmpOpV2.ISTORE; break;
                case Opcodes.LSTORE: vop = VmpOpV2.LSTORE; break;
                case Opcodes.FSTORE: vop = VmpOpV2.FSTORE; break;
                case Opcodes.DSTORE: vop = VmpOpV2.DSTORE; break;
                case Opcodes.ASTORE: vop = VmpOpV2.ASTORE; break;
                default: throw new VmpTranslator.UnsupportedOpcodeException(op);
            }
            return new Rec(vop, v.var, 0, 0);
        }
        if (n instanceof IincInsnNode) {
            IincInsnNode inc = (IincInsnNode) n;
            return new Rec(VmpOpV2.IINC, inc.var, inc.incr, 0);
        }
        if (n instanceof JumpInsnNode) {
            JumpInsnNode j = (JumpInsnNode) n;
            int vop = jumpOpcode(op);
            if (vop < 0) throw new VmpTranslator.UnsupportedOpcodeException(op);
            Integer target = labelRec.get(j.label);
            if (target == null) throw new VmpTranslator.UnsupportedOpcodeException(op, "branch target not found");
            return new Rec(vop, target, 0, 0);
        }
        if (n instanceof FieldInsnNode) {
            FieldInsnNode f = (FieldInsnNode) n;
            int vop;
            switch (op) {
                case Opcodes.GETSTATIC: vop = VmpOpV2.GETSTATIC; break;
                case Opcodes.PUTSTATIC: vop = VmpOpV2.PUTSTATIC; break;
                case Opcodes.GETFIELD: vop = VmpOpV2.GETFIELD; break;
                case Opcodes.PUTFIELD: vop = VmpOpV2.PUTFIELD; break;
                default: throw new VmpTranslator.UnsupportedOpcodeException(op);
            }
            return new Rec(vop, cp.memberRef(f.owner, f.name, f.desc), 0, 0);
        }
        if (n instanceof MethodInsnNode) {
            MethodInsnNode m = (MethodInsnNode) n;
            int vop;
            switch (op) {
                case Opcodes.INVOKEVIRTUAL: vop = VmpOpV2.INVOKEVIRTUAL; break;
                case Opcodes.INVOKESPECIAL:
                    throw new VmpTranslator.UnsupportedOpcodeException(op,
                            "INVOKESPECIAL requires constructor/super semantics unavailable in V2");
                case Opcodes.INVOKESTATIC: vop = VmpOpV2.INVOKESTATIC; break;
                case Opcodes.INVOKEINTERFACE: vop = VmpOpV2.INVOKEINTERFACE; break;
                default: throw new VmpTranslator.UnsupportedOpcodeException(op);
            }
            return new Rec(vop, cp.memberRef(m.owner, m.name, m.desc), 0, 0);
        }
        if (n instanceof org.objectweb.asm.tree.MultiANewArrayInsnNode) {
            org.objectweb.asm.tree.MultiANewArrayInsnNode m =
                    (org.objectweb.asm.tree.MultiANewArrayInsnNode) n;
            if (m.dims == 2) {
                String desc = m.desc;
                if (!desc.startsWith("[[")) {
                    throw new VmpTranslator.UnsupportedOpcodeException(op,
                            "two-dimensional descriptor " + desc);
                }
                String component = desc.substring(2);
                int code = component.length() == 1 ? newArrayCode(component.charAt(0)) : -1;
                if (code > 0) return new Rec(VmpOpV2.NEWARRAY_DIM2, code, 0, 0);
                if (component.startsWith("L") && component.endsWith(";")
                        && component.indexOf(';') == component.length() - 1) {
                    String internal = component.substring(1, component.length() - 1);
                    if (!internal.isEmpty() && internal.indexOf('[') < 0) {
                        return new Rec(VmpOpV2.NEWARRAY_DIM2, -1, cp.classRef(internal), 0);
                    }
                }
            }
            throw new VmpTranslator.UnsupportedOpcodeException(op,
                    "unlowered multianewarray dims=" + m.dims);
        }
        if (n instanceof TypeInsnNode) {
            TypeInsnNode t = (TypeInsnNode) n;
            int vop;
            switch (op) {
                case Opcodes.NEW:
                    throw new VmpTranslator.UnsupportedOpcodeException(op,
                            "NEW requires uninitialized-object verifier semantics unavailable in V2");
                case Opcodes.ANEWARRAY: vop = VmpOpV2.ANEWARRAY; break;
                case Opcodes.CHECKCAST: vop = VmpOpV2.CHECKCAST; break;
                case Opcodes.INSTANCEOF: vop = VmpOpV2.INSTANCEOF; break;
                default: throw new VmpTranslator.UnsupportedOpcodeException(op);
            }
            return new Rec(vop, cp.classRef(t.desc), 0, 0);
        }
        throw new VmpTranslator.UnsupportedOpcodeException(op);
    }

    private static int insnOpcode(int op) {
        switch (op) {
            case Opcodes.NOP: return VmpOpV2.NOP;
            case Opcodes.ACONST_NULL: return VmpOpV2.ACONST_NULL;
            case Opcodes.ICONST_M1: return VmpOpV2.ICONST; // values handled below
            case Opcodes.ICONST_0: case Opcodes.ICONST_1: case Opcodes.ICONST_2:
            case Opcodes.ICONST_3: case Opcodes.ICONST_4: case Opcodes.ICONST_5:
                return VmpOpV2.ICONST;
            case Opcodes.LCONST_0: case Opcodes.LCONST_1: return VmpOpV2.LCONST;
            case Opcodes.FCONST_0: case Opcodes.FCONST_1: case Opcodes.FCONST_2: return VmpOpV2.FCONST;
            case Opcodes.DCONST_0: case Opcodes.DCONST_1: return VmpOpV2.DCONST;
            case Opcodes.IADD: return VmpOpV2.IADD; case Opcodes.ISUB: return VmpOpV2.ISUB;
            case Opcodes.IMUL: return VmpOpV2.IMUL; case Opcodes.IDIV: return VmpOpV2.IDIV;
            case Opcodes.IREM: return VmpOpV2.IREM; case Opcodes.INEG: return VmpOpV2.INEG;
            case Opcodes.ISHL: return VmpOpV2.ISHL; case Opcodes.ISHR: return VmpOpV2.ISHR;
            case Opcodes.IUSHR: return VmpOpV2.IUSHR; case Opcodes.IAND: return VmpOpV2.IAND;
            case Opcodes.IOR: return VmpOpV2.IOR; case Opcodes.IXOR: return VmpOpV2.IXOR;
            case Opcodes.LADD: return VmpOpV2.LADD; case Opcodes.LSUB: return VmpOpV2.LSUB;
            case Opcodes.LMUL: return VmpOpV2.LMUL; case Opcodes.LDIV: return VmpOpV2.LDIV;
            case Opcodes.LREM: return VmpOpV2.LREM; case Opcodes.LNEG: return VmpOpV2.LNEG;
            case Opcodes.LSHL: return VmpOpV2.LSHL; case Opcodes.LSHR: return VmpOpV2.LSHR;
            case Opcodes.LUSHR: return VmpOpV2.LUSHR; case Opcodes.LAND: return VmpOpV2.LAND;
            case Opcodes.LOR: return VmpOpV2.LOR; case Opcodes.LXOR: return VmpOpV2.LXOR;
            case Opcodes.LCMP: return VmpOpV2.LCMP;
            case Opcodes.FADD: return VmpOpV2.FADD; case Opcodes.FSUB: return VmpOpV2.FSUB;
            case Opcodes.FMUL: return VmpOpV2.FMUL; case Opcodes.FDIV: return VmpOpV2.FDIV;
            case Opcodes.FREM: return VmpOpV2.FREM; case Opcodes.FNEG: return VmpOpV2.FNEG;
            case Opcodes.DADD: return VmpOpV2.DADD; case Opcodes.DSUB: return VmpOpV2.DSUB;
            case Opcodes.DMUL: return VmpOpV2.DMUL; case Opcodes.DDIV: return VmpOpV2.DDIV;
            case Opcodes.DREM: return VmpOpV2.DREM; case Opcodes.DNEG: return VmpOpV2.DNEG;
            case Opcodes.FCMPL: return VmpOpV2.FCMPL; case Opcodes.FCMPG: return VmpOpV2.FCMPG;
            case Opcodes.DCMPL: return VmpOpV2.DCMPL; case Opcodes.DCMPG: return VmpOpV2.DCMPG;
            case Opcodes.I2L: return VmpOpV2.I2L; case Opcodes.I2F: return VmpOpV2.I2F;
            case Opcodes.I2D: return VmpOpV2.I2D; case Opcodes.L2I: return VmpOpV2.L2I;
            case Opcodes.L2F: return VmpOpV2.L2F; case Opcodes.L2D: return VmpOpV2.L2D;
            case Opcodes.F2I: return VmpOpV2.F2I; case Opcodes.F2L: return VmpOpV2.F2L;
            case Opcodes.F2D: return VmpOpV2.F2D; case Opcodes.D2I: return VmpOpV2.D2I;
            case Opcodes.D2L: return VmpOpV2.D2L; case Opcodes.D2F: return VmpOpV2.D2F;
            case Opcodes.I2B: return VmpOpV2.I2B; case Opcodes.I2C: return VmpOpV2.I2C;
            case Opcodes.I2S: return VmpOpV2.I2S;
            case Opcodes.POP: return VmpOpV2.POP; case Opcodes.POP2: return VmpOpV2.POP2;
            case Opcodes.DUP: return VmpOpV2.DUP; case Opcodes.DUP_X1: return VmpOpV2.DUP_X1;
            case Opcodes.DUP_X2: return VmpOpV2.DUP_X2; case Opcodes.DUP2: return VmpOpV2.DUP2;
            case Opcodes.DUP2_X1: return VmpOpV2.DUP2_X1; case Opcodes.DUP2_X2: return VmpOpV2.DUP2_X2;
            case Opcodes.SWAP: return VmpOpV2.SWAP;
            case Opcodes.ARRAYLENGTH: return VmpOpV2.ARRAYLENGTH;
            case Opcodes.AALOAD: return VmpOpV2.AALOAD; case Opcodes.AASTORE: return VmpOpV2.AASTORE;
            case Opcodes.IALOAD: return VmpOpV2.IALOAD; case Opcodes.IASTORE: return VmpOpV2.IASTORE;
            case Opcodes.BALOAD: return VmpOpV2.BALOAD; case Opcodes.BASTORE: return VmpOpV2.BASTORE;
            case Opcodes.CALOAD: return VmpOpV2.CALOAD; case Opcodes.CASTORE: return VmpOpV2.CASTORE;
            case Opcodes.SALOAD: return VmpOpV2.SALOAD; case Opcodes.SASTORE: return VmpOpV2.SASTORE;
            case Opcodes.LALOAD: return VmpOpV2.LALOAD; case Opcodes.LASTORE: return VmpOpV2.LASTORE;
            case Opcodes.FALOAD: return VmpOpV2.FALOAD; case Opcodes.FASTORE: return VmpOpV2.FASTORE;
            case Opcodes.DALOAD: return VmpOpV2.DALOAD; case Opcodes.DASTORE: return VmpOpV2.DASTORE;
            case Opcodes.MULTIANEWARRAY: return VmpOpV2.NEWARRAY_DIM2;
            case Opcodes.MONITORENTER:
            case Opcodes.MONITOREXIT:
                return -1;
            case Opcodes.ATHROW: return VmpOpV2.ATHROW;
            case Opcodes.NEW: return -1;
            case Opcodes.IRETURN: return VmpOpV2.IRETURN; case Opcodes.LRETURN: return VmpOpV2.LRETURN;
            case Opcodes.FRETURN: return VmpOpV2.FRETURN; case Opcodes.DRETURN: return VmpOpV2.DRETURN;
            case Opcodes.ARETURN: return VmpOpV2.ARETURN; case Opcodes.RETURN: return VmpOpV2.RETURN;
            default: return -1;
        }
    }

    private static int newArrayCode(char c) {
        switch (c) {
            case 'Z': return Opcodes.T_BOOLEAN;
            case 'B': return Opcodes.T_BYTE;
            case 'C': return Opcodes.T_CHAR;
            case 'S': return Opcodes.T_SHORT;
            case 'I': return Opcodes.T_INT;
            case 'J': return Opcodes.T_LONG;
            case 'F': return Opcodes.T_FLOAT;
            case 'D': return Opcodes.T_DOUBLE;
            default: return -1;
        }
    }

    private static int jumpOpcode(int op) {
        switch (op) {
            case Opcodes.IFEQ: return VmpOpV2.IFEQ; case Opcodes.IFNE: return VmpOpV2.IFNE;
            case Opcodes.IFLT: return VmpOpV2.IFLT; case Opcodes.IFGE: return VmpOpV2.IFGE;
            case Opcodes.IFGT: return VmpOpV2.IFGT; case Opcodes.IFLE: return VmpOpV2.IFLE;
            case Opcodes.IF_ICMPEQ: return VmpOpV2.IF_ICMPEQ; case Opcodes.IF_ICMPNE: return VmpOpV2.IF_ICMPNE;
            case Opcodes.IF_ICMPLT: return VmpOpV2.IF_ICMPLT; case Opcodes.IF_ICMPGE: return VmpOpV2.IF_ICMPGE;
            case Opcodes.IF_ICMPGT: return VmpOpV2.IF_ICMPGT; case Opcodes.IF_ICMPLE: return VmpOpV2.IF_ICMPLE;
            case Opcodes.IF_ACMPEQ: return VmpOpV2.IF_ACMPEQ; case Opcodes.IF_ACMPNE: return VmpOpV2.IF_ACMPNE;
            case Opcodes.IFNULL: return VmpOpV2.IFNULL; case Opcodes.IFNONNULL: return VmpOpV2.IFNONNULL;
            case Opcodes.GOTO: return VmpOpV2.GOTO;
            default: return -1;
        }
    }

    private static int fillerNops(long seq, int strength) {
        long h = seq * 0x9E3779B97F4A7C15L + 0x51ED270B + strength;
        h ^= h >>> 33; h *= 0xFF51AFD7ED558CCDL;
        h ^= h >>> 33; h *= 0xC4CEB9FE1A85EC53L;
        h ^= h >>> 33;
        return (int) (Math.floorMod(h, strength + 1L));
    }

    private static byte[] writeProgram(List<Rec> records) {
        int flags = 0;
        ByteBuffer b = ByteBuffer.allocate(VmpOpV2.HEADER_BYTES + records.size() * VmpOpV2.RECORD_BYTES)
                .order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(VmpOpV2.MAGIC);
        b.putInt(VmpOpV2.VERSION);
        b.putInt(records.size());
        b.putInt(flags);
        b.putInt(0); // checksum placeholder
        for (Rec r : records) {
            b.putInt(r.op); b.putInt(r.a0); b.putInt(r.a1); b.putInt(r.a2);
        }
        byte[] out = b.array();
        CRC32 crc = new CRC32();
        crc.update(out, VmpOpV2.HEADER_BYTES, out.length - VmpOpV2.HEADER_BYTES);
        ByteBuffer h = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN);
        h.putInt(16, (int) crc.getValue());
        return out;
    }

    private static final class Rec {
        final int op, a0, a1, a2;
        Rec(int op, int a0, int a1, int a2) { this.op = op; this.a0 = a0; this.a1 = a1; this.a2 = a2; }
    }

    /** Typed constant pool: S:/C:/M: prefixes keep resolution unambiguous. */
    static final class ConstantPool {
        private final List<Object> items = new ArrayList<>();
        private final Map<String, Integer> index = new HashMap<>();
        int stringRef(String s) { return intern("S:" + s); }
        int classRef(String internal) { return intern("C:" + internal); }
        int memberRef(String owner, String name, String desc) {
            return intern("M:" + owner + "\u0000" + name + "\u0000" + desc);
        }
        private int intern(String s) {
            Integer i = index.get(s);
            if (i != null) return i;
            items.add(s);
            i = items.size() - 1;
            index.put(s, i);
            return i;
        }
        Object[] toArray() { return items.toArray(); }
    }
}


