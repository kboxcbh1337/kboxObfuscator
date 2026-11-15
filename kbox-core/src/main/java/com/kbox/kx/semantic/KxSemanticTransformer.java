package com.kbox.kx.semantic;

import com.kbox.kx.ir.KxIr;
import com.kbox.kx.ir.KxOp;

import org.objectweb.asm.Opcodes;

import java.util.ArrayList;
import java.util.List;

/**
 * 保守的语义保持转换。
 *
 * <p>只对整型（int/long）字段与数组读写插入“值域归一化”桩：
 * {@code v & -1}（int）与 {@code v & 0xFFFFFFFFFFFFFFFF}（long）。
 * 这两种掩码在 JVM 上是<b>恒等运算</b>，因此不改变任何可观察语义；
 * 它的作用是建立 IR 级的归一化边界，未来若要做值域收窄只需替换掩码常量，
 * 而不必改动控制流。桩的净栈效应为 0，因此原有栈映射帧仍然有效，
 * 只需保守增大 maxStack。</p>
 *
 * <p>不满足条件的方法（abstract/native、无指令、含 invokedynamic）原样返回，
 * 不产生任何改写。</p>
 */
public final class KxSemanticTransformer {

    /** int 恒等掩码（全 1）。 */
    private static final int INT_MASK = -1;
    /** long 恒等掩码（全 1）。 */
    private static final long LONG_MASK = -1L;

    /** 转换结果。 */
    public static final class Result {
        private final KxIr ir;
        private final int sites;
        private final boolean changed;

        Result(KxIr ir, int sites, boolean changed) {
            this.ir = ir;
            this.sites = sites;
            this.changed = changed;
        }

        public KxIr getIr() {
            return ir;
        }

        /** 插入的归一化桩数量。 */
        public int getSites() {
            return sites;
        }

        public boolean isChanged() {
            return changed;
        }
    }

    private KxSemanticTransformer() {
    }

    public static Result transform(KxIr ir) {
        if (ir == null) {
            throw new IllegalArgumentException("IR 不能为空");
        }
        if (ir.isAbstractOrNative() || ir.getOps().isEmpty()) {
            return new Result(ir, 0, false);
        }
        List<KxOp> src = ir.getOps();
        for (KxOp op : src) {
            if (op.getKind() == KxOp.Kind.INVOKEDYNAMIC) {
                return new Result(ir, 0, false);
            }
        }

        List<KxOp> out = new ArrayList<KxOp>(src.size() + 8);
        int sites = 0;
        boolean longStub = false;

        for (KxOp op : src) {
            boolean preStoreStub =
                    (op.getKind() == KxOp.Kind.INSN)
                            && (op.getOpcode() == Opcodes.IASTORE
                            || op.getOpcode() == Opcodes.LASTORE);
            if (preStoreStub) {
                if (op.getOpcode() == Opcodes.IASTORE) {
                    out.add(KxOp.insn(Opcodes.ICONST_M1));
                    out.add(KxOp.insn(Opcodes.IAND));
                } else {
                    out.add(KxOp.ldc(Long.valueOf(LONG_MASK)));
                    out.add(KxOp.insn(Opcodes.LAND));
                    longStub = true;
                }
                sites++;
            }
            out.add(op);

            boolean postReadStub = false;
            boolean isLongRead = false;
            if (op.getKind() == KxOp.Kind.FIELD_INSN
                    && (op.getOpcode() == Opcodes.GETFIELD
                    || op.getOpcode() == Opcodes.GETSTATIC)) {
                if ("I".equals(op.getDesc())) {
                    postReadStub = true;
                } else if ("J".equals(op.getDesc())) {
                    postReadStub = true;
                    isLongRead = true;
                }
            } else if (op.getKind() == KxOp.Kind.INSN) {
                if (op.getOpcode() == Opcodes.IALOAD) {
                    postReadStub = true;
                } else if (op.getOpcode() == Opcodes.LALOAD) {
                    postReadStub = true;
                    isLongRead = true;
                }
            }
            if (postReadStub) {
                if (isLongRead) {
                    out.add(KxOp.ldc(Long.valueOf(LONG_MASK)));
                    out.add(KxOp.insn(Opcodes.LAND));
                    longStub = true;
                } else {
                    out.add(KxOp.ldc(Integer.valueOf(INT_MASK)));
                    out.add(KxOp.insn(Opcodes.IAND));
                }
                sites++;
            }
        }

        if (sites == 0) {
            return new Result(ir, 0, false);
        }
        src.clear();
        src.addAll(out);
        ir.setMaxStack(ir.getMaxStack() + (longStub ? 2 : 1));
        return new Result(ir, sites, true);
    }
}
