package com.kbox.core.shield;

import java.util.ArrayList;
import java.util.List;

/**
 * SROX — 构建期自研究式表示变换引擎。
 *
 * <p>闭环：</p>
 * <ol>
 *   <li><b>语义建模</b>：以提升后的 {@link Ir.IrFunc} 作为程序表示，原表示保持不变。</li>
 *   <li><b>表示探索</b>：按等级从语义保持变换空间生成候选（指令变异、常量分裂、
 *       不可达区域、控制流平坦化、数据流重排、令牌前导、异构 VM 架构/调度方式）。</li>
 *   <li><b>语义验证</b>：候选与原表示做有界差分解释执行；另对无内存访问的函数
 *       做 VM 镜像执行等价检查。</li>
 *   <li><b>可恢复性评估</b>：用结构代理指标淘汰「只变大、不变难」的候选。</li>
 *   <li><b>选择/回滚</b>：选最高分且验证通过的候选；全部失败时回滚到原有
 *       固定变换路径（绝不输出未经验证的破坏性表示）。</li>
 * </ol>
 *
 * <p>VM-A..G 架构由 {@link HeteroVm} 逐构建、逐函数选择；新前端最终落到
 * 已验证的原生 A/栈 与 B/寄存器 后端，并统一由逐镜像 Meta 层绑定执行。</p>
 */
final class SroxEngine {

    private SroxEngine() {
    }

    /** 选中的表示（VM 镜像、架构计划与可读描述）。 */
    static final class Chosen {
        byte[] image;
        HeteroVm.Plan plan;
        String desc = "";
    }

    private static final class Built {
        VmBuilder.VmBuildResult res;
        int backend;
    }

    /**
     * 为一个函数选择最终表示。
     *
     * @param rep 报告收集器（可为 null）
     * @return null 表示连原有路径都无法编译（调用方跳过该函数）
     */
    static Chosen select(Ir.IrFunc fn, ShieldOptions opts, SroxReport rep,
                         int funcRva, StringBuilder log) {
        final long buildSeed = opts == null ? 0L : opts.sroxSeed;
        if (fn == null || fn.insns.isEmpty()) {
            return null;
        }
        if (rep != null) {
            rep.seen(fn.insns.size());
        }
        // 无法解释的函数（IR_NATIVE）不能做差分验证：保留原有固定路径。
        if (SroxSemantics.hasNative(fn)) {
            if (rep != null) rep.skip(funcRva, fn.insns.size(), "native-ir (differential verify unavailable)");
            return legacy(fn, opts, buildSeed, funcRva);
        }
        if (opts == null || opts.sroxLevel <= 0
                || fn.insns.size() > opts.sroxMaxIrInsns) {
            if (rep != null) rep.skip(funcRva, fn.insns.size(), "disabled or ir too large");
            return legacy(fn, opts, buildSeed, funcRva);
        }

        final int level = Math.max(1, Math.min(3, opts.sroxLevel));
        final int rounds = Math.max(2, Math.min(16, opts.sroxRounds));
        final int verifyRuns = Math.max(1, Math.min(32, opts.sroxVerifyRuns));
        final int maxSteps = 200000;
        final boolean memFree = !SroxSemantics.hasMemory(fn);
        final List<HeteroVm.Arch> enabled = HeteroVm.enabledForBuild(opts, buildSeed);
        byte[] identityImage = null;

        long baseSeed = SroxSemantics.mix(buildSeed
                ^ ((long) funcRva * 0x9E3779B97F4A7C15L)
                ^ ((long) fn.insns.size() * 0xD6E8FEB86659FD93L));

        Chosen best = null;
        double bestScore = -1.0;
        int bestIr = fn.insns.size();
        int built = 0;
        List<String> lines = new ArrayList<String>();
        boolean verifyFail = false;

        for (int i = 0; i < rounds; ++i) {
            long cseed = SroxSemantics.mix(baseSeed + i * 0xBF58476D1CE4E5B9L);
            int roll = (int) (cseed >>> 32);
            HeteroVm.Arch arch = HeteroVm.pickArch(enabled, fn, funcRva, buildSeed, i);
            HeteroVm.Plan plan = HeteroVm.plan(arch, opts, cseed, i);
            int dispatch = plan.dispatch;

            // ---- 候选参数空间（按等级裁剪）----
            int mut;
            boolean flat;
            int cs;
            boolean dead;
            if (i == 0) {
                // 主候选：保留适用于该架构的自然变换，但不做随机过度膨胀。
                mut = Math.max(0, opts.irMutation);
                flat = level >= 2 && opts.cfgFlatten;
                cs = level >= 1 ? 1 : 0;
                dead = false;
            } else {
                mut = level == 1 ? (roll & 1) : ((roll >>> 1) % 3);
                flat = level >= 2 && opts.cfgFlatten && ((roll & 4) != 0);
                cs = level >= 1 ? ((roll & 8) == 0 ? 2 : ((roll & 16) == 0 ? 1 : 0)) : 0;
                dead = level >= 3 && ((roll & 32) != 0);
            }

            Ir.IrFunc cand = SroxTransforms.copy(fn);
            boolean didDataflow = false;
            boolean didToken = false;
            boolean didCs = false;
            boolean didDead = false;
            boolean didFlat = false;

            // 1) 架构前端变换。
            if (arch == HeteroVm.Arch.DATAFLOW || arch == HeteroVm.Arch.HYBRID) {
                didDataflow = SroxTransforms.dataflowSchedule(cand, cseed);
            }
            if (arch == HeteroVm.Arch.TOKEN || arch == HeteroVm.Arch.HYBRID) {
                didCs |= SroxTransforms.splitConstants(cand, cseed, 2);
                didToken = SroxTransforms.tokenPreamble(cand, cseed);
            }

            // 2) 通用 SROX 语义保持变换。
            if (cs > 0) {
                didCs |= SroxTransforms.splitConstants(cand, cseed, cs);
            }
            if (mut > 0) {
                IrMutate.mutate(cand, (int) (cseed ^ (cseed >>> 32)), mut);
            }
            if (dead) {
                didDead = SroxTransforms.deadRegions(cand, cseed);
            }
            if (arch == HeteroVm.Arch.CONTROL_FLOW) {
                didFlat = IrFlatten.flattenEncoded(cand, cseed);
            } else if (arch == HeteroVm.Arch.HYBRID && opts.cfgFlatten) {
                didFlat = IrFlatten.flattenEncoded(cand, cseed);
            } else if (flat) {
                didFlat = IrFlatten.flatten(cand);
            }

            // 3) 差分语义验证。
            StringBuilder why = new StringBuilder();
            if (!SroxSemantics.equivalent(fn, cand, cseed, verifyRuns, maxSteps, why)) {
                verifyFail = true;
                lines.add(arch.key + "/" + arch.cliName + "=verify:" + why);
                continue;
            }

            // 4) 按架构目标后端编译 + 镜像；失败时在同一候选内回退到另一后端。
            Built b = buildImage(cand, plan, (int) (cseed ^ (cseed >>> 32)) | 1, dispatch);
            ++built;
            if (b.res == null || !b.res.ok || b.res.image == null || b.res.image.length == 0) {
                lines.add(arch.key + "/" + arch.cliName + "=image");
                continue;
            }
            plan.backend = b.backend;

            String desc = arch.key + "/" + arch.cliName + "->" + plan.backendName()
                    + "/cam" + plan.camouflageId + ":" + plan.camouflageRole
                    + "/m" + mut
                    + "/" + (didFlat ? "flat" : "linear")
                    + "/" + (dispatch == VmIsa.DISPATCH_SWITCH ? "switch" : "table")
                    + (didDataflow ? "/+df" : "")
                    + (didToken ? "/+tok" : "")
                    + (didCs ? "/+c" : "")
                    + (didDead ? "/+d" : "");

            // 5) 镜像执行等价门（仅无内存访问的函数）。
            if (memFree) {
                if (identityImage == null) {
                    identityImage = buildIdentityImage(fn, buildSeed);
                }
                if (identityImage != null) {
                    String gate = imageGate(fn, identityImage, b.res.image, cseed, verifyRuns);
                    if (gate != null) {
                        lines.add(desc + "=image-gate:" + gate);
                        continue;
                    }
                }
            }

            SroxMetrics m = SroxMetrics.compute(fn, cand);
            double score = m.score;
            if (didDataflow || didToken || didCs || didDead || didFlat || mut > 0) {
                score = Math.min(1.0, score + 0.01);
            }
            lines.add(desc + "=" + String.format(java.util.Locale.ROOT,
                    "%.4f (%s)", score, m.summary()));
            if (score > bestScore) {
                bestScore = score;
                best = new Chosen();
                best.image = b.res.image;
                best.plan = plan;
                best.desc = desc;
                bestIr = cand.insns.size();
            }
        }

        if (best != null) {
            if (rep != null) {
                if (verifyFail) rep.verifyFailure();
                rep.accept(funcRva, fn.insns.size(), bestIr, best.desc, bestScore,
                        lines, built, best.plan.arch.key);
            }
            return best;
        }

        // 全部候选失败：回滚到原有固定路径（不输出未验证表示）。
        if (rep != null) {
            if (verifyFail) rep.verifyFailure();
            rep.reject(funcRva, fn.insns.size(), built, "no candidate passed verification", lines);
        }
        return legacy(fn, opts, buildSeed, funcRva);
    }

    /** 兼容旧调用：无函数 RVA 时使用稳定主架构。 */
    static Chosen legacy(Ir.IrFunc fn, ShieldOptions opts, long buildSeed) {
        return legacy(fn, opts, buildSeed, 0);
    }

    /**
     * 原固定路径：选择主架构 → 架构前端变换 → 变异/平坦化 → 后端编译。
     * SROX 关闭、不可验证或全部候选失败时使用。
     */
    static Chosen legacy(Ir.IrFunc fn, ShieldOptions opts, long buildSeed, int funcRva) {
        if (fn == null || fn.insns.isEmpty()) {
            return null;
        }
        int seed = (int) (buildSeed ^ (buildSeed >>> 32)) | 1;
        long cseed = SroxSemantics.mix(buildSeed ^ ((long) funcRva * 0x9E3779B97F4A7C15L));
        List<HeteroVm.Arch> enabled = HeteroVm.enabledForBuild(opts, buildSeed);
        HeteroVm.Arch arch = HeteroVm.pickArch(enabled, fn, funcRva, buildSeed, 0);
        HeteroVm.Plan plan = HeteroVm.plan(arch, opts, cseed, 0);

        Ir.IrFunc f = SroxTransforms.copy(fn);
        boolean didDataflow = false;
        boolean didToken = false;
        boolean didCs = false;
        if (arch == HeteroVm.Arch.DATAFLOW || arch == HeteroVm.Arch.HYBRID) {
            didDataflow = SroxTransforms.dataflowSchedule(f, cseed);
        }
        if (arch == HeteroVm.Arch.TOKEN || arch == HeteroVm.Arch.HYBRID) {
            didCs |= SroxTransforms.splitConstants(f, cseed, 2);
            didToken = SroxTransforms.tokenPreamble(f, cseed);
        }
        int mut = opts == null ? 1 : Math.max(0, opts.irMutation);
        if (mut > 0) {
            IrMutate.mutate(f, seed, mut);
        }
        boolean flat;
        if (arch == HeteroVm.Arch.CONTROL_FLOW) {
            flat = IrFlatten.flattenEncoded(f, cseed);
        } else if (arch == HeteroVm.Arch.HYBRID && (opts == null || opts.cfgFlatten)) {
            flat = IrFlatten.flattenEncoded(f, cseed);
        } else {
            flat = (opts == null || opts.cfgFlatten) && IrFlatten.flatten(f);
        }

        Built b = buildImage(f, plan, seed, plan.dispatch);
        if (b.res == null || !b.res.ok) {
            return null;
        }
        plan.backend = b.backend;
        Chosen c = new Chosen();
        c.image = b.res.image;
        c.plan = plan;
        c.desc = "legacy/" + arch.key + "/" + arch.cliName + "->" + plan.backendName()
                + "/cam" + plan.camouflageId + "/m" + mut
                + (didDataflow ? "/+df" : "") + (didToken ? "/+tok" : "")
                + (didCs ? "/+c" : "")
                + (flat ? "/flat" : "/linear")
                + "/" + (plan.dispatch == VmIsa.DISPATCH_SWITCH ? "switch" : "table");
        return c;
    }

    private static Built buildImage(Ir.IrFunc cand, HeteroVm.Plan plan,
                                    int seed, int dispatch) {
        IrCompile.CompileResult cr = IrCompile.irCompile(cand);
        IrCompile.CompileResultB cb = IrCompile.irCompileB(cand);
        VmBuilder.VmBuildOpt opt = new VmBuilder.VmBuildOpt();
        opt.seed = seed | 1;
        opt.dispatch = dispatch;
        opt.variantCap = VmIsa.VM_VARIANTS;

        Built out = new Built();
        if (plan.backend == 1 && cb != null && cb.ok) {
            out.res = VmBuilder.vmBuildB(cb.program, opt);
            out.backend = 1;
            if (out.res.ok) return out;
        }
        if (plan.backend == 0 && cr != null && cr.ok) {
            out.res = VmBuilder.vmBuild(cr.program, opt);
            out.backend = 0;
            if (out.res.ok) return out;
        }
        // backend fallback
        if (plan.backend == 1 && cr != null && cr.ok) {
            out.res = VmBuilder.vmBuild(cr.program, opt);
            out.backend = 0;
            if (out.res.ok) return out;
        }
        if (plan.backend == 0 && cb != null && cb.ok) {
            out.res = VmBuilder.vmBuildB(cb.program, opt);
            out.backend = 1;
            return out;
        }
        if (out.res == null) {
            out.res = new VmBuilder.VmBuildResult();
            out.res.ok = false;
            out.res.err = VmIsa.VM_ERR_FAULT;
        }
        return out;
    }

    // ---- 镜像等价门 ----

    private static byte[] buildIdentityImage(Ir.IrFunc fn, long seed) {
        IrCompile.CompileResult cr = IrCompile.irCompile(fn);
        if (!cr.ok) {
            return null;
        }
        VmBuilder.VmBuildOpt opt = new VmBuilder.VmBuildOpt();
        opt.seed = (int) (seed ^ (seed >>> 32)) | 1;
        opt.dispatch = VmIsa.DISPATCH_SWITCH;
        opt.variantCap = VmIsa.VM_VARIANTS;
        VmBuilder.VmBuildResult br = VmBuilder.vmBuild(cr.program, opt);
        return br.ok ? br.image : null;
    }

    /**
     * 对无内存访问函数执行「原镜像 vs 候选镜像」等价检查。
     *
     * @return null 表示通过（或不适用），否则返回失败原因
     */
    private static String imageGate(Ir.IrFunc fn, byte[] base, byte[] cand,
                                    long seed, int runs) {
        int gateRuns = Math.max(1, Math.min(2, runs));
        for (int k = 0; k < gateRuns; ++k) {
            long[] in = new long[VmIsa.VM_MACH_GPRS];
            for (int g = 0; g < in.length; ++g) {
                in[g] = SroxSemantics.mix(seed + 0x94D049BB133111EBL * (g + 1 + k * 17));
            }
            long[] a = in.clone();
            long[] b = in.clone();
            int[] oa = new int[1];
            int[] ob = new int[1];
            int ra = VmEngine.vmExecMach(base, base.length, a, oa, null);
            if (ra != VmIsa.VM_OK) {
                return null;      // 原镜像本身不可在 Java 引擎执行：该门不适用
            }
            int rb = VmEngine.vmExecMach(cand, cand.length, b, ob, null);
            if (rb != VmIsa.VM_OK) {
                return "rc=" + rb;
            }
            if (oa[0] != ob[0]) {
                return "ret-diff";
            }
            for (int g = 0; g < a.length; ++g) {
                if (a[g] != b[g]) {
                    return "gpr" + g + "-diff";
                }
            }
        }
        return null;
    }
}
