package com.kbox.core.reflection;

import com.kbox.core.log.KBoxLog;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.List;
import java.util.Map;

/**
 * 把「类名字符串常量」按重命名映射改写。
 *
 * <p>场景：{@code Class.forName("com.example.Foo")}、{@code getDeclaredMethod}、
 * 配置文件里的类名、以及各种以字符串拼装的反射入口。{@link org.objectweb.asm.commons.ClassRemapper}
 * 只改写描述符/签名里的类型引用，<b>不会</b>改 LDC 的 String 常量；重命名一旦发生，
 * 这些字符串在运行期就指向不存在的类。
 *
 * <p>两个真实故障由此而来（CtrlClient 1.8.9，renamePackages + 全量改名）：
 * <ul>
 *   <li>反射门（{@link ReflectionGateInjector}）的 allowlist 用的是改名后的类名，
 *       {@code forName} 里仍是旧名 → 被判定为越权访问，抛
 *       {@code SecurityException("KBox")}；</li>
 *   <li>即使没有反射门，旧名也会直接 {@code ClassNotFoundException}。</li>
 * </ul>
 *
 * <p>只做<b>精确匹配</b>：字符串必须整体等于某个被改名类的内部名（{@code a/b/C}）
 * 或点分名（{@code a.b.C}），因此不会误伤普通文本。必须在字符串加密之前运行。
 */
public final class ClassNameStringRemapper {

    private static final String TAG = "name-string";

    private ClassNameStringRemapper() {
    }

    /** @return 被改写的字符串常量个数。 */
    public static int apply(Map<String, ClassNode> classes, Map<String, String> classMap) {
        if (classes == null || classMap == null || classMap.isEmpty()) {
            return 0;
        }
        int rewritten = 0;
        for (ClassNode cn : classes.values()) {
            if (cn.methods == null) {
                continue;
            }
            for (MethodNode mn : (List<MethodNode>) cn.methods) {
                if (mn.instructions == null || mn.instructions.size() == 0) {
                    continue;
                }
                for (AbstractInsnNode ins = mn.instructions.getFirst(); ins != null;
                     ins = ins.getNext()) {
                    if (ins.getOpcode() != Opcodes.LDC) {
                        continue;
                    }
                    Object cst = ((LdcInsnNode) ins).cst;
                    if (!(cst instanceof String)) {
                        continue;
                    }
                    String s = (String) cst;
                    if (s.isEmpty() || s.length() > 512) {
                        continue;
                    }
                    String internal = s.indexOf('/') >= 0 ? s : s.replace('.', '/');
                    String mapped = classMap.get(internal);
                    if (mapped == null || mapped.equals(internal)) {
                        continue;
                    }
                    // 保持调用方原本使用的形式（内部名 / 点分名）。
                    String rep = s.indexOf('/') >= 0 ? mapped : mapped.replace('/', '.');
                    ((LdcInsnNode) ins).cst = rep;
                    rewritten++;
                    KBoxLog.debug(TAG, "  " + cn.name + "." + mn.name + ": \""
                            + s + "\" -> \"" + rep + "\"");
                }
            }
        }
        if (rewritten > 0) {
            KBoxLog.info(TAG, "Class-name string constants rewritten: " + rewritten);
        }
        return rewritten;
    }
}
