package com.kbox.core.name;

import com.kbox.core.analysis.ClassGraph;
import com.kbox.core.analysis.MemberRef;
import com.kbox.core.config.FileSelector;
import com.kbox.core.config.ProtectionConfig;
import com.kbox.core.log.KBoxLog;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Identifier obfuscation: renames classes (simple name only; packages
 * are preserved to keep Spring/component-scan &amp; resource-path lookups working),
 * methods and fields while respecting override equivalence and the retention
 * decision tree.
 *
 * <p>Algorithm:
 * <ol>
 *   <li>Union-find over the class hierarchy so two classes that share an
 *       inheritance edge end up in the same <em>component</em>.</li>
 *   <li>For every distinct {@code (name, desc)} pair, gather all declaring
 *       owners; those that share a component form one <em>rename group</em>.</li>
 *   <li>A group is renamed iff <strong>none</strong> of its members is kept
 *       (so a single kept override pins the whole group, matching JVM
 *       override semantics). The same new name is assigned to every member.</li>
 *   <li>Classes are renamed if not kept; only the simple name changes.</li>
 * </ol>
 *
 * The resulting {@link Mapping} is applied via a custom {@link Remapper} that
 * walks the super chain for inherited members so method/field instructions
 * referencing an inheritor still resolve to the group's new name.
 */
public final class NameObfuscator {

    private static final String TAG = "names";

    private final ClassGraph graph;
    private final ProtectionConfig cfg;
    private final Mapping mapping = new Mapping();
    private final RetentionDecision decision;

    public NameObfuscator(ClassGraph graph, ProtectionConfig cfg) {
        this.graph = graph;
        this.cfg = cfg;
        this.decision = new RetentionDecision(graph, cfg);
        // keep-spec extends/implements 条件需要沿父链解析 ClassNode。
        com.kbox.core.config.KeepSpecs.GRAPH_SUPPLIER = graph.getClasses()::get;
    }

    public Mapping compute() {
        // Z9 incremental: pre-load class renames from a previous build's
        // mapping file (if configured) so they're reused below.
        MappingLoader.loadInto(mapping, cfg.getUseMapping());
        // 商业级命名策略：词典 / 关键字 / hash / 重载诱导（条目 16-19）。
        String mode = cfg.getNameMode() == null ? "ascii" : cfg.getNameMode().toLowerCase(java.util.Locale.ROOT);
        if (!cfg.getNameDictionary().isEmpty()) {
            mapping.setDictionary(cfg.getNameDictionary());
            mapping.setNameStyle(Mapping.NameStyle.DICTIONARY);
        } else if ("keywords".equals(mode)) {
            mapping.setNameStyle(Mapping.NameStyle.KEYWORDS);
        } else if ("mixed".equals(mode) || "ili".equals(mode)) {
            // "Ili1" 式：大小写混排 + 数字后缀，包名与类名同时随机。
            mapping.setNameStyle(Mapping.NameStyle.MIXED);
        } else if ("camel".equals(mode)) {
            mapping.setNameStyle(Mapping.NameStyle.CAMEL);
        }
        buildUnionFind();
        renameClasses();
        renameMethods();
        renameFields();
        KBoxLog.info(TAG, "Renamed " + mapping.getClassMap().size() + " classes, "
                + mapping.getMethodMap().size() + " methods, "
                + mapping.getFieldMap().size() + " fields");
        return mapping;
    }

    // ---------- class renaming ----------

    /**
     * Renames classes. When {@code renamePackages} is enabled, the entire
     * package path is replaced with a random obfuscated package, so the
     * decompiled directory structure becomes meaningless (e.g.
     * {@code com.example.service.User} -> {@code a.b.c.X}). Otherwise only the
     * simple class name is renamed and the package is preserved (default, for
     * Spring/component-scan &amp; resource-path compatibility).
     *
     * <p>Package renaming keeps the same depth as the original to preserve
     * Spring Boot's {@code BOOT-INF/classes/} layout expectations, and never
     * renames the package of a kept class (entry points, reflection targets,
     * Mixin classes, etc.).
     */
    private void renameClasses() {
        if (!cfg.isRenameIdentifiers()) return;   // rename=false: 类/方法/字段均不重命名
        // flattenPackages>0 隐式启用包重命名（条目 20：包扁平化策略矩阵）。
        boolean pkgRename = cfg.isRenamePackages() || cfg.getFlattenPackages() > 0;
        int flatDepth = cfg.getFlattenPackages();
        // Deterministic package map when renamePackages is on: every class of
        // an ORIGINAL package (including nested '$' classes, which share the
        // enclosing class's package) must land in the SAME new package, and a
        // package that contains a kept or library class keeps its original
        // name. Otherwise package-private access breaks (e.g. a package-private
        // enum used by its enclosing class ends up in a different package ->
        // IllegalAccessError at runtime).
        Map<String, String> newPkgs = null;
        if (pkgRename) {
            newPkgs = new HashMap<>();
            Map<String, Boolean> pkgSpecial = new HashMap<>();
            for (String internal : graph.getClasses().keySet()) {
                int slash = internal.lastIndexOf('/');
                if (slash < 0) continue;
                String pkg = internal.substring(0, slash);
                boolean special = decision.keepClass(internal)
                        || !cfg.shouldTransformClass(internal);
                pkgSpecial.merge(pkg, special, Boolean::logicalOr);
            }
            // flattenPackages=1: 所有可改包压进同一个新包；=N：固定 N 层随机包树。
            String flatPkg = flatDepth == 1 ? mapping.newName() : null;
            for (String internal : graph.getClasses().keySet()) {
                int slash = internal.lastIndexOf('/');
                if (slash < 0) continue;
                String pkg = internal.substring(0, slash);
                if (Boolean.TRUE.equals(pkgSpecial.get(pkg))) {
                    newPkgs.put(pkg, pkg);
                } else if (flatDepth == 1) {
                    newPkgs.put(pkg, flatPkg);
                } else if (flatDepth > 1) {
                    newPkgs.computeIfAbsent(pkg, k -> randomPackageOfDepth(flatDepth));
                } else {
                    newPkgs.computeIfAbsent(pkg, k -> randomPackageName(k));
                }
            }
        }
        for (String internal : graph.getClasses().keySet()) {
            if (decision.keepClass(internal)) {
                KBoxLog.debug(TAG, "keep-class " + internal + " (retention: keepSet="
                        + graph.getKeepSet().contains(com.kbox.core.analysis.MemberRef.ofClass(internal))
                        + " cfgKept=" + cfg.isKept(internal)
                        + " keepPrefixes=" + cfg.getKeepPrefixes()
                        + " mc=" + graph.getManifestMainClass()
                        + " lib=" + cfg.isLibraryClass(internal) + ")");
                continue;
            }
            // Library classes are never renamed (single canonical decision via
            // LibraryClassifier — covers JDK, commons-lang3, Guava, Spring, etc.).
            if (!cfg.shouldTransformClass(internal)) {
                KBoxLog.debug(TAG, "keep-class " + internal + " (library/kept/scope)");
                continue;
            }
            int slash = internal.lastIndexOf('/');
            String newName;
            // Z9 incremental reuse: if the old mapping already renamed this
            // class (loaded via MappingLoader.loadInto), reuse that exact name
            // so the class keeps the same obfuscated identity across versions.
            // Only honoured when the mapped name is not itself already taken by
            // a different current class (safe collision guard).
            String oldMapped = mapping.getClassMap().get(internal);
            if (oldMapped != null && !oldMapped.equals(internal)
                    && !graph.getClasses().containsKey(oldMapped)) {
                newName = oldMapped;
            } else if (pkgRename) {
                // Folder/package randomization: replace the whole package path
                // with a freshly generated one (same depth by default, fixed
                // depth when flattenPackages>0, single shared package when =1).
                String pkg = slash >= 0 ? internal.substring(0, slash) : "";
                String newPkg = pkg.isEmpty() ? "" : newPkgs.get(pkg);
                String simple = cfg.isNameHash()
                        ? uniqueHashClassName(pkg, internal.substring(slash + 1))
                        : mapping.newName();
                newName = newPkg.isEmpty() ? simple : newPkg + "/" + simple;
            } else {
                String pkg = slash >= 0 ? internal.substring(0, slash + 1) : "";
                String simple = cfg.isNameHash()
                        ? uniqueHashClassName(pkg, internal.substring(slash + 1))
                        : mapping.newName();
                newName = pkg + simple;
            }
            mapping.mapClass(internal, newName);
        }
    }

    /** 确定性 hash 类名（nameHash=true）：同一输入+盐 → 稳定短名，便于 CI 差分。 */
    private String uniqueHashClassName(String pkg, String simple) {
        String salt = cfg.getNameSalt() == null || cfg.getNameSalt().isEmpty()
                ? "kbox" : cfg.getNameSalt();
        String cand = mapping.hashName(salt, pkg + simple, 8);
        int n = 1;
        Set<String> existing = new HashSet<>(graph.getClasses().keySet());
        for (String v : mapping.getClassMap().values()) existing.add(v);
        while (existing.contains(pkg + cand)) {
            cand = mapping.hashName(salt, pkg + simple + "$" + (n++), 8);
        }
        return cand;
    }

    /**
     * Generate a random package of the same depth as the original. Each path
     * segment is a short random identifier. The first segment is short (1-2
     * chars) to keep the layout compact; deeper segments use longer names.
     */
    private String randomPackageName(String pkg) {
        String[] segs = pkg.split("/");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < segs.length; i++) {
            if (i > 0) sb.append('/');
            // Each obfuscated segment is a fresh short name. We reuse the
            // mapping's name generator so the names are consistent with the
            // class-name generator's pool.
            sb.append(mapping.newName());
        }
        return sb.toString();
    }

    /** Generate a random package of EXACTLY {@code depth} segments (flattenPackages=N). */
    private String randomPackageOfDepth(int depth) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < depth; i++) {
            if (i > 0) sb.append('/');
            sb.append(mapping.newName());
        }
        return sb.toString();
    }

    // ---------- method renaming (override-equivalence aware) ----------

    @SuppressWarnings("unchecked")
    private void renameMethods() {
        if (!cfg.isRenameIdentifiers()) return;   // rename=false: 跳过
        // 1. Index every declared method by (name#desc) -> list of owners.
        Map<String, List<String>> byNameDesc = new HashMap<>();
        for (ClassNode cn : graph.getClasses().values()) {
            if (cn.methods == null) continue;
            for (MethodNode mn : (List<MethodNode>) cn.methods) {
                if (mn.name.charAt(0) == '<') continue; // never rename ctors
                byNameDesc.computeIfAbsent(mn.name + "#" + mn.desc,
                        k -> new ArrayList<>()).add(cn.name);
            }
        }
        // 2. For each (name,desc), group owners by inheritance component and decide.
        for (Map.Entry<String, List<String>> e : byNameDesc.entrySet()) {
            int hash = e.getKey().indexOf('#');
            String name = e.getKey().substring(0, hash);
            String desc = e.getKey().substring(hash + 1);
            List<String> owners = e.getValue();
            // Group by find() component.
            Map<String, List<String>> groups = new HashMap<>();
            for (String o : owners) {
                groups.computeIfAbsent(find(o), k -> new ArrayList<>()).add(o);
            }
            for (List<String> group : groups.values()) {
                renameMethodGroup(group, name, desc);
            }
        }
    }

    private void renameMethodGroup(List<String> owners, String name, String desc) {
        // If ANY member is kept OR its declaring class is untransformable
        // (library / KBox runtime / kept-prefix — see LibraryClassifier),
        // pin the entire group to its original name. Renaming a method whose
        // declaring class is protected would desync definitions from call
        // sites (NoSuchMethodError in self-obfuscation: com.kbox.runtime.*
        // methods must keep their names because the engine's own injected
        // bootstrap/plaintext classes reference them by exact signature).
        for (String o : owners) {
            if (!cfg.shouldTransformClass(o)) return; // untransformable -> keep original name
            ClassNode cn = graph.getClasses().get(o);
            if (cn != null && decision.keepMethod(cn, name, desc)) {
                return; // keep original name for everyone
            }
        }
        // 条目 26：SDK 分层 —— 组内任一声明为 public/protected 则整体保留原名。
        if (cfg.isOnlyRenamePrivate()) {
            for (String o : owners) {
                ClassNode cn = graph.getClasses().get(o);
                if (cn == null) return;
                for (MethodNode mn : (List<MethodNode>) cn.methods) {
                    if (mn.name.equals(name) && mn.desc.equals(desc)
                            && (mn.access & (org.objectweb.asm.Opcodes.ACC_PUBLIC
                            | org.objectweb.asm.Opcodes.ACC_PROTECTED)) != 0) {
                        return;
                    }
                }
            }
        }
        // Otherwise assign one shared new name to all members of the group.
        String newName;
        if (cfg.isNameHash()) {
            newName = uniqueHashMember(owners.get(0) + "#" + name + "#" + desc, owners, desc, true);
        } else if (cfg.isOverloadInduction()) {
            newName = nextOverloadName(owners, desc);
        } else {
            newName = mapping.newName();
        }
        for (String o : owners) {
            mapping.mapMethod(o, name, desc, newName);
            assignedMethods.add(o + "#" + newName + "#" + desc);
        }
    }

    /** 已分配的 (owner, newName, desc)，供重载诱导 / hash 命名查重。 */
    private final Set<String> assignedMethods = new HashSet<>();
    private final Set<String> assignedFields = new HashSet<>();
    /** 重载诱导的名字池游标：每 4 个方法组共享一个名字（JVM 按描述符区分）。 */
    private int overloadIdx = 0;

    /**
     * 条目 16：重载诱导。不同 (name,desc) 的方法组从同一池取名，显著提高
     * 同名不同描述符密度。取名前校验候选名在组内所有 owner 上未与
     * 「已声明方法」或「已分配新名」冲突（同 owner 同名同 desc 会触发
     * ClassFormatError，必须跳过）。
     */
    private String nextOverloadName(List<String> owners, String desc) {
        while (true) {
            String cand = mapping.nameFor(overloadIdx / 4);
            overloadIdx++;
            if (isFreeMethodName(owners, cand, desc)) return cand;
        }
    }

    /** 确定性 hash 成员名（nameHash=true）：组身份做 key，同盐同输入同输出。 */
    private String uniqueHashMember(String key, List<String> owners, String desc, boolean method) {
        String salt = cfg.getNameSalt() == null || cfg.getNameSalt().isEmpty()
                ? "kbox" : cfg.getNameSalt();
        String cand = mapping.hashName(salt, key, 8);
        int n = 1;
        while (method ? !isFreeMethodName(owners, cand, desc)
                      : !isFreeFieldName(owners.get(0), cand, desc)) {
            cand = mapping.hashName(salt, key + "$" + (n++), 8);
        }
        return cand;
    }

    /** 候选方法名在 owners 及其类节点中是否可用（无同名同描述符声明/分配）。 */
    private boolean isFreeMethodName(List<String> owners, String cand, String desc) {
        for (String o : owners) {
            ClassNode cn = graph.getClasses().get(o);
            if (cn != null && cn.methods != null) {
                for (MethodNode mn : (List<MethodNode>) cn.methods) {
                    if (mn.name.equals(cand) && mn.desc.equals(desc)) return false;
                }
            }
            if (assignedMethods.contains(o + "#" + cand + "#" + desc)) return false;
        }
        return true;
    }

    private boolean isFreeFieldName(String owner, String cand, String desc) {
        ClassNode cn = graph.getClasses().get(owner);
        if (cn != null && cn.fields != null) {
            for (FieldNode fn : (List<FieldNode>) cn.fields) {
                if (fn.name.equals(cand) && fn.desc.equals(desc)) return false;
            }
        }
        return !assignedFields.contains(owner + "#" + cand + "#" + desc);
    }

    // ---------- field renaming ----------

    @SuppressWarnings("unchecked")
    private void renameFields() {
        if (!cfg.isRenameIdentifiers()) return;   // rename=false: 跳过
        // Fields don't have override semantics, but a field hidden by a same-named
        // field in a subclass is independent; rename each declaration independently.
        for (ClassNode cn : graph.getClasses().values()) {
            // Library / KBox runtime / kept classes keep their field names too
            // (same reasoning as renameMethodGroup above — a renamed field in a
            // protected class desyncs readers/writers from the declaration).
            if (!cfg.shouldTransformClass(cn.name)) continue;
            if (cn.fields == null) continue;
            for (FieldNode fn : (List<FieldNode>) cn.fields) {
                if (decision.keepField(cn, fn.name, fn.desc)) continue;
                // 条目 26：public/protected 字段保留（SDK 模式）。
                if (cfg.isOnlyRenamePrivate()
                        && (fn.access & (org.objectweb.asm.Opcodes.ACC_PUBLIC
                        | org.objectweb.asm.Opcodes.ACC_PROTECTED)) != 0) {
                    continue;
                }
                String newName;
                if (cfg.isNameHash()) {
                    newName = uniqueHashMember(cn.name + "#" + fn.name + "#" + fn.desc,
                            java.util.Collections.singletonList(cn.name), fn.desc, false);
                } else if (cfg.isSeparateFieldNamespace()) {
                    // 条目 27：字段独立命名空间（单独字母表计数器）。
                    newName = mapping.newFieldName();
                } else {
                    newName = mapping.newName();
                }
                mapping.mapField(cn.name, fn.name, fn.desc, newName);
                assignedFields.add(cn.name + "#" + newName + "#" + fn.desc);
            }
        }
    }

    // ---------- union-find over the class hierarchy ----------

    private final Map<String, String> parent = new HashMap<>();

    private void buildUnionFind() {
        for (String c : graph.getClasses().keySet()) parent.put(c, c);
        for (ClassNode cn : graph.getClasses().values()) {
            if (cn.superName != null && graph.getClasses().containsKey(cn.superName)) {
                union(cn.name, cn.superName);
            }
            if (cn.interfaces != null) {
                for (String itf : (List<String>) cn.interfaces) {
                    if (graph.getClasses().containsKey(itf)) union(cn.name, itf);
                }
            }
        }
    }

    private String find(String x) {
        String root = x;
        while (true) {
            String p = parent.get(root);
            if (p == null || p.equals(root)) break;
            root = p;
        }
        // Path compression.
        String cur = x;
        while (!cur.equals(root)) {
            String p = parent.get(cur);
            parent.put(cur, root);
            cur = p;
        }
        return root;
    }

    private void union(String a, String b) {
        String ra = find(a), rb = find(b);
        if (!ra.equals(rb)) parent.put(ra, rb);
    }

    // ---------- apply to a single class ----------

    /**
     * Rewrites class-name strings stored in annotation values. Forge resolves
     * {@code @Mod(clientSide=..., serverSide=...)} / {@code @SidedProxy} proxies
     * and several other annotations by reflection on the literal string, so a
     * renamed target must be rewritten here or the loader fails with
     * {@code ClassNotFoundException: <old.Proxy.Class>} after a successful scan.
     */
    private void rewriteAnnotationStringConstants(ClassNode cn) {
        if (mapping.getClassMap().isEmpty()) return;
        rewriteAnnotations(cn.visibleAnnotations);
        rewriteAnnotations(cn.invisibleAnnotations);
        if (cn.fields != null) {
            for (Object fo : cn.fields) {
                FieldNode fn = (FieldNode) fo;
                rewriteAnnotations(fn.visibleAnnotations);
                rewriteAnnotations(fn.invisibleAnnotations);
            }
        }
        if (cn.methods != null) {
            for (Object mo : cn.methods) {
                MethodNode mn = (MethodNode) mo;
                rewriteAnnotations(mn.visibleAnnotations);
                rewriteAnnotations(mn.invisibleAnnotations);
            }
        }
    }

    @SuppressWarnings("unchecked")
    private void rewriteAnnotations(java.util.List<AnnotationNode> annos) {
        if (annos == null) return;
        for (AnnotationNode an : annos) {
            if (an == null || an.values == null) continue;
            java.util.List<Object> vals = an.values;
            for (int i = 1; i < vals.size(); i += 2) {
                Object v = vals.get(i);
                if (v instanceof String) {
                    String r = remapTextualClassName((String) v);
                    if (r != null) vals.set(i, r);
                } else if (v instanceof java.util.List) {
                    java.util.List<Object> arr = (java.util.List<Object>) v;
                    for (int j = 0; j < arr.size(); j++) {
                        Object e = arr.get(j);
                        if (e instanceof String) {
                            String r = remapTextualClassName((String) e);
                            if (r != null) arr.set(j, r);
                        }
                    }
                }
            }
        }
    }

    /**
     * Rewrites {@code LDC "some.Class.Name"} constants that name a class which
     * this build renames, so textual class references keep resolving after the
     * class is moved.
     *
     * <p>The JVM resolves {@code Class.forName(String)},
     * {@code ClassLoader.loadClass(String)}, {@code getResourceAsStream("a/B.class")}
     * and similar APIs from a <em>string</em>, which {@link ClassRemapper} cannot
     * see. Without this pass renaming any class that an application loads by
     * name breaks the app ({@code ClassNotFoundException} /
     * {@code SecurityException} from the reflection gate), even though every
     * symbolic reference in the bytecode was remapped correctly.
     *
     * <p>Both internal ({@code a/b/C}) and dotted ({@code a.b.C}) forms are
     * handled, plus {@code L...;} descriptors. Strings that do not exactly match
     * a renamed class are left untouched.
     */
    private void rewriteReflectionStringConstants(ClassNode cn) {
        if (cn.methods == null || mapping.getClassMap().isEmpty()) return;
        for (Object mo : cn.methods) {
            MethodNode mn = (MethodNode) mo;
            if (mn == null || mn.instructions == null) continue;
            for (AbstractInsnNode ins = mn.instructions.getFirst(); ins != null; ins = ins.getNext()) {
                if (!(ins instanceof LdcInsnNode)) continue;
                Object cst = ((LdcInsnNode) ins).cst;
                if (!(cst instanceof String)) continue;
                String repl = remapTextualClassName((String) cst);
                if (repl != null) ((LdcInsnNode) ins).cst = repl;
            }
        }
    }

    /** Returns the renamed spelling of {@code s} in the same textual form, or
     *  {@code null} when the string is not exactly a renamed class name. */
    private String remapTextualClassName(String s) {
        if (s == null || s.isEmpty()) return null;
        Map<String, String> cm = mapping.getClassMap();
        String internal = cm.get(s);
        if (internal != null && !internal.equals(s)) return internal;
        // Dotted form: replace package separators only (simple names never contain '.').
        if (s.indexOf('/') < 0 && s.indexOf('.') >= 0) {
            String asInternal = s.replace('.', '/');
            String mapped = cm.get(asInternal);
            if (mapped != null && !mapped.equals(asInternal)) return mapped.replace('/', '.');
        }
        // Field descriptor form: Lpkg/Cls; (used by getDeclaredField/getMethod).
        if (s.length() > 2 && s.charAt(0) == 'L' && s.charAt(s.length() - 1) == ';') {
            String asInternal = s.substring(1, s.length() - 1);
            String mapped = cm.get(asInternal);
            if (mapped != null && !mapped.equals(asInternal)) return "L" + mapped + ";";
        }
        return null;
    }

    /** Rewrite one ClassNode in place using the computed mapping. */
    public ClassNode apply(ClassNode src) {
        // Pre-pass: keep textual class references in sync with the rename map.
        rewriteReflectionStringConstants(src);
        // Same for class names carried inside annotation values (Forge
        // @Mod(clientSide="...") / @SidedProxy(clientSide="..."), etc.).
        rewriteAnnotationStringConstants(src);
        // Pre-pass: rewrite LambdaMetafactory SAM-method names so lambda
        // invokedynamic bootstrap args stay consistent after renaming the
        // functional-interface method (see rewriteLambdas javadoc).
        rewriteLambdas(src);
        // Defensive: some earlier passes append attribute entries without
        // null-checking (observed: a null in innerClasses / nestMembers makes
        // ClassNode.accept throw NullPointerException, which used to abort the
        // whole remap and silently drop the class from the jar).
        if (src.innerClasses != null) {
            src.innerClasses.removeIf(n -> n == null || n.name == null);
        }
        if (src.nestMembers != null) src.nestMembers.removeIf(java.util.Objects::isNull);
        // ClassNode.accept() dereferences interfaces/methods/fields directly
        // (`new String[interfaces.size()]`), so a pass that nulled one of these
        // lists makes the whole remap throw NPE at accept(). Restore empty lists.
        if (src.interfaces == null) src.interfaces = new java.util.ArrayList<>();
        if (src.methods == null) src.methods = new java.util.ArrayList<>();
        if (src.fields == null) src.fields = new java.util.ArrayList<>();
        if (src.innerClasses == null) src.innerClasses = new java.util.ArrayList<>();
        if (src.interfaces != null) src.interfaces.removeIf(java.util.Objects::isNull);
        if (src.methods != null) {
            src.methods.removeIf(java.util.Objects::isNull);
            for (Object mo : src.methods) {
                org.objectweb.asm.tree.MethodNode mn = (org.objectweb.asm.tree.MethodNode) mo;
                if (mn.instructions == null) mn.instructions = new org.objectweb.asm.tree.InsnList();
                if (mn.tryCatchBlocks == null) mn.tryCatchBlocks = new java.util.ArrayList<>();
            }
        }
        if (src.fields != null) src.fields.removeIf(java.util.Objects::isNull);
        ClassNode out = new ClassNode();
        ClassRemapper remapper = new ClassRemapper(out, new KBoxRemapper(graph, mapping, decision));
        src.accept(remapper);
        return out;
    }

    /**
     * Rewrites the SAM-method name of {@code LambdaMetafactory} call sites so
     * the function generated for a lambda implements the <em>renamed</em>
     * functional-interface method.
     *
     * <p>Two things must stay consistent after renaming an interface SAM:
     * <ul>
     *   <li><b>the invokedynamic {@code name}</b> — this is what the JVM's
     *       {@code LambdaMetafactory} uses to select which interface method the
     *       generated {@code X$$Lambda} class implements. ASM's
     *       {@link ClassRemapper} leaves it untouched, so if the engine renames
     *       the SAM it keeps the old name and the lambda silently binds to the
     *       wrong method.</li>
     *   <li>the plain {@link String} SAM name sometimes present as an extra
     *       bootstrap arg (index 3 / alt-index), kept in sync for compilers that
     *       emit it.</li>
     * </ul>
     * Without this the JVM fails with {@code VerifyError: ... does not define or
     * inherit an implementation of the resolved method '...' (a lambda-wrapper
     * that only surfaces when the obfuscated tool processes real input)). This
     * is required for renaming any JVM code that uses lambdas.
     */
    private void rewriteLambdas(ClassNode cn) {
        if (cn == null || cn.methods == null) return;
        for (Object mo : cn.methods) {
            org.objectweb.asm.tree.MethodNode mn = (org.objectweb.asm.tree.MethodNode) mo;
            if (mn.instructions == null) continue;
            for (org.objectweb.asm.tree.AbstractInsnNode i = mn.instructions.getFirst(); i != null; i = i.getNext()) {
                if (i instanceof org.objectweb.asm.tree.InvokeDynamicInsnNode) {
                    org.objectweb.asm.tree.InvokeDynamicInsnNode indy =
                            (org.objectweb.asm.tree.InvokeDynamicInsnNode) i;
                    if (indy.bsm != null
                            && "java/lang/invoke/LambdaMetafactory".equals(indy.bsm.getOwner())
                            && indy.bsmArgs != null && indy.bsmArgs.length >= 3) {
                        // SAM method type is bootstrap arg 0 (the erasure of the
                        // interface method). Its name matches the indy name.
                        String samName = indy.name;
                        String samDesc = (indy.bsmArgs[0] instanceof Type)
                                ? ((Type) indy.bsmArgs[0]).getDescriptor() : null;
                        // The functional interface is the invokedynamic's return
                        // type (e.g. ()Lcom/kbox/core/concurrent/ae;). Resolve
                        // against that owner first, falling back to the classes
                        // the declaring class implements.
                        String mapped = resolveSamByOwner(indy.desc, samName, samDesc);
                        if (mapped == null) {
                            mapped = resolveSamInInterfaces(cn, samName, samDesc);
                        }
                        if (mapped != null && !mapped.equals(samName)) {
                            indy.name = mapped;
                            // Some compilers also embed the SAM name as an extra
                            // String bootstrap arg (metafactory index 3, alt index 4).
                            // Keep it in sync if present.
                            for (int ai = 3; ai < indy.bsmArgs.length; ai++) {
                                if (indy.bsmArgs[ai] instanceof String) {
                                    indy.bsmArgs[ai] = mapped;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /** Find the renamed name of the SAM method on the interfaces this class implements. */
    private String resolveSamInInterfaces(ClassNode cn, String samName, String samDesc) {
        if (samName == null) return null;
        Set<String> visited = new java.util.HashSet<>();
        java.util.ArrayDeque<String> queue = new java.util.ArrayDeque<>();
        collectInterfaces(cn, visited, queue);
        while (!queue.isEmpty()) {
            String itf = queue.poll();
            if (!itf.startsWith("java/") && mapping.hasMethod(itf, samName, samDesc)) {
                return mapping.mapMethod(itf, samName, samDesc);
            }
        }
        return null;
    }

    /**
     * Resolve the SAM method name from a LambdaMetafactory invokedynamic using
     * the functional-interface owner taken from the indy descriptor's return
     * type (e.g. {@code ()Lcom/kbox/core/concurrent/ae;} -> owner
     * {@code com/kbox/core/concurrent/ae}). The declaring class often does not
     * itself implement the interface (it just captures a lambda), so we cannot
     * rely on {@link #resolveSamInInterfaces} alone.
     */
    private String resolveSamByOwner(String indyDesc, String samName, String samDesc) {
        if (samName == null || indyDesc == null) return null;
        try {
            Type ret = Type.getMethodType(indyDesc).getReturnType();
            String owner = ret.getInternalName();
            if (owner != null && !owner.startsWith("java/")
                    && mapping.hasMethod(owner, samName, samDesc)) {
                return mapping.mapMethod(owner, samName, samDesc);
            }
        } catch (Exception ignore) {
            // fall through to resolveSamInInterfaces
        }
        return null;
    }

    private void collectInterfaces(ClassNode node, Set<String> visited, java.util.ArrayDeque<String> queue) {
        if (node == null) return;
        if (node.interfaces != null) {
            for (Object o : node.interfaces) {
                String itf = (String) o;
                if (visited.add(itf)) queue.add(itf);
            }
        }
        if (node.superName != null && !node.superName.startsWith("java/")) {
            ClassNode sup = graph.getClasses().get(node.superName);
            if (sup != null) collectInterfaces(sup, visited, queue);
        }
    }

    public Mapping getMapping() { return mapping; }

    /**
     * Remapper that consults {@link Mapping} and walks the inheritance chain
     * for inherited members (instructions often reference an inheriting class
     * rather than the actual declaring class).
     */
    static final class KBoxRemapper extends Remapper {
        private final ClassGraph graph;
        private final Mapping mapping;
        private final RetentionDecision decision;

        KBoxRemapper(ClassGraph g, Mapping m, RetentionDecision d) {
            this.graph = g; this.mapping = m; this.decision = d;
        }

        @Override
        public String map(String internalName) {
            return mapping.mapClass(internalName);
        }

        @Override
        public String mapMethodName(String owner, String name, String desc) {
            // Constructors keep their name.
            if (name.charAt(0) == '<') return name;
            String mapped = resolveMethod(owner, name, desc);
            return mapped != null ? mapped : name;
        }

        @Override
        public String mapFieldName(String owner, String name, String desc) {
            String mapped = resolveField(owner, name, desc);
            return mapped != null ? mapped : name;
        }

        /**
         * 同步 {@code invokedynamic} 的 SAM 方法名。
         *
         * <p>ASM 的 {@link Remapper#mapInvokeDynamicMethodName} 默认<b>原样返回</b>，
         * 但 LambdaMetafactory 的 indy 名恰好就是「函数式接口的 SAM 方法名」：
         * 接口方法被改名后若这里不同步，运行期 metacfactory 生成的 lambda 类实现的
         * 仍是旧名，而调用点解析的是新名 —— 直接
         * {@code AbstractMethodError: Receiver class ...$$Lambda$n does not define or
         * inherit an implementation of the resolved method 'abstract ...'}。
         * 只有「lambda 实现的接口来自被混淆应用自身」时才暴露（实现 JDK 接口的
         * lambda 其方法名不会被改名），因此很容易被漏掉。</p>
         *
         * <p>indy 描述符的返回类型即函数式接口，据此外链查找 SAM 新名；对
         * StringConcatFactory 之类返回非应用类型的 indy 保持原样。</p>
         */
        @Override
        public String mapInvokeDynamicMethodName(String name, String descriptor) {
            if (name == null || descriptor == null || name.isEmpty()) return name;
            if (name.charAt(0) == '<') return name;
            org.objectweb.asm.Type ret;
            try {
                ret = org.objectweb.asm.Type.getReturnType(descriptor);
            } catch (RuntimeException bad) {
                return name;
            }
            if (ret.getSort() != org.objectweb.asm.Type.OBJECT) return name;
            String itf = ret.getInternalName();
            if (itf == null || itf.startsWith("java/") || itf.startsWith("javax/")) return name;
            String mapped = resolveSamName(itf, name);
            return mapped != null ? mapped : name;
        }

        /** 沿接口/父类链查找 (owner, name) 的新名；忽略描述符，歧义返回 null。 */
        private String resolveSamName(String owner, String name) {
            Set<String> visited = new HashSet<>(8);
            java.util.ArrayDeque<String> queue = new java.util.ArrayDeque<>();
            queue.add(owner);
            visited.add(owner);
            while (!queue.isEmpty()) {
                String cur = queue.poll();
                if (cur.startsWith("java/")) continue;
                String mapped = mapping.mapMethodByName(cur, name);
                if (mapped != null) return mapped;
                ClassNode cn = graph.getClasses().get(cur);
                if (cn == null) continue;
                if (cn.superName != null && visited.add(cn.superName)) queue.add(cn.superName);
                if (cn.interfaces != null) {
                    for (String it : (List<String>) cn.interfaces) {
                        if (visited.add(it)) queue.add(it);
                    }
                }
            }
            return null;
        }

        /** Walk owner via super classes AND interfaces until the declaring member is found. */
        private String resolveMethod(String owner, String name, String desc) {
            Set<String> visited = new HashSet<>(8);
            java.util.ArrayDeque<String> queue = new java.util.ArrayDeque<>();
            queue.add(owner);
            visited.add(owner);
            while (!queue.isEmpty()) {
                String cur = queue.poll();
                if (cur.startsWith("java/")) continue;
                if (mapping.hasMethod(cur, name, desc)) {
                    return mapping.mapMethod(cur, name, desc);
                }
                ClassNode cn = graph.getClasses().get(cur);
                if (cn == null) continue;
                if (cn.superName != null && visited.add(cn.superName)) queue.add(cn.superName);
                if (cn.interfaces != null) {
                    for (String itf : (List<String>) cn.interfaces) {
                        if (visited.add(itf)) queue.add(itf);
                    }
                }
            }
            return null;
        }

        private String resolveField(String owner, String name, String desc) {
            Set<String> visited = new HashSet<>(8);
            java.util.ArrayDeque<String> queue = new java.util.ArrayDeque<>();
            queue.add(owner);
            visited.add(owner);
            while (!queue.isEmpty()) {
                String cur = queue.poll();
                if (cur.startsWith("java/")) continue;
                if (mapping.hasField(cur, name, desc)) {
                    return mapping.mapField(cur, name, desc);
                }
                ClassNode cn = graph.getClasses().get(cur);
                if (cn == null) continue;
                if (cn.superName != null && visited.add(cn.superName)) queue.add(cn.superName);
                if (cn.interfaces != null) {
                    for (String itf : (List<String>) cn.interfaces) {
                        if (visited.add(itf)) queue.add(itf);
                    }
                }
            }
            return null;
        }
    }
}
