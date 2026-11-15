package com.kbox.core.aeg;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 保护范围决策：哪些类/方法可以进入 AEG。
 *
 * <p>默认保守：框架前缀一律整类豁免，构造器与静态初始化器不保护。
 * Minecraft 场景下额外豁免 Mixin 体系——{@code @Shadow} 字段/方法是编译期
 * 由 Mixin 注入点直接读写的，方法体被接管会让注入处理器拿到错误的字节码
 * 视图，这与既有 obfuscator 的 Mixin 豁免规则一致。
 */
public final class AegPolicy implements AegClassShield.MethodFilter {

    /** 无论是否 Minecraft，都不应该被方法体接管的类前缀。 */
    private static final String[] BASE_EXCLUDE = {
            "java/", "javax/", "jdk/", "sun/", "com/sun/",
            "org/w3c/", "org/xml/", "org/ietf/", "org/omg/",
    };

    /** 检测到 Minecraft 加载器时追加的豁免前缀。 */
    private static final String[] MC_EXCLUDE = {
            "net/minecraft/", "com/mojang/",
            "net/fabricmc/", "org/spongepowered/",
            "net/minecraftforge/", "net/neoforged/", "cpw/mods/",
            "org/apache/logging/",
    };

    private final Set<String> excludedClasses = new HashSet<String>();
    private final List<String> excludedPrefixes = new ArrayList<String>();
    private final List<String> includePrefixes = new ArrayList<String>();
    private boolean mcDetected;
    private int minMethodCodeLength = 8;

    public boolean isMcDetected() {
        return mcDetected;
    }

    public AegPolicy excludePrefix(String prefix) {
        excludedPrefixes.add(prefix);
        return this;
    }

    public AegPolicy includePrefix(String prefix) {
        includePrefixes.add(prefix);
        return this;
    }

    public AegPolicy excludeClass(String internalName) {
        excludedClasses.add(internalName);
        return this;
    }

    public AegPolicy minMethodCodeLength(int n) {
        this.minMethodCodeLength = n;
        return this;
    }

    /** 从 jar 元数据推断加载器并建立豁免表。 */
    public static AegPolicy forJar(ZipFile zf) throws IOException {
        AegPolicy p = new AegPolicy();
        p.excludedPrefixes.addAll(Arrays.asList(BASE_EXCLUDE));

        boolean fabric = zf.getEntry("fabric.mod.json") != null;
        boolean forge = zf.getEntry("META-INF/mods.toml") != null;
        boolean neo = zf.getEntry("META-INF/neoforge.mods.toml") != null;
        boolean legacyForge = zf.getEntry("mcmod.info") != null;
        boolean bukkit = zf.getEntry("plugin.yml") != null
                || zf.getEntry("paper-plugin.yml") != null;
        p.mcDetected = fabric || forge || neo || legacyForge || bukkit;
        if (p.mcDetected) {
            p.excludedPrefixes.addAll(Arrays.asList(MC_EXCLUDE));
        }

        // Mixin 配置列出的类整类豁免（包名 + 相对类名）。
        java.util.Enumeration<? extends ZipEntry> en = zf.entries();
        while (en.hasMoreElements()) {
            ZipEntry e = en.nextElement();
            String n = e.getName();
            if (!n.endsWith(".json")) {
                continue;
            }
            String base = n.substring(n.lastIndexOf('/') + 1);
            if (!base.startsWith("mixins") && !base.endsWith(".mixins.json")
                    && !n.contains("/mixins.")) {
                continue;
            }
            String text = readText(zf, e);
            p.collectMixinClasses(text);
        }
        return p;
    }

    /**
     * 从 mixin 配置提取 {@code package} 与 {@code mixins/client/server} 列表，
     * 组装成内部类名加入豁免集。解析失败时忽略（宁可少豁免也不能误伤）。
     */
    private void collectMixinClasses(String json) {
        if (json == null) {
            return;
        }
        String pkg = jsonString(json, "package");
        List<String> lists = new ArrayList<String>();
        lists.add("mixins");
        lists.add("client");
        lists.add("server");
        for (String key : lists) {
            for (String simple : jsonStringArray(json, key)) {
                String internal = (pkg == null || pkg.isEmpty())
                        ? simple.replace('.', '/')
                        : (pkg.replace('.', '/') + "/" + simple.replace('.', '/'));
                excludedClasses.add(internal);
            }
        }
    }

    private static String readText(ZipFile zf, ZipEntry e) throws IOException {
        InputStream in = zf.getInputStream(e);
        try {
            byte[] b = AegContainer.readAll(in);
            return new String(b, StandardCharsets.UTF_8);
        } finally {
            in.close();
        }
    }

    private static String jsonString(String json, String key) {
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\"" + key + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        return m.find() ? m.group(1) : null;
    }

    private static List<String> jsonStringArray(String json, String key) {
        List<String> out = new ArrayList<String>();
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\"" + key + "\"\\s*:\\s*\\[([^\\]]*)\\]").matcher(json);
        if (!m.find()) {
            return out;
        }
        java.util.regex.Matcher s = java.util.regex.Pattern
                .compile("\"([^\"]+)\"").matcher(m.group(1));
        while (s.find()) {
            out.add(s.group(1));
        }
        return out;
    }

    /** 类级判定：该类是否允许参与保护。 */
    public boolean classAllowed(String internalName, byte[] classBytes) {
        if (excludedClasses.contains(internalName)) {
            return false;
        }
        for (String p : excludedPrefixes) {
            if (internalName.startsWith(p)) {
                return false;
            }
        }
        if (!includePrefixes.isEmpty()) {
            boolean hit = false;
            for (String p : includePrefixes) {
                if (internalName.startsWith(p)) {
                    hit = true;
                    break;
                }
            }
            if (!hit) {
                return false;
            }
        }
        // 含 Mixin 注解的类整类豁免（注解描述符会以 UTF-8 常量出现在常量池）。
        return !containsAscii(classBytes, "Lorg/spongepowered/asm/mixin/");
    }

    private static boolean containsAscii(byte[] hay, String needle) {
        byte[] n = needle.getBytes(StandardCharsets.UTF_8);
        outer:
        for (int i = 0; i + n.length <= hay.length; i++) {
            for (int k = 0; k < n.length; k++) {
                if (hay[i + k] != n[k]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    @Override
    public boolean protect(String className, String methodName, String desc,
                           int access, boolean isStatic) {
        if ("<init>".equals(methodName) || "<clinit>".equals(methodName)) {
            return false;
        }
        if (methodName.startsWith("lambda$")) {
            return false;
        }
        if ((access & 0x1000) != 0) {          // synthetic
            return false;
        }
        return true;
    }

    public int minMethodCodeLength() {
        return minMethodCodeLength;
    }
}
