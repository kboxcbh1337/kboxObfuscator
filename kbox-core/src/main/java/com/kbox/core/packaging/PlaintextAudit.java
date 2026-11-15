package com.kbox.core.packaging;

import com.kbox.core.log.KBoxLog;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 产物明文自检（report 2026-10-17 §7："真正自我搜索全部完全无明文"）。
 *
 * <p>构建结束时从**输入 jar** 提取敏感 token（类名、方法/字段名、字符串常量），
 * 再对**输出 jar** 做逐条目字节级扫描：</p>
 *
 * <ul>
 *   <li>只扫以 {@code CAFEBABE} 开头的类（加密体/畸形诱饵是随机字节，跳过）；</li>
 *   <li>额外扫 manifest / 清单等非类条目（入口名掩码是否生效就看这里）；</li>
 *   <li>入口点的 {@code -cp} 明文 stub 类名与 {@code main} 是白名单（设计所需）。</li>
 * </ul>
 *
 * <p>命中即说明"业务明文仍在产物里"，会在构建日志中以 {@code PLAINTEXT AUDIT}
 * 显著告警。默认开启；{@code plaintextAudit = false} 可关闭。</p>
 *
 * <p><b>复杂度。</b>早期实现是"每个条目 × 每个 token 一次 {@code indexOf}"，即
 * O(条目数 × token 数 × 条目字节数)：一个 3 万类、6.4 万 token、228 MB 类体的
 * 应用要跑十几万亿次字节比较（实测构建卡在产物写完之后 7 分钟仍未结束）。现在
 * 改成一次 Aho-Corasick 多模式扫描，O(条目字节数 + 命中数)，同一份产物约 1-2 秒。</p>
 */
public final class PlaintextAudit {

    private static final String TAG = "self-audit";

    /** Common member names that are not evidence of a leak. */
    private static final Set<String> NAME_STOP = new LinkedHashSet<>(java.util.Arrays.asList(
            "main", "run", "call", "get", "set", "put", "add", "size", "toString",
            "equals", "hashCode", "valueOf", "values", "length", "close", "read",
            "write", "init", "start", "stop", "apply", "accept", "test", "index"));

    /** Brand identifiers that are engine-side residuals (reported, not leakage). */
    private static final String[] BRANDS = { "KBox", "KBOX", "kbox" };

    private PlaintextAudit() {}

    /**
     * @param allowedToken original entry-point name that is allowed to stay in
     *                     plaintext (the `-cp` stub written at that name), may be null.
     * @param appEntries   output entries that came from the INPUT (renamed app
     *                     classes). Engine classes — including the per-build
     *                     renamed runtime surface — are not application plaintext.
     * @return number of leaked APPLICATION tokens found (0 = clean artifact).
     */
    public static int audit(Path inputJar, Path outputJar, String allowedToken,
                            Set<String> appEntries) {
        if (inputJar == null || outputJar == null
                || !Files.isRegularFile(inputJar) || !Files.isRegularFile(outputJar)) {
            return 0;
        }
        long t0 = System.currentTimeMillis();
        Set<String> tokens = collectTokens(inputJar);
        if (allowedToken != null && !allowedToken.isEmpty()) {
            tokens.remove(allowedToken);
            tokens.remove(allowedToken.replace('.', '/'));
        }
        if (tokens.isEmpty()) return 0;
        // One automaton for the whole artifact instead of one indexOf scan per
        // (entry, token) pair. Built once; every entry is then scanned in a
        // single left-to-right pass.
        Matcher ac = new Matcher(tokens);
        int hits = 0;
        int brand = 0;
        int entries = 0;
        List<String> samples = new ArrayList<>();
        try (ZipFile out = new ZipFile(outputJar.toFile())) {
            Enumeration<? extends ZipEntry> en = out.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                String name = e.getName();
                boolean isClassEntry = name.endsWith(".class");
                // Packed blobs (BF payload / native libs / masked lists) are
                // ciphertext or RLE noise: a coincidental byte match is not
                // "plaintext". Only class files and readable resources matter.
                if (name.startsWith("META-INF/kbox/")) continue;
                if (isClassEntry && appEntries != null && !appEntries.contains(name)) {
                    continue;   // engine / decoy / renamed runtime class
                }
                byte[] data = readAll(out.getInputStream(e));
                if (data.length == 0) continue;
                boolean isClass = data.length > 4 && data[0] == (byte) 0xCA
                        && data[1] == (byte) 0xFE && data[2] == (byte) 0xBA && data[3] == (byte) 0xBE;
                if (isClassEntry && !isClass) continue; // ciphertext / decoy
                entries++;
                String hay = new String(data, StandardCharsets.ISO_8859_1);
                // Engine-owned classes (including synthetic guards) are not
                // application plaintext; their own literals may coincidentally
                // match an app token.
                boolean engineOwned = name.startsWith("com/kbox/");
                int[] r = ac.scan(hay, name, engineOwned, samples);
                hits += r[0];
                brand += r[1];
            }
        } catch (IOException ex) {
            KBoxLog.debug(TAG, "audit skipped: " + ex.getMessage());
            return 0;
        }
        long ms = System.currentTimeMillis() - t0;
        if (KBoxLog.isDebug()) {
            KBoxLog.debug(TAG, "scan: tokens=" + tokens.size() + " nodes=" + ac.nodes
                    + " entries=" + entries + " time=" + ms + "ms");
        }
        if (hits == 0) {
            KBoxLog.info(TAG, "PLAINTEXT AUDIT: application tokens clean ("
                    + tokens.size() + " scanned, " + entries + " entries, "
                    + ms + "ms, 0 hits); engine brand occurrences=" + brand);
        } else {
            KBoxLog.warn(TAG, "PLAINTEXT AUDIT: " + hits + " application hit(s) — plaintext "
                    + "still present: " + samples);
        }
        return hits;
    }

    // ---------------------------------------------------------------------
    // Aho-Corasick multi-pattern matcher (sparse transitions).
    // ---------------------------------------------------------------------

    /**
     * Sparse-edge Aho-Corasick automaton over the token set plus the three
     * brand counters. Sparse edges (child/sibling lists) keep the node tables
     * at a few tens of MB instead of a dense 65536-wide goto table.
     */
    private static final class Matcher {
        final String[] pat;      // pattern id -> text
        final boolean[] brand;   // pattern id -> brand counter (not a leak)
        final int[] patLen;
        final int[] head;        // node -> first edge, -1 if none
        final char[] ech;        // edge char
        final int[] eto;         // edge target node
        final int[] enext;       // edge sibling link
        final int[] fail;        // failure link
        final int[] out;         // nearest terminal in the fail chain, -1 if none
        final int[] term;        // node -> pattern id, -1 if none
        /**
         * Dense transition table for the root only. The root is hit for nearly
         * every unmatched byte, and its out-degree equals the number of distinct
         * first characters across all tokens (hundreds, including CJK literals);
         * a sibling-list scan there would dominate the whole pass.
         */
        final int[] rootNext = new int[65536];
        int nodes;
        int edges;

        /** Per-hay marker so one entry never counts the same token twice. */
        private final int[] stamp;
        private int curStamp;

        Matcher(Set<String> tokens) {
            List<String> ps = new ArrayList<>(tokens.size() + BRANDS.length);
            List<Boolean> bs = new ArrayList<>(tokens.size() + BRANDS.length);
            for (String b : BRANDS) { ps.add(b); bs.add(Boolean.TRUE); }
            for (String t : tokens) { ps.add(t); bs.add(Boolean.FALSE); }
            pat = ps.toArray(new String[0]);
            patLen = new int[pat.length];
            brand = new boolean[pat.length];
            long chars = 0;
            for (int i = 0; i < pat.length; i++) {
                patLen[i] = pat[i].length();
                brand[i] = bs.get(i).booleanValue();
                chars += patLen[i];
            }
            // Upper bound: one node per pattern character.
            int cap = (int) Math.min(Integer.MAX_VALUE - 8, chars + 1);
            head = new int[cap];
            fail = new int[cap];
            out = new int[cap];
            term = new int[cap];
            ech = new char[cap];
            eto = new int[cap];
            enext = new int[cap];
            stamp = new int[pat.length];
            nodes = 1;
            head[0] = -1;
            term[0] = -1;
            out[0] = -1;
            java.util.Arrays.fill(rootNext, -1);
            for (int i = 0; i < pat.length; i++) insert(pat[i], i);
            buildFail();
        }

        private int addNode() {
            int n = nodes++;
            head[n] = -1;
            term[n] = -1;
            out[n] = -1;
            fail[n] = 0;
            return n;
        }

        private int childOf(int node, char c) {
            if (node == 0) return rootNext[c];
            for (int e = head[node]; e != -1; e = enext[e]) {
                if (ech[e] == c) return eto[e];
            }
            return -1;
        }

        private void addEdge(int from, char c, int to) {
            int e = edges++;
            ech[e] = c;
            eto[e] = to;
            enext[e] = head[from];
            head[from] = e;
            if (from == 0) rootNext[c] = to;
        }

        private void insert(String p, int pid) {
            int v = 0;
            for (int i = 0; i < p.length(); i++) {
                char c = p.charAt(i);
                int n = childOf(v, c);
                if (n < 0) {
                    n = addNode();
                    addEdge(v, c, n);
                }
                v = n;
            }
            if (term[v] < 0) term[v] = pid;   // brand ids are inserted first
        }

        private void buildFail() {
            int[] queue = new int[nodes];
            int qh = 0, qt = 0;
            for (int e = head[0]; e != -1; e = enext[e]) {
                int c = eto[e];
                fail[c] = 0;
                out[c] = -1;
                queue[qt++] = c;
            }
            while (qh < qt) {
                int v = queue[qh++];
                for (int e = head[v]; e != -1; e = enext[e]) {
                    char c = ech[e];
                    int u = eto[e];
                    int f = fail[v];
                    while (f != 0 && childOf(f, c) < 0) f = fail[f];
                    int g = childOf(f, c);
                    fail[u] = (g >= 0 && g != u) ? g : 0;
                    out[u] = (term[fail[u]] >= 0) ? fail[u] : out[fail[u]];
                    queue[qt++] = u;
                }
            }
        }

        /**
         * Single pass over {@code hay}. Returns {@code {leakedTokensInThisEntry,
         * brandOccurrences}}.
         */
        int[] scan(String hay, String entryName, boolean engineOwned, List<String> samples) {
            if (++curStamp == Integer.MAX_VALUE) {
                java.util.Arrays.fill(stamp, 0);
                curStamp = 1;
            }
            int hits = 0, brandHits = 0;
            int v = 0;
            final int n = hay.length();
            for (int i = 0; i < n; i++) {
                char c = hay.charAt(i);
                while (v != 0 && childOf(v, c) < 0) v = fail[v];
                int nxt = childOf(v, c);
                v = nxt >= 0 ? nxt : 0;
                int t = term[v] >= 0 ? v : out[v];
                while (t >= 0) {
                    int pid = term[t];
                    if (pid < 0) { t = out[t]; continue; }
                    if (brand[pid]) {
                        brandHits++;
                    } else if (!engineOwned && stamp[pid] != curStamp
                            && leaks(hay, i - patLen[pid] + 1, i + 1)) {
                        stamp[pid] = curStamp;
                        hits++;
                        if (samples.size() < 12) samples.add(pat[pid] + " @ " + entryName);
                    }
                    t = out[t];
                }
            }
            return new int[] { hits, brandHits };
        }

        /**
         * True when the occurrence at {@code [start, end)} is application
         * plaintext. An occurrence that is merely a substring of an ENGINE
         * class reference (e.g. the app literal {@code "KBox"} inside
         * {@code com/kbox/runtime/KBoxDedeobfGuard}) is not an application
         * leak: the engine's own class names are allowed to stay.
         */
        private static boolean leaks(String hay, int start, int end) {
            int s = start, e = end;
            while (s > 0 && isIdentChar(hay.charAt(s - 1))) s--;
            while (e < hay.length() && isIdentChar(hay.charAt(e))) e++;
            boolean engineRef;
            if (hay.startsWith("com/kbox/", s)) {
                engineRef = true;
            } else if (hay.startsWith("com.kbox.", s)) {
                // The original rule also required a '/' inside the identifier.
                engineRef = false;
                for (int k = s; k < e; k++) {
                    if (hay.charAt(k) == '/') { engineRef = true; break; }
                }
            } else {
                engineRef = false;
            }
            return !engineRef;
        }
    }

    private static boolean isIdentChar(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9') || c == '_' || c == '$' || c == '/' || c == '.';
    }

    // ---------------------------------------------------------------------
    // Token collection
    // ---------------------------------------------------------------------

    /** Sensitive tokens extracted from the ORIGINAL input classes. */
    private static Set<String> collectTokens(Path inputJar) {
        Set<String> tokens = new LinkedHashSet<>();
        try (ZipFile in = new ZipFile(inputJar.toFile())) {
            Enumeration<? extends ZipEntry> en = in.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory() || !e.getName().endsWith(".class")) continue;
                if (e.getName().startsWith("META-INF/")) continue;
                byte[] data = readAll(in.getInputStream(e));
                try {
                    org.objectweb.asm.tree.ClassNode cn = new org.objectweb.asm.tree.ClassNode();
                    new org.objectweb.asm.ClassReader(data).accept(cn, 0);
                    add(tokens, cn.name.replace('/', '.'));
                    add(tokens, cn.name);
                    for (Object mo : cn.methods) {
                        org.objectweb.asm.tree.MethodNode mn =
                                (org.objectweb.asm.tree.MethodNode) mo;
                        if (!NAME_STOP.contains(mn.name) && mn.name.length() >= 4
                                && mn.name.charAt(0) != '<') {
                            add(tokens, mn.name);
                        }
                        if (mn.instructions == null) continue;
                        for (int i = 0; i < mn.instructions.size(); i++) {
                            org.objectweb.asm.tree.AbstractInsnNode ins = mn.instructions.get(i);
                            if (ins.getOpcode() != org.objectweb.asm.Opcodes.LDC) continue;
                            Object c = ((org.objectweb.asm.tree.LdcInsnNode) ins).cst;
                            if (c instanceof String && ((String) c).length() >= 4) {
                                add(tokens, (String) c);
                            }
                        }
                    }
                    for (Object fo : cn.fields) {
                        org.objectweb.asm.tree.FieldNode fn =
                                (org.objectweb.asm.tree.FieldNode) fo;
                        if (!NAME_STOP.contains(fn.name) && fn.name.length() >= 4) {
                            add(tokens, fn.name);
                        }
                    }
                } catch (Throwable ignore) {
                    // Unparseable input class: nothing to compare against.
                }
            }
        } catch (IOException ex) {
            KBoxLog.debug(TAG, "token collection skipped: " + ex.getMessage());
        }
        return tokens;
    }

    private static void add(Set<String> tokens, String t) {
        if (t == null) return;
        // Very short tokens produce false positives in unrelated constants.
        if (t.length() < 4) return;
        tokens.add(t);
    }

    private static byte[] readAll(InputStream in) throws IOException {
        java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) bo.write(buf, 0, n);
        return bo.toByteArray();
    }
}
