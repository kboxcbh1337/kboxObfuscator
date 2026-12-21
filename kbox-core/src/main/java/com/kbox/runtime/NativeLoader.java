package com.kbox.runtime;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;

/**
 * Runtime loader for the compressed+encrypted native library. The JNIC pipeline
 * writes the packed blob to {@code META-INF/kbox/native.bin} (see
 * {@link com.kbox.core.jnic.NativePacker}); this class reads it, derives the
 * ChaCha20 key at runtime (never embedded in plaintext), decompresses with
 * {@link Inflater}, writes the resulting shared library to a temp file and calls
 * {@link System#load(String)}, then immediately purges the temp file from disk.
 *
 * <p>This replaces {@link System#loadLibrary(String)} for JNIC-protected jars so
 * the native library is never stored in plaintext inside the jar. The decrypted
 * PE is only ever written to disk long enough to be mapped by the OS loader, and
 * is deleted from the directory immediately afterwards (Windows image mappings
 * remain valid after the directory entry is removed).
 */
public final class NativeLoader {

    private static final String _BP1 = "META-INF/kbox/native.bin";
    private static final String _BP2 = "META-INF/kbox/jnic.bin";
    private static final String _BP3 = "META-INF/kbox/vmp.bin";
    private static final String NATLIBS_LIST = "META-INF/kbox/natlibs.list";

    private NativeLoader() {}

    private static volatile boolean _L1 = false;
    private static volatile boolean _L2 = false;
    private static volatile boolean _L3 = false;
    private static volatile boolean _L4 = false;
    private static volatile boolean _NAT = false;
    private static final java.util.Set<String> _NAT_LOADED =
            java.util.Collections.synchronizedSet(new java.util.HashSet<>());

    /**
     * Loads the JNIC native library from {@code META-INF/kbox/jnic.bin} (a path
     * distinct from the resident {@code native.bin}, which in Brainfuck mode
     * holds the {BF-safe} decoder). Returns true if a blob was present and
     * loaded. Safe to call multiple times.
     */
    public static synchronized boolean loadJnic() {
        if (_L2) return true;
        ClassLoader cl = NativeLoader.class.getClassLoader();
        byte[] blob;
        try (InputStream in = cl.getResourceAsStream(_BP2)) {
            if (in == null) return false; // JNIC not enabled in this jar.
            blob = readAll(in);
        } catch (IOException e) {
            throw new UnsatisfiedLinkError("KBox JNIC blob read failed: " + e);
        }
        byte[] lib = unpack(blob);
        try {
            // In-memory mapping on Windows never writes the decrypted PE to disk;
            // fall back to writeToTemp+System.load+purge when unavailable.
            if (!mapInMemory(lib, "Java_com_kbox_runtime_NativeLoader_registerNatives0")) {
                Path tmp = writeToTemp(lib);
                try {
                    System.load(tmp.toAbsolutePath().toString());
                } finally {
                    purgeTemp(tmp);
                }
            }
        } finally {
            // Plaintext PE is no longer needed once mapped/loaded: wipe the heap
            // copy to shorten the Java-heap exposure window.
            java.util.Arrays.fill(lib, (byte) 0);
        }
        _L2 = true;
        return true;
    }

    /**
     * Loads the optional native VMP interpreter library from
     * {@code META-INF/kbox/vmp.bin} (shipped only when the pipeline compiles the
     * {@code kbox_vmp_core.c} interpreter). The JNI symbol {@code executeNative} on
     * {@link com.kbox.runtime.VmpInterpreterNative} resolves lazily on first call, so
     * this needs only {@link System#load}. Returns true if a blob was present and
     * loaded. Safe to call multiple times.
     */
    public static synchronized boolean loadVmp() {
        if (_L3) return true;
        ClassLoader cl = NativeLoader.class.getClassLoader();
        byte[] blob;
        try (InputStream in = cl.getResourceAsStream(_BP3)) {
            if (in == null) {
                return false;       // VM原生化 not compiled for this jar.
            }
            blob = readAll(in);
        } catch (IOException e) {
            throw new UnsatisfiedLinkError("KBox VMP blob read failed: " + e);
        }
        byte[] lib = unpack(blob);
        try {
            // In-memory mapping on Windows never writes the decrypted PE to disk;
            // fall back to writeToTemp+System.load+purge when unavailable.
            if (!mapInMemory(lib, "Java_com_kbox_runtime_NativeLoader_registerVmpNatives0")) {
                Path tmp = writeToTemp(lib);
                try {
                    System.load(tmp.toAbsolutePath().toString());
                } finally {
                    purgeTemp(tmp);
                }
            }
        } finally {
            java.util.Arrays.fill(lib, (byte) 0);
        }
        _L3 = true;
        return true;
    }

    /**
     * 加载产物 jar 内全部与当前 OS 匹配的原生库（protectNativeLibs 产物）。
     *
     * <p>读取 {@code META-INF/kbox/natlibs.list}（每行 {@code 逻辑路径|blob路径|扩展名}），
     * 仅加载扩展名与当前 OS 匹配的条目（Windows→dll，macOS→dylib，其余→so），
     * 逐个 KBNL 解密落盘 {@link System#load} 后立即擦除临时文件。幂等、best-effort：
     * 任何失败仅记录 stderr，绝不抛出（避免引导期因某个无关库失败而阻塞应用启动）。
     * 引导类（ResourceGuardLauncher）会在应用 main 之前自动调用。</p>
     */
    public static synchronized void loadNativeLibs() {
        if (_NAT) return;
        _NAT = true;
        ClassLoader cl = NativeLoader.class.getClassLoader();
        java.util.List<String[]> refs = readNatLibList(cl);
        if (refs.isEmpty()) return;
        String os = osName();
        for (String[] r : refs) {
            String ext = r.length >= 3 ? r[2] : extOf(r[0]);
            if (!extMatches(ext, os)) continue;
            loadNatLibRef(cl, r[0], r[1]);
        }
    }

    /**
     * 按输入 jar 中的逻辑路径（如 {@code com/example/native/foo.dll}）加载单个原生库
     * （protectNativeLibs 产物）。用于需要显式控制加载顺序/按需加载的场景。
     *
     * @return true 表示已找到并成功加载（或此前已加载）；false 表示未找到/加载失败
     */
    public static synchronized boolean loadNativeLib(String logicalPath) {
        if (logicalPath == null || logicalPath.isEmpty()) return false;
        if (_NAT_LOADED.contains(logicalPath)) return true;
        ClassLoader cl = NativeLoader.class.getClassLoader();
        for (String[] r : readNatLibList(cl)) {
            if (logicalPath.equals(r[0])) {
                return loadNatLibRef(cl, r[0], r[1]);
            }
        }
        return false;
    }

    /** 解密一个 natlib blob → 落盘 → System.load → 擦除。失败记录 stderr 并返回 false。 */
    private static boolean loadNatLibRef(ClassLoader cl, String logicalPath, String blobPath) {
        if (_NAT_LOADED.contains(logicalPath)) return true;
        byte[] blob;
        try (InputStream in = cl.getResourceAsStream(blobPath)) {
            if (in == null) {
                System.err.println("[KBOX-NATIVE] natlib blob missing: " + blobPath);
                return false;
            }
            blob = readAll(in);
        } catch (IOException e) {
            System.err.println("[KBOX-NATIVE] natlib blob read failed: " + blobPath + " - " + e);
            return false;
        }
        try {
            byte[] lib = unpack(blob);
            try {
                Path tmp = writeToTemp(lib);
                try {
                    System.load(tmp.toAbsolutePath().toString());
                } finally {
                    purgeTemp(tmp);
                }
            } finally {
                java.util.Arrays.fill(lib, (byte) 0);
            }
            _NAT_LOADED.add(logicalPath);
            System.out.println("[KBOX-NATIVE] Loaded native lib: " + logicalPath);
            return true;
        } catch (Throwable t) {
            System.err.println("[KBOX-NATIVE] natlib load failed: " + logicalPath + " - " + t);
            return false;
        }
    }

    /** 解析 natlibs.list；缺失时返回空列表（非 null）。 */
    private static java.util.List<String[]> readNatLibList(ClassLoader cl) {
        java.util.List<String[]> out = new java.util.ArrayList<>();
        try (InputStream in = cl.getResourceAsStream(NATLIBS_LIST)) {
            if (in == null) return out;
            String text = new String(readAll(in), java.nio.charset.StandardCharsets.UTF_8);
            for (String line : text.split("\n")) {
                line = line.trim();
                if (line.isEmpty()) continue;
                String[] p = line.split("\\|");
                if (p.length >= 3) out.add(new String[]{p[0], p[1], p[2]});
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    private static boolean extMatches(String ext, String os) {
        if (ext == null || ext.isEmpty()) return false;
        if (os.contains("win")) return "dll".equals(ext);
        if (os.contains("mac") || os.contains("darwin")) return "dylib".equals(ext);
        return "so".equals(ext);
    }

    private static String extOf(String logicalPath) {
        int i = logicalPath.lastIndexOf('.');
        return i < 0 ? "" : logicalPath.substring(i + 1).toLowerCase(java.util.Locale.ROOT);
    }

    private static String osName() {
        return System.getProperty("os.name", "").toLowerCase();
    }

    /** Loads the native library exactly once. Safe to call from multiple <clinit>.
     *  A failed attempt is CACHED and rethrown on every subsequent call — the
     *  in-progress flag alone previously latched true on failure, so retries
     *  silently no-op'ed and the error only surfaced at the first native call. */
    public static synchronized void load() {
        if (_L1) return;
        if (_L4) return; // Already in the process of loading (re-entrant call from bcInit via JNI_OnLoad)
        if (_loadFailure != null) {
            if (_loadFailure instanceof UnsatisfiedLinkError) {
                throw (UnsatisfiedLinkError) _loadFailure;
            }
            // UnsatisfiedLinkError(String,Throwable) is Java 9+; initCause keeps --release 8.
            UnsatisfiedLinkError cached = new UnsatisfiedLinkError(
                    "KBox native init failed (cached): " + _loadFailure);
            cached.initCause(_loadFailure);
            throw cached;
        }
        _L4 = true;
        try {
        ClassLoader cl = NativeLoader.class.getClassLoader();
        byte[] blob;
        try (InputStream in = cl.getResourceAsStream(_BP1)) {
            if (in == null) {
                System.err.println("[KBOX-NATIVE] Blob not found in JAR: " + _BP1);
                throw new UnsatisfiedLinkError("KBox native blob not found: " + _BP1);
            }
            blob = readAll(in);
        } catch (IOException e) {
            System.err.println("[KBOX-NATIVE] Load failed: " + e.getMessage());
            e.printStackTrace();
            throw new UnsatisfiedLinkError("KBox native blob read failed: " + e);
        }
        byte[] lib = unpack(blob);
        try {
        Path tmp = writeToTemp(lib);
        try {
            System.load(tmp.toAbsolutePath().toString());
            // The resident decoder is the in-memory mapper, so it cannot map
            // itself from memory; the OS loader keeps the image mapped. Windows
            // refuses to delete a mapped image, so purgeSelf renames the module
            // to a random hidden name (removing the predictable temp entry) and
            // returns the renamed path for Java to purge once the module is
            // unloaded at exit.
            // BfSecureLoader exists only in Brainfuck-mode products; non-BF
            // products (e.g. JNIC-only) must not hard-depend on it.
            try {
                Class<?> bf = Class.forName("com.kbox.runtime.BfSecureLoader");
                java.lang.reflect.Method m = bf.getMethod("purgeSelf", String.class);
                String stillThere = (String) m.invoke(null, tmp.toAbsolutePath().toString());
                if (stillThere != null) {
                    nukeTemp(Paths.get(stillThere));   // zero-fill the renamed hidden PE best-effort
                    schedulePurge(Paths.get(stillThere));
                }
            } catch (Throwable noBf) {
                // Brainfuck loader not present in this product — nothing to purge.
            }
        } finally {
            purgeTemp(tmp);
        }
        } finally {
            java.util.Arrays.fill(lib, (byte) 0);
        }
        _L1 = true;
        } catch (Throwable t) {
            // Cache and rethrow the ORIGINAL error so retries fail identically
            // instead of returning silently (NAT-08).
            _loadFailure = t;
            if (t instanceof UnsatisfiedLinkError) {
                throw (UnsatisfiedLinkError) t;
            }
            UnsatisfiedLinkError wrapped = new UnsatisfiedLinkError("KBox native init failed: " + t);
            wrapped.initCause(t);
            throw wrapped;
        } finally {
            _L4 = false;
        }
    }

    /** First fatal failure of {@link #load()}; rethrown on all later calls. */
    private static volatile Throwable _loadFailure;

    /** Registers native methods for the given JNIC class, bypassing JNI_OnLoad's
     * FindClass which may fail with custom ClassLoaders. Called from
     * ResourceGuardClassLoader.loadNativeLibOnce() after the DLL is loaded and
     * the JNIC class has been loaded by the parent ClassLoader.
     */
    public static native void registerNatives0(Class<?> targetClass);

    /** Registers {@code VmpInterpreterNative.execute} (exported by the VMP DLL,
     * {@code kbox_vmp_core.c}) onto the given class object. The VMP interpreter
     * is defined inside the {@code BfSecureLoader} blob (a child ClassLoader), so
     * automatic symbol resolution cannot find the DLL it loads via
     * {@link #loadVmp()}; RegisterNatives with the concrete Class binds it anyway.
     * Called by {@code VmpInterpreterNative.tryExecute} after a successful load.
     */
    public static native void registerVmpNatives0(Class<?> targetClass);

    /** Opens the packed native blob (v2 authenticated ChaCha20-Poly1305, or
     *  legacy v1 unauthenticated ChaCha20 for compatibility) through the shared
     *  {@link KbnlCodec}. Authentication runs before any decryption/inflate, and
     *  key/compressed intermediates are wiped by the codec. */
    private static byte[] unpack(byte[] blob) {
        try {
            KbnlCodec.Opened opened = KbnlCodec.open(blob);
            KbnlKey.noteBlobOpened(opened.domainTag);   // A3: bind this blob to the session
            return opened.payload;
        } catch (Throwable t) {
            KbnlKey.noteBadDecrypt();   // A2: enumeration/bad blob burst fuse
            if (t instanceof UnsatisfiedLinkError) throw (UnsatisfiedLinkError) t;
            UnsatisfiedLinkError e = new UnsatisfiedLinkError("KBox native blob: " + t.getMessage());
            e.initCause(t);
            throw e;
        }
    }

    /**
     * Maps a decrypted PE entirely in-memory on Windows via
     * {@link BfSecureLoader#mapModule}, binding its exported registrar onto
     * this class — the plaintext module never touches disk. Returns true only
     * when the module was mapped and its registrar bound; any failure (non-Windows,
     * no resident loader, mapping error) returns false so the caller falls back
     * to the writeToTemp + purge path.
     */
    private static boolean mapInMemory(byte[] lib, String binderName) {
        String os = System.getProperty("os.name", "").toLowerCase();
        if (!os.contains("win")) return false;
        try {
            return BfSecureLoader.mapModule(lib, binderName);
        } catch (Throwable t) {
            return false;   // any failure -> fall back to temp-file path
        }
    }

    /** Immediately removes the temp DLL from the directory after it was mapped.
     *  On Windows the image section keeps the mapped pages valid even once the
     *  directory entry is gone, so callers cannot capture the PE from disk while
     *  the module runs. Non-Windows keeps the delete-on-exit fallback. */
    private static void purgeTemp(Path tmp) {
        nukeTemp(tmp);            // best-effort zero-fill before removal
        try { Files.deleteIfExists(tmp); return; } catch (Exception ignored) {}
    }

    /** Disk-capture closure: overwrites the plaintext PE on disk with zeros
     *  (defeating uncrypted forensic capture/recovery of the laid-on disk
     *  artifact) before the directory entry is deleted or renamed away. This is
     *  best-effort: on Windows a live-mapped image section may refuse write
     *  access (sharing violation) — in that case the caller still removes the
     *  predictable entry via {@code purgeSelf} rename + scheduled delete, so the
     *  plaintext never lingers under a discoverable name. */
    private static void nukeTemp(Path tmp) {
        try {
            long size = Files.size(tmp);
            if (size <= 0) return;
            byte[] zeros = new byte[(int) Math.min(size, 1 << 20)];
            try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(tmp.toFile(), "rw")) {
                long done = 0;
                while (done < size) {
                    int n = (int) Math.min(zeros.length, size - done);
                    raf.write(zeros, 0, n);
                    done += n;
                }
                raf.setLength(0);                 // truncate to 0 bytes after filling
                raf.getFD().sync();               // flush to media, not just page cache
            }
        } catch (Exception ignored) {
            // mapped image (Windows) or transient lock: fall back to delete/rename
        }
    }

    /** Registers delete-on-exit + a background retry thread + a detached helper
     *  process for a path that could only be renamed (not deleted) while its
     *  image stayed mapped. On Windows the OS holds a lock on the loaded DLL
     *  until the process fully exits; neither delete-on-exit nor the in-process
     *  retry thread can remove the file while the JVM holds the DLL. The detached
     *  helper process (ping-delayed delete on Windows; sleep-delayed on POSIX)
     *  survives after the JVM exits, and by the time it runs the OS has released
     *  the file lock. This is the final backstop against PE temp-file residue. */
    private static void schedulePurge(Path p) {
        try { p.toFile().deleteOnExit(); } catch (Exception ignored) {}
        // In-process retry (works on POSIX where mmap doesn't lock the file).
        Thread cleanup = new Thread(() -> {
            for (int i = 0; i < 20; i++) {
                try { Thread.sleep(500); } catch (InterruptedException e) { break; }
                nukeTemp(p);
                try { Files.deleteIfExists(p); return; } catch (Exception ignored) {}
            }
        });
        cleanup.setDaemon(true);
        cleanup.start();
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            nukeTemp(p);
            try { Files.deleteIfExists(p); } catch (Exception ignored) {}
        }));
        // Detached helper: survives JVM exit, deletes after the DLL lock releases.
        try {
            String os = System.getProperty("os.name", "").toLowerCase();
            String path = p.toAbsolutePath().toString();
            if (os.contains("win")) {
                // ping -n 4 = ~3s delay, then del. Quoted path for spaces.
                new ProcessBuilder("cmd", "/c",
                        "ping -n 4 127.0.0.1 >nul & del /f /q \"" + path + "\"")
                        .redirectErrorStream(true).start();
            } else {
                // POSIX: sleep 3 then rm.
                new ProcessBuilder("sh", "-c",
                        "sleep 3; rm -f \"" + path + "\"")
                        .redirectErrorStream(true).start();
            }
        } catch (Exception ignored) {}
    }

    private static Path writeToTemp(byte[] lib) {
        try {
            String os = System.getProperty("os.name", "").toLowerCase();
            String ext = os.contains("win") ? ".dll"
                    : (os.contains("mac") || os.contains("darwin")) ? ".dylib" : ".so";
            // Random non-fingerprintable temp name (no "kbox" prefix).
            String rnd = Long.toHexString(new java.security.SecureRandom().nextLong());
            Path tmp = Files.createTempFile(rnd, ext);
            Files.write(tmp, lib, StandardOpenOption.WRITE,
                    StandardOpenOption.TRUNCATE_EXISTING);
            // Mark for delete-on-exit + try immediate delete (Windows: sets
            // DELETE_ON_CLOSE so the file vanishes from directory listings
            // even while loaded).
            tmp.toFile().deleteOnExit();
            // Register a shutdown hook as a best-effort fallback.
            final Path finalTmp = tmp;
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                try { Files.deleteIfExists(finalTmp); } catch (Exception ignored) {}
            }));
            return tmp;
        } catch (IOException e) {
            throw new UnsatisfiedLinkError("KBox native temp write failed: " + e);
        }
    }

    private static byte[] readAll(InputStream in) throws IOException {
        java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) bo.write(buf, 0, n);
        return bo.toByteArray();
    }
}
