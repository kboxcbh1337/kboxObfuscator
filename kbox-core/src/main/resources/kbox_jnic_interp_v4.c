/*
 * KBox-JNIC Heterogeneous Interpreter v4
 *
 * A compact stack-based JVM bytecode interpreter with a versioned KJV4 block container, per-block CRC32 integrity checks,
 * execution-time erasure, function-pointer-table dispatch, and anti-debug hooks.
 *
 * Builds with GCC (computed-goto), Clang, or MSVC:
 *   GCC/Clang:  gcc -shared -O2 -fPIC -I<jdk>/include -I<jdk>/include/win32 kbox_jnic_interp_v4.c -o kbox_native.dll
 *   MSVC:       cl /LD /O2 /I<jdk>/include /I<jdk>/include/win32 kbox_jnic_interp_v4.c /Fe:kbox_native.dll
 */

#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <math.h>
#include <limits.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <dlfcn.h>
#if defined(__linux__) || defined(__linux)
#include <link.h>
#endif
#endif

/* ===== Compiler compatibility macros ===== */
#ifdef _MSC_VER
  #define KBOX_ALIGNED(x) __declspec(align(x))
  #define KBOX_TRAP()     __debugbreak()
  #define KBOX_INLINE     static __inline
#else
  #define KBOX_ALIGNED(x) __attribute__((aligned(x)))
  #define KBOX_TRAP()     __builtin_trap()
  #define KBOX_INLINE     static inline
#endif

/* Java integral arithmetic is modulo 2^N. Use unsigned operations and
 * bit-preserving copies instead of signed C overflow or implementation-defined
 * unsigned-to-signed conversions. Shared by narrow and WIDE handlers. */
KBOX_INLINE jint kbox_i32(uint32_t bits) { jint v; memcpy(&v, &bits, sizeof(v)); return v; }
KBOX_INLINE jlong kbox_i64(uint64_t bits) { jlong v; memcpy(&v, &bits, sizeof(v)); return v; }
KBOX_INLINE jint kbox_iadd(jint a, jint b) { return kbox_i32((uint32_t)a + (uint32_t)b); }
KBOX_INLINE jlong kbox_ladd(jlong a, jlong b) { return kbox_i64((uint64_t)a + (uint64_t)b); }
KBOX_INLINE jint kbox_ishr(jint a, jint n) {
    unsigned s = (unsigned)n & 31u;
    uint32_t bits = (uint32_t)a >> s;
    if (a < 0 && s != 0) bits |= UINT32_MAX << (32u - s);
    return kbox_i32(bits);
}
KBOX_INLINE jlong kbox_lshr(jlong a, jint n) {
    unsigned s = (unsigned)n & 63u;
    uint64_t bits = (uint64_t)a >> s;
    if (a < 0 && s != 0) bits |= UINT64_MAX << (64u - s);
    return kbox_i64(bits);
}
/* JVM floating-to-integral conversions saturate; NaN converts to zero. */
KBOX_INLINE jint kbox_to_int(double x) {
    if (x != x) return 0;
    if (x >= 2147483647.0) return INT32_MAX;
    if (x <= -2147483648.0) return INT32_MIN;
    return (jint)x;
}
KBOX_INLINE jlong kbox_to_long(double x) {
    if (x != x) return 0;
    if (x >= 9223372036854775808.0) return INT64_MAX;
    if (x <= -9223372036854775808.0) return INT64_MIN;
    return (jlong)x;
}

/* ===== Class resolution that matches JVM semantics ===== */
/*
 * JNI FindClass resolves through the native method's declaring class loader,
 * which is not always the loader the JVM would use for an ldc/invoke in the
 * interpreted class (mod loaders install a module-aware TCCL; dedicated
 * servers omit client-only classes from the layer). A failure here must NOT
 * abort a method that merely *mentions* an absent class in a branch the JVM
 * would never execute: resolve with the owner loader first, and return NULL
 * (exception cleared) when the class is genuinely unavailable.
 */
static jclass kbox_find_class(JNIEnv* env, jclass owner, const char* internal) {
    jclass c = (*env)->FindClass(env, internal);
    if (c) return c;
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    if (!owner) return NULL;
    char buf[1024];
    size_t n = strlen(internal);
    if (n >= sizeof(buf)) return NULL;
    for (size_t i = 0; i <= n; i++) buf[i] = (internal[i] == '/') ? '.' : internal[i];
    jclass cc = (*env)->FindClass(env, "java/lang/Class");
    if (!cc) { (*env)->ExceptionClear(env); return NULL; }
    jmethodID gcl = (*env)->GetMethodID(env, cc, "getClassLoader", "()Ljava/lang/ClassLoader;");
    jmethodID fn  = (*env)->GetStaticMethodID(env, cc, "forName",
                        "(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;");
    if (!gcl || !fn) { (*env)->ExceptionClear(env); return NULL; }
    jobject loader = (*env)->CallObjectMethod(env, owner, gcl);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return NULL; }
    jstring nm = (*env)->NewStringUTF(env, buf);
    jclass r = (jclass)(*env)->CallStaticObjectMethod(env, cc, fn, nm, JNI_FALSE, loader);
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    return r;
}

/* ===== Embedded core structures (kbox_jnic_core.h inline) ===== */

typedef union KBOX_ALIGNED(8) {
    jint      i;
    jlong     j;
    jlong     l;
    jfloat    f;
    jdouble   d;
    jobject   o;
    void*     ptr;
} kbox_slot_t;

/* Alias for backward compatibility with existing stubs */
typedef kbox_slot_t kbox_value_t;

/* ISA-4 typed argument and tri-state result ABI. status: 0=OK, 1=Java exception,
 * 2=internal failure. Keeping a tri-state result is essential: a failed
 * invocation must never be confused with a legitimate zero/null return value. */
typedef struct KBOX_ALIGNED(8) {
    uint8_t tag;
    uint8_t raw_slots;
    uint16_t reserved;
    kbox_slot_t value;
} kbox_arg_t;

typedef struct KBOX_ALIGNED(8) {
    uint8_t status;
    uint8_t tag;
    uint16_t reserved;
    kbox_slot_t value;
} kbox_v4_result_t;

typedef struct {
    uint32_t start_pc;      /* first covered pc (inclusive) */
    uint32_t end_pc;        /* first uncovered pc (exclusive) */
    uint32_t handler_pc;    /* handler entry pc */
    uint32_t catch_type;    /* sequential cp_cls index; KBOX_CATCH_ALL = catch-all */
} kbox_ex_handler_t;

/* Sentinel catch_type for a catch-all handler (TryCatchBlockNode.type == NULL).
 * cp_cls sequential indices are small non-zero numbers, so this never collides. */
#define KBOX_CATCH_ALL 0xFFFFFFFFu

/* Hard upper bound on operand-stack depth and local-variable slots in a single
 * translated method. The stub generator MUST reject any method whose
 * maxStack / maxLocals exceed this (see JniBytecodeInterp / JnicOrchestrator);
 * these entry-point clamps are defense-in-depth so a mis-generated or tampered
 * stub can never overrun the fixed-size arrays below. */
#define KBOX_MAX_SLOTS  256
#define KBOX_MAX_ARGS   32

/* ===== Opcode constants (standard JVM) ===== */
enum {
    K_NOP=0x00, K_ACONST_NULL=0x01, K_ICONST_M1=0x02, K_ICONST_0=0x03,
    K_ICONST_1=0x04, K_ICONST_2=0x05, K_ICONST_3=0x06, K_ICONST_4=0x07,
    K_ICONST_5=0x08, K_LCONST_0=0x09, K_LCONST_1=0x0A, K_FCONST_0=0x0B,
    K_FCONST_1=0x0C, K_FCONST_2=0x0D, K_DCONST_0=0x0E, K_DCONST_1=0x0F,
    K_BIPUSH=0x10, K_SIPUSH=0x11, K_LDC=0x12, K_LDC2_W=0x14,
    K_ILOAD=0x15, K_LLOAD=0x16, K_FLOAD=0x17, K_DLOAD=0x18, K_ALOAD=0x19,
    K_ILOAD_0=0x1A,K_ILOAD_1=0x1B,K_ILOAD_2=0x1C,K_ILOAD_3=0x1D,
    K_LLOAD_0=0x1E,K_LLOAD_1=0x1F,K_LLOAD_2=0x20,K_LLOAD_3=0x21,
    K_FLOAD_0=0x22,K_FLOAD_1=0x23,K_FLOAD_2=0x24,K_FLOAD_3=0x25,
    K_DLOAD_0=0x26,K_DLOAD_1=0x27,K_DLOAD_2=0x28,K_DLOAD_3=0x29,
    K_ALOAD_0=0x2A,K_ALOAD_1=0x2B,K_ALOAD_2=0x2C,K_ALOAD_3=0x2D,
    K_IALOAD=0x2E,K_LALOAD=0x2F,K_FALOAD=0x30,K_DALOAD=0x31,
    K_AALOAD=0x32,K_BALOAD=0x33,K_CALOAD=0x34,K_SALOAD=0x35,
    K_ISTORE=0x36,K_LSTORE=0x37,K_FSTORE=0x38,K_DSTORE=0x39,K_ASTORE=0x3A,
    K_ISTORE_0=0x3B,K_ISTORE_1=0x3C,K_ISTORE_2=0x3D,K_ISTORE_3=0x3E,
    K_LSTORE_0=0x3F,K_LSTORE_1=0x40,K_LSTORE_2=0x41,K_LSTORE_3=0x42,
    K_FSTORE_0=0x43,K_FSTORE_1=0x44,K_FSTORE_2=0x45,K_FSTORE_3=0x46,
    K_DSTORE_0=0x47,K_DSTORE_1=0x48,K_DSTORE_2=0x49,K_DSTORE_3=0x4A,
    K_ASTORE_0=0x4B,K_ASTORE_1=0x4C,K_ASTORE_2=0x4D,K_ASTORE_3=0x4E,
    K_IASTORE=0x4F,K_LASTORE=0x50,K_FASTORE=0x51,K_DASTORE=0x52,
    K_AASTORE=0x53,K_BASTORE=0x54,K_CASTORE=0x55,K_SASTORE=0x56,
    K_POP=0x57,K_POP2=0x58,K_DUP=0x59,K_DUP_X1=0x5A,K_DUP_X2=0x5B,
    K_DUP2=0x5C,K_DUP2_X1=0x5D,K_DUP2_X2=0x5E,K_SWAP=0x5F,
    K_IADD=0x60,K_LADD=0x61,K_FADD=0x62,K_DADD=0x63,
    K_ISUB=0x64,K_LSUB=0x65,K_FSUB=0x66,K_DSUB=0x67,
    K_IMUL=0x68,K_LMUL=0x69,K_FMUL=0x6A,K_DMUL=0x6B,
    K_IDIV=0x6C,K_LDIV=0x6D,K_FDIV=0x6E,K_DDIV=0x6F,
    K_IREM=0x70,K_LREM=0x71,K_FREM=0x72,K_DREM=0x73,
    K_INEG=0x74,K_LNEG=0x75,K_FNEG=0x76,K_DNEG=0x77,
    K_ISHL=0x78,K_LSHL=0x79,K_ISHR=0x7A,K_LSHR=0x7B,K_IUSHR=0x7C,K_LUSHR=0x7D,
    K_IAND=0x7E,K_LAND=0x7F,K_IOR=0x80,K_LOR=0x81,K_IXOR=0x82,K_LXOR=0x83,
    K_IINC=0x84,
    K_I2L=0x85,K_I2F=0x86,K_I2D=0x87,K_L2I=0x88,K_L2F=0x89,K_L2D=0x8A,
    K_F2I=0x8B,K_F2L=0x8C,K_F2D=0x8D,K_D2I=0x8E,K_D2L=0x8F,K_D2F=0x90,
    K_I2B=0x91,K_I2C=0x92,K_I2S=0x93,
    K_LCMP=0x94,K_FCMPL=0x95,K_FCMPG=0x96,K_DCMPL=0x97,K_DCMPG=0x98,
    K_IFEQ=0x99,K_IFNE=0x9A,K_IFLT=0x9B,K_IFGE=0x9C,K_IFGT=0x9D,K_IFLE=0x9E,
    K_IF_ICMPEQ=0x9F,K_IF_ICMPNE=0xA0,K_IF_ICMPLT=0xA1,K_IF_ICMPGE=0xA2,
    K_IF_ICMPGT=0xA3,K_IF_ICMPLE=0xA4,K_IF_ACMPEQ=0xA5,K_IF_ACMPNE=0xA6,
    K_GOTO=0xA7,
    K_IRETURN=0xAC,K_LRETURN=0xAD,K_FRETURN=0xAE,K_DRETURN=0xAF,
    K_ARETURN=0xB0,K_RETURN=0xB1,
    K_GETSTATIC=0xB2,K_PUTSTATIC=0xB3,K_GETFIELD=0xB4,K_PUTFIELD=0xB5,
    K_INVOKEVIRTUAL=0xB6,K_INVOKESPECIAL=0xB7,K_INVOKESTATIC=0xB8,K_INVOKEINTERFACE=0xB9,
    K_NEW=0xBB,K_NEWARRAY=0xBC,K_ANEWARRAY=0xBD,
    K_ARRAYLENGTH=0xBE,K_ATHROW=0xBF,K_CHECKCAST=0xC0,K_INSTANCEOF=0xC1,
    K_MONITORENTER=0xC2, K_MONITOREXIT=0xC3,
    K_WIDE=0xC4, K_MULTIANEWARRAY=0xC5, K_IFNULL=0xC6,K_IFNONNULL=0xC7,
    K_GOTO_W=0xC8, K_JSR=0xC9, K_JSR_W=0xCA, K_RET=0xA9,
    K_TABLESWITCH=0xAA, K_LOOKUPSWITCH=0xAB, K_INVOKEDYNAMIC=0xBA
};

/* Forward declaration: kbox_ctx_t is defined below after the struct definition. */
typedef struct kbox_ctx_s kbox_ctx_t;

/* ===== Forward declarations for function pointer table ===== */
static void fn_NOP(kbox_ctx_t* ctx);     static void fn_ACONST_NULL(kbox_ctx_t* ctx);
static void fn_ICONST_M1(kbox_ctx_t* ctx); static void fn_ICONST_0(kbox_ctx_t* ctx); static void fn_ICONST_1(kbox_ctx_t* ctx);
static void fn_ICONST_2(kbox_ctx_t* ctx); static void fn_ICONST_3(kbox_ctx_t* ctx); static void fn_ICONST_4(kbox_ctx_t* ctx);
static void fn_ICONST_5(kbox_ctx_t* ctx);
static void fn_LCONST_0(kbox_ctx_t* ctx); static void fn_LCONST_1(kbox_ctx_t* ctx);
static void fn_FCONST_0(kbox_ctx_t* ctx); static void fn_FCONST_1(kbox_ctx_t* ctx); static void fn_FCONST_2(kbox_ctx_t* ctx);
static void fn_DCONST_0(kbox_ctx_t* ctx); static void fn_DCONST_1(kbox_ctx_t* ctx);
static void fn_BIPUSH(kbox_ctx_t* ctx); static void fn_SIPUSH(kbox_ctx_t* ctx); static void fn_LDC(kbox_ctx_t* ctx);
static void fn_LDC2_W(kbox_ctx_t* ctx); static void fn_WIDE(kbox_ctx_t* ctx);
static void fn_MONITORENTER(kbox_ctx_t* ctx); static void fn_MONITOREXIT(kbox_ctx_t* ctx);
static void fn_ILOAD(kbox_ctx_t* ctx); static void fn_LLOAD(kbox_ctx_t* ctx); static void fn_FLOAD(kbox_ctx_t* ctx);
static void fn_DLOAD(kbox_ctx_t* ctx); static void fn_ALOAD(kbox_ctx_t* ctx);
static void fn_ILOAD_0(kbox_ctx_t* ctx); static void fn_ILOAD_1(kbox_ctx_t* ctx); static void fn_ILOAD_2(kbox_ctx_t* ctx); static void fn_ILOAD_3(kbox_ctx_t* ctx);
static void fn_LLOAD_0(kbox_ctx_t* ctx); static void fn_LLOAD_1(kbox_ctx_t* ctx); static void fn_LLOAD_2(kbox_ctx_t* ctx); static void fn_LLOAD_3(kbox_ctx_t* ctx);
static void fn_FLOAD_0(kbox_ctx_t* ctx); static void fn_FLOAD_1(kbox_ctx_t* ctx); static void fn_FLOAD_2(kbox_ctx_t* ctx); static void fn_FLOAD_3(kbox_ctx_t* ctx);
static void fn_DLOAD_0(kbox_ctx_t* ctx); static void fn_DLOAD_1(kbox_ctx_t* ctx); static void fn_DLOAD_2(kbox_ctx_t* ctx); static void fn_DLOAD_3(kbox_ctx_t* ctx);
static void fn_ALOAD_0(kbox_ctx_t* ctx); static void fn_ALOAD_1(kbox_ctx_t* ctx); static void fn_ALOAD_2(kbox_ctx_t* ctx); static void fn_ALOAD_3(kbox_ctx_t* ctx);
static void fn_IALOAD(kbox_ctx_t* ctx); static void fn_LALOAD(kbox_ctx_t* ctx); static void fn_FALOAD(kbox_ctx_t* ctx); static void fn_DALOAD(kbox_ctx_t* ctx);
static void fn_AALOAD(kbox_ctx_t* ctx); static void fn_BALOAD(kbox_ctx_t* ctx); static void fn_CALOAD(kbox_ctx_t* ctx); static void fn_SALOAD(kbox_ctx_t* ctx);
static void fn_ISTORE(kbox_ctx_t* ctx); static void fn_LSTORE(kbox_ctx_t* ctx); static void fn_FSTORE(kbox_ctx_t* ctx);
static void fn_DSTORE(kbox_ctx_t* ctx); static void fn_ASTORE(kbox_ctx_t* ctx);
static void fn_ISTORE_0(kbox_ctx_t* ctx); static void fn_ISTORE_1(kbox_ctx_t* ctx); static void fn_ISTORE_2(kbox_ctx_t* ctx); static void fn_ISTORE_3(kbox_ctx_t* ctx);
static void fn_LSTORE_0(kbox_ctx_t* ctx); static void fn_LSTORE_1(kbox_ctx_t* ctx); static void fn_LSTORE_2(kbox_ctx_t* ctx); static void fn_LSTORE_3(kbox_ctx_t* ctx);
static void fn_FSTORE_0(kbox_ctx_t* ctx); static void fn_FSTORE_1(kbox_ctx_t* ctx); static void fn_FSTORE_2(kbox_ctx_t* ctx); static void fn_FSTORE_3(kbox_ctx_t* ctx);
static void fn_DSTORE_0(kbox_ctx_t* ctx); static void fn_DSTORE_1(kbox_ctx_t* ctx); static void fn_DSTORE_2(kbox_ctx_t* ctx); static void fn_DSTORE_3(kbox_ctx_t* ctx);
static void fn_ASTORE_0(kbox_ctx_t* ctx); static void fn_ASTORE_1(kbox_ctx_t* ctx); static void fn_ASTORE_2(kbox_ctx_t* ctx); static void fn_ASTORE_3(kbox_ctx_t* ctx);
static void fn_IASTORE(kbox_ctx_t* ctx); static void fn_LASTORE(kbox_ctx_t* ctx); static void fn_FASTORE(kbox_ctx_t* ctx); static void fn_DASTORE(kbox_ctx_t* ctx);
static void fn_AASTORE(kbox_ctx_t* ctx); static void fn_BASTORE(kbox_ctx_t* ctx); static void fn_CASTORE(kbox_ctx_t* ctx); static void fn_SASTORE(kbox_ctx_t* ctx);
static void fn_POP(kbox_ctx_t* ctx); static void fn_POP2(kbox_ctx_t* ctx); static void fn_DUP(kbox_ctx_t* ctx);
static void fn_DUP_X1(kbox_ctx_t* ctx); static void fn_DUP_X2(kbox_ctx_t* ctx);
static void fn_DUP2(kbox_ctx_t* ctx);
static void fn_DUP2_X1(kbox_ctx_t* ctx); static void fn_DUP2_X2(kbox_ctx_t* ctx); static void fn_SWAP(kbox_ctx_t* ctx);
static void fn_IADD(kbox_ctx_t* ctx); static void fn_LADD(kbox_ctx_t* ctx); static void fn_FADD(kbox_ctx_t* ctx); static void fn_DADD(kbox_ctx_t* ctx);
static void fn_ISUB(kbox_ctx_t* ctx); static void fn_LSUB(kbox_ctx_t* ctx); static void fn_FSUB(kbox_ctx_t* ctx); static void fn_DSUB(kbox_ctx_t* ctx);
static void fn_IMUL(kbox_ctx_t* ctx); static void fn_LMUL(kbox_ctx_t* ctx); static void fn_FMUL(kbox_ctx_t* ctx); static void fn_DMUL(kbox_ctx_t* ctx);
static void fn_IDIV(kbox_ctx_t* ctx); static void fn_LDIV(kbox_ctx_t* ctx); static void fn_FDIV(kbox_ctx_t* ctx); static void fn_DDIV(kbox_ctx_t* ctx);
static void fn_IREM(kbox_ctx_t* ctx); static void fn_LREM(kbox_ctx_t* ctx); static void fn_FREM(kbox_ctx_t* ctx); static void fn_DREM(kbox_ctx_t* ctx);
static void fn_INEG(kbox_ctx_t* ctx); static void fn_LNEG(kbox_ctx_t* ctx); static void fn_FNEG(kbox_ctx_t* ctx); static void fn_DNEG(kbox_ctx_t* ctx);
static void fn_ISHL(kbox_ctx_t* ctx); static void fn_LSHL(kbox_ctx_t* ctx); static void fn_ISHR(kbox_ctx_t* ctx); static void fn_LSHR(kbox_ctx_t* ctx);
static void fn_IUSHR(kbox_ctx_t* ctx); static void fn_LUSHR(kbox_ctx_t* ctx);
static void fn_IAND(kbox_ctx_t* ctx); static void fn_LAND(kbox_ctx_t* ctx); static void fn_IOR(kbox_ctx_t* ctx); static void fn_LOR(kbox_ctx_t* ctx);
static void fn_IXOR(kbox_ctx_t* ctx); static void fn_LXOR(kbox_ctx_t* ctx); static void fn_IINC(kbox_ctx_t* ctx);
static void fn_I2L(kbox_ctx_t* ctx); static void fn_I2F(kbox_ctx_t* ctx); static void fn_I2D(kbox_ctx_t* ctx);
static void fn_L2I(kbox_ctx_t* ctx); static void fn_L2F(kbox_ctx_t* ctx); static void fn_L2D(kbox_ctx_t* ctx);
static void fn_F2I(kbox_ctx_t* ctx); static void fn_F2L(kbox_ctx_t* ctx); static void fn_F2D(kbox_ctx_t* ctx);
static void fn_D2I(kbox_ctx_t* ctx); static void fn_D2L(kbox_ctx_t* ctx); static void fn_D2F(kbox_ctx_t* ctx);
static void fn_I2B(kbox_ctx_t* ctx); static void fn_I2C(kbox_ctx_t* ctx); static void fn_I2S(kbox_ctx_t* ctx);
static void fn_LCMP(kbox_ctx_t* ctx); static void fn_FCMPL(kbox_ctx_t* ctx); static void fn_FCMPG(kbox_ctx_t* ctx);
static void fn_DCMPL(kbox_ctx_t* ctx); static void fn_DCMPG(kbox_ctx_t* ctx);
static void fn_IFEQ(kbox_ctx_t* ctx); static void fn_IFNE(kbox_ctx_t* ctx); static void fn_IFLT(kbox_ctx_t* ctx);
static void fn_IFGE(kbox_ctx_t* ctx); static void fn_IFGT(kbox_ctx_t* ctx); static void fn_IFLE(kbox_ctx_t* ctx);
static void fn_IF_ICMPEQ(kbox_ctx_t* ctx); static void fn_IF_ICMPNE(kbox_ctx_t* ctx); static void fn_IF_ICMPLT(kbox_ctx_t* ctx);
static void fn_IF_ICMPGE(kbox_ctx_t* ctx); static void fn_IF_ICMPGT(kbox_ctx_t* ctx); static void fn_IF_ICMPLE(kbox_ctx_t* ctx);
static void fn_IF_ACMPEQ(kbox_ctx_t* ctx); static void fn_IF_ACMPNE(kbox_ctx_t* ctx);
static void fn_GOTO(kbox_ctx_t* ctx);
static void fn_IRETURN(kbox_ctx_t* ctx); static void fn_LRETURN(kbox_ctx_t* ctx); static void fn_FRETURN(kbox_ctx_t* ctx);
static void fn_DRETURN(kbox_ctx_t* ctx); static void fn_ARETURN(kbox_ctx_t* ctx); static void fn_RETURN(kbox_ctx_t* ctx);
static void fn_GETSTATIC(kbox_ctx_t* ctx); static void fn_PUTSTATIC(kbox_ctx_t* ctx);
static void fn_GETFIELD(kbox_ctx_t* ctx); static void fn_PUTFIELD(kbox_ctx_t* ctx);
static void fn_INVOKEVIRTUAL(kbox_ctx_t* ctx); static void fn_INVOKESPECIAL(kbox_ctx_t* ctx);
static void fn_INVOKESTATIC(kbox_ctx_t* ctx); static void fn_INVOKEINTERFACE(kbox_ctx_t* ctx);
static void fn_NEW(kbox_ctx_t* ctx); static void fn_NEWARRAY(kbox_ctx_t* ctx); static void fn_ANEWARRAY(kbox_ctx_t* ctx);
static void fn_ARRAYLENGTH(kbox_ctx_t* ctx); static void fn_ATHROW(kbox_ctx_t* ctx);
static void fn_CHECKCAST(kbox_ctx_t* ctx); static void fn_INSTANCEOF(kbox_ctx_t* ctx);
static void fn_IFNULL(kbox_ctx_t* ctx); static void fn_IFNONNULL(kbox_ctx_t* ctx);
static void fn_IF_ACMPEQ2(kbox_ctx_t* ctx); static void fn_IF_ACMPNE2(kbox_ctx_t* ctx);
static void fn_IFNULL2(kbox_ctx_t* ctx); static void fn_IFNONNULL2(kbox_ctx_t* ctx);
static void fn_TABLESWITCH(kbox_ctx_t* ctx); static void fn_LOOKUPSWITCH(kbox_ctx_t* ctx);
static void fn_MULTIANEWARRAY(kbox_ctx_t* ctx);
static void fn_INVOKEDYNAMIC(kbox_ctx_t* ctx);
static void fn_bogus(kbox_ctx_t* ctx);

/* ===== KJV4 container decoder ===== */
#define KBOX_V4_HEADER_SIZE 24u
#define KBOX_V4_BLOCK_SIZE 64u
#define KBOX_V4_MAX_BLOCKS 0x01000000u

typedef struct kbox_v4_container_s {
    const uint8_t* code;
    uint32_t code_len;
    uint32_t raw_len;
    uint32_t block_count;
    uint32_t salt;
    uint8_t* mutable_code;
    uint32_t cached_block;
    uint8_t cache[KBOX_V4_BLOCK_SIZE];
    int cache_valid;
    int failed;
} kbox_v4_container_t;

KBOX_INLINE uint32_t kbox_v4_u32be(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
KBOX_INLINE uint32_t kbox_v4_crc32(const uint8_t* data, uint32_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; bit++) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}
KBOX_INLINE uint8_t kbox_v4_stream_byte(uint32_t salt, uint32_t block, uint32_t offset) {
    uint32_t x = salt ^ ((block + 1u) * 0x9E3779B9U) ^ (offset * 0x85EBCA6BU);
    x ^= x >> 16; x *= 0xC2B2AE35U; x ^= x >> 13; x ^= x >> 16;
    return (uint8_t)x;
}
static int kbox_v4_parse_header(kbox_v4_container_t* v, const uint8_t* code, uint32_t code_len) {
    if (v == NULL || code == NULL || code_len < KBOX_V4_HEADER_SIZE) return 0;
    if (!(code[0] == 'K' && code[1] == 'J' && code[2] == 'V' && code[3] == '4')) return 0;
    uint32_t version = ((uint32_t)code[4] << 8) | code[5];
    uint32_t flags = ((uint32_t)code[6] << 8) | code[7];
    uint32_t raw_len = kbox_v4_u32be(code + 8);
    uint32_t block_size = kbox_v4_u32be(code + 12);
    uint32_t block_count = kbox_v4_u32be(code + 16);
    if (version != 4u || flags != 0u || block_size != KBOX_V4_BLOCK_SIZE) return 0;
    if (block_count > KBOX_V4_MAX_BLOCKS) return 0;
    uint64_t expected_blocks64 = raw_len == 0u ? 0u : ((uint64_t)raw_len + KBOX_V4_BLOCK_SIZE - 1u) / KBOX_V4_BLOCK_SIZE;
    if (expected_blocks64 > 0xFFFFFFFFu) return 0;
    uint32_t expected_blocks = (uint32_t)expected_blocks64;
    if (expected_blocks != block_count) return 0;
    uint64_t expected = (uint64_t)KBOX_V4_HEADER_SIZE + (uint64_t)raw_len + (uint64_t)block_count * 4u;
    if (expected != (uint64_t)code_len || expected > 0xFFFFFFFFu) return 0;
    v->code = code; v->code_len = code_len; v->raw_len = raw_len; v->block_count = block_count;
    v->salt = kbox_v4_u32be(code + 20); v->cached_block = UINT32_MAX; v->cache_valid = 0; v->failed = 0;
    return 1;
}
static int kbox_v4_verify_crc(kbox_v4_container_t* v) {
    if (v == NULL || v->code == NULL || v->failed) return 0;
    uint32_t crc_off = KBOX_V4_HEADER_SIZE + v->raw_len;
    for (uint32_t b = 0; b < v->block_count; b++) {
        uint32_t from = b * KBOX_V4_BLOCK_SIZE;
        uint32_t len = v->raw_len - from;
        if (len > KBOX_V4_BLOCK_SIZE) len = KBOX_V4_BLOCK_SIZE;
        uint32_t expected = kbox_v4_u32be(v->code + crc_off + b * 4u);
        if (kbox_v4_crc32(v->code + KBOX_V4_HEADER_SIZE + from, len) != expected) return 0;
    }
    return 1;
}
static int kbox_v4_load_block(kbox_v4_container_t* v, uint32_t block) {
    if (v == NULL || v->failed || block >= v->block_count) return 0;
    if (v->cache_valid && v->cached_block == block) return 1;
    uint32_t from = block * KBOX_V4_BLOCK_SIZE;
    uint32_t len = v->raw_len - from;
    if (len > KBOX_V4_BLOCK_SIZE) len = KBOX_V4_BLOCK_SIZE;
    uint32_t src = KBOX_V4_HEADER_SIZE + from;
    for (uint32_t i = 0; i < len; i++) {
        v->cache[i] = (uint8_t)(v->code[src + i] ^ kbox_v4_stream_byte(v->salt, block, i));
        if (v->mutable_code != NULL) v->mutable_code[src + i] = 0;
    }
    if (len < KBOX_V4_BLOCK_SIZE) memset(v->cache + len, 0, KBOX_V4_BLOCK_SIZE - len);
    v->cached_block = block; v->cache_valid = 1; return 1;
}
KBOX_INLINE int kbox_v4_read_at(kbox_v4_container_t* v, uint32_t p, uint8_t* out) {
    if (v == NULL || v->failed || p >= v->raw_len || out == NULL) { if (v != NULL) v->failed = 1; return 0; }
    uint32_t block = p / KBOX_V4_BLOCK_SIZE;
    uint32_t offset = p - block * KBOX_V4_BLOCK_SIZE;
    if (!kbox_v4_load_block(v, block)) { v->failed = 1; return 0; }
    *out = v->cache[offset]; return 1;
}
KBOX_INLINE uint8_t kbox_v4_fetch(kbox_v4_container_t* v, uint32_t* pc) {
    uint8_t value = 0;
    if (v == NULL || pc == NULL || !kbox_v4_read_at(v, *pc, &value)) return 0;
    (*pc)++; return value;
}
KBOX_INLINE int16_t kbox_v4_fetch_s16(kbox_v4_container_t* v, uint32_t* pc) {
    int16_t hi = (int16_t)kbox_v4_fetch(v, pc);
    int16_t lo = (int16_t)kbox_v4_fetch(v, pc);
    if (v == NULL || v->failed) return 0;
    return (int16_t)((hi << 8) | (lo & 0xFF));
}
KBOX_INLINE int32_t kbox_v4_fetch_i32_at(kbox_v4_container_t* v, uint32_t p) {
    uint8_t b0, b1, b2, b3;
    if (v == NULL || v->failed || p > v->raw_len || v->raw_len - p < 4u) {
        if (v != NULL) v->failed = 1;
        return 0;
    }
    if (!kbox_v4_read_at(v, p + 0u, &b0) || !kbox_v4_read_at(v, p + 1u, &b1) ||
        !kbox_v4_read_at(v, p + 2u, &b2) || !kbox_v4_read_at(v, p + 3u, &b3)) return 0;
    return (int32_t)(((uint32_t)b0 << 24) | ((uint32_t)b1 << 16) |
                     ((uint32_t)b2 << 8) | (uint32_t)b3);
}
KBOX_INLINE void kbox_v4_erase(kbox_v4_container_t* v) {
    if (v == NULL) return;
    volatile uint8_t* p = v->cache;
    for (size_t i = 0; i < sizeof(v->cache); i++) p[i] = 0;
    v->cache_valid = 0;
}

/*
 * Bounds-safe argument collection for INVOKE* handlers.
 * Copies at most KBOX_MAX_ARGS slot values starting at `start` into `jargs`,
 * clamped to the operand-stack array so `jvalue jargs[32]` is never overrun.
 */
/* ===== Anti-debug / anti-patch layer ===== */

/* Global flag: set once, checked periodically. */
static volatile int g_debugged = -1;

/*
 * Detect JDWP / JVMTI agent attachment without crashing by probing the
 * process's loaded modules. A clean JVM maps none of these; each only appears
 * when the corresponding agent / debugger / attach feature is turned on.
 * instrument.dll is the key marker for a dynamic Attach-API agent, jdwp /
 * dt_socket / dt_shmem catch JDWP debuggers, hprof a profiler.
 */
static int kbox_detect_jdwp(void) {
#if defined(_WIN32)
    static const char* mods[] = {
        "instrument.dll",   /* -javaagent / Attach-API instrumentation */
        "attach.dll",       /* Attach API bridge (Windows) */
        "jdk.attach.dll",   /* Attach API native (some JDK builds) */
        "jdwp.dll",         /* -Xrunjdwp debugger */
        "dt_socket.dll",    /* JDWP socket transport */
        "dt_shmem.dll",     /* JDWP shared-memory transport */
        "hprof.dll"         /* -Xrunhprof profiler */
    };
    for (size_t i = 0; i < sizeof(mods) / sizeof(mods[0]); i++) {
        if (GetModuleHandleA(mods[i]) != NULL) return 1;
    }
    return 0;
#elif defined(__linux__) || defined(__linux)
    /* Scan /proc/self/maps for mapped agent / debugger libraries. */
    FILE* fp = fopen("/proc/self/maps", "r");
    if (!fp) return 0;
    char line[512];
    static const char* needles[] = {
        "instrument", "attach", "jdwp", "dt_socket", "dt_shmem", "hprof"
    };
    int hit = 0;
    while (!hit && fgets(line, sizeof(line), fp)) {
        for (size_t i = 0; i < sizeof(needles) / sizeof(needles[0]); i++) {
            if (strstr(line, needles[i])) { hit = 1; break; }
        }
    }
    fclose(fp);
    return hit;
#else
    return 0; /* no portable module enumeration on this platform */
#endif
}

/* ===== .text / image integrity self-check (anti-patch) =====
 * Mirrors kbox_bf_loader.c: a per-build salt (KBOX_TEXT_SALT, injected by
 * JnicOrchestrator into the source) plus a build-time expected FNV-1a over the
 * whole non-writable, non-discardable image, patched into the dedicated
 * .kboxexp section by NativeImageHash AFTER compilation. Because the hash skips
 * .kboxexp by name it is independent of the constant's own value, so a runtime
 * patch can no longer re-baseline the expectation.
 */
#ifndef KBOX_TEXT_SALT
#define KBOX_TEXT_SALT 0x12345678u
#endif
#if defined(_MSC_VER)
#pragma section(".kboxexp", read)
__declspec(allocate(".kboxexp")) static const uint64_t KBOX_EXPECTED = 0x0u;
#elif defined(__GNUC__) || defined(__clang__)
__attribute__((section(".kboxexp"), used)) static const uint64_t KBOX_EXPECTED = 0x0u;
#else
static const uint64_t KBOX_EXPECTED = 0x0u;
#endif
#define KBOX_EXPECTED_MAGIC (0x4B424F58u ^ 0x2D7E1A93u) /* masked, NOT 'KBOX' */

static uint32_t kbox_textHash(uint32_t salt, const uint8_t* p, size_t n) {
    uint32_t h = salt ^ 0x811c9dc5u;
    for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 0x01000193u; }
    return h;
}

static uint32_t g_imageHash = 0;

static uintptr_t kbox_selfBase(void) {
#if defined(_WIN32)
    HMODULE h = NULL;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCWSTR)(uintptr_t)kbox_selfBase, &h) == 0) return 0;
    return (uintptr_t)h;
#else
    Dl_info di;
    memset(&di, 0, sizeof(di));
    if (dladdr((void*)(uintptr_t)kbox_selfBase, &di) == 0 || di.dli_fbase == NULL) return 0;
    return (uintptr_t)di.dli_fbase;
#endif
}

#if defined(_WIN32)
#define KBOX_MAX_RELOC 1024
static DWORD g_relocRva[KBOX_MAX_RELOC];
static int g_relocCount = 0;
static int g_relocInit = 0;

static void kbox_collectRelocs(uintptr_t base) {
    g_relocInit = 1; g_relocCount = 0;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    DWORD er = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
    DWORD esz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
    if (!er || !esz) return;
    DWORD off = 0;
    while (off + 8 <= esz && g_relocCount < KBOX_MAX_RELOC) {
        IMAGE_BASE_RELOCATION* br = (IMAGE_BASE_RELOCATION*)(base + er + off);
        if (br->SizeOfBlock == 0) break;
        DWORD cnt = (br->SizeOfBlock - 8) / 2;
        const unsigned short* ents = (const unsigned short*)(br + 1);
        for (DWORD j = 0; j < cnt && g_relocCount < KBOX_MAX_RELOC; j++) {
            unsigned short e = ents[j];
            unsigned short t = e >> 12;
            if (t == 2 || t == 10) g_relocRva[g_relocCount++] = br->VirtualAddress + (e & 0xFFF);
        }
        off += br->SizeOfBlock;
    }
}

static int kbox_hashImage(uintptr_t base, uint32_t salt, uint32_t* out) {
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return -1;
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return -1;
    if (!g_relocInit) kbox_collectRelocs(base);
    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    uintptr_t end = base + (uintptr_t)nt->OptionalHeader.SizeOfImage;
    uint32_t h = salt ^ 0x811c9dc5u;
    int ri = 0;
    for (int i = 0; i < (int)nt->FileHeader.NumberOfSections; i++) {
        DWORD ch = sec[i].Characteristics;
        if ((ch & (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_DISCARDABLE)) != 0) continue;
        if (strncmp((const char*)sec[i].Name, ".kboxexp", 8) == 0) continue;
        if (strncmp((const char*)sec[i].Name, ".idata", 8) == 0) continue;
        uintptr_t va = base + (uintptr_t)sec[i].VirtualAddress;
        size_t n = sec[i].Misc.VirtualSize;
        if (va + n > end) n = end - va;
        if (n == 0) continue;
        h ^= (uint32_t)sec[i].VirtualAddress;
        h ^= ch;
        h *= 0x01000193u;
        const uint8_t* p = (const uint8_t*)va;
        for (size_t j = 0; j < n; j++) {
            DWORD rva = sec[i].VirtualAddress + (DWORD)j;
            while (ri < g_relocCount && g_relocRva[ri] < rva) ri++;
            if (ri < g_relocCount && g_relocRva[ri] == rva) continue;
            h ^= p[j];
            h *= 0x01000193u;
        }
    }
    *out = h;
    return 0;
}
#else
struct kbox_elf_ctx { uint32_t salt; uint32_t hash; int found; };
static uintptr_t g_selfBase = 0;

#if defined(__linux__) || defined(__linux)
static int kbox_phdr_cb(struct dl_phdr_info* info, size_t sz, void* data) {
    (void)sz;
    struct kbox_elf_ctx* ctx = (struct kbox_elf_ctx*)data;
    if ((uintptr_t)info->dlpi_addr != g_selfBase) return 0;
    ctx->found = 1;
    uint32_t h = ctx->salt ^ 0x811c9dc5u;
    for (int i = 0; i < (int)info->dlpi_phnum; i++) {
        const ElfW(Phdr)* ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD) continue;
        if ((ph->p_flags & PF_W) != 0 || !(ph->p_flags & PF_X)) continue;
        if (ph->p_filesz == 0) continue;
        const uint8_t* p = (const uint8_t*)(info->dlpi_addr + ph->p_vaddr);
        h ^= (uint32_t)ph->p_vaddr;
        h ^= ph->p_flags;
        h *= 0x01000193u;
        for (uint32_t j = 0; j < ph->p_filesz; j++) { h ^= p[j]; h *= 0x01000193u; }
    }
    ctx->hash = h;
    return 1;
}
static int kbox_hashImage(uintptr_t base, uint32_t salt, uint32_t* out) {
    g_selfBase = base;
    struct kbox_elf_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.salt = salt;
    dl_iterate_phdr(kbox_phdr_cb, &ctx);
    if (!ctx.found) return -1;
    *out = ctx.hash;
    return 0;
}
#else
static int kbox_hashImage(uintptr_t base, uint32_t salt, uint32_t* out) {
    (void)base; (void)salt; (void)out;
    return -1;
}
#endif
#endif /* _WIN32 */

static int kbox_selfCheckInit(void) {
    if (g_imageHash != 0) return 0;
    uintptr_t base = kbox_selfBase();
    if (base == 0) return -1;
    uint32_t h;
    if (kbox_hashImage(base, KBOX_TEXT_SALT, &h) != 0) return -1;
    g_imageHash = h;
    return 0;
}

/* Returns 1 when the image was patched (caller terminates), 0 when intact,
 * -1 when undeterminable (self-check no-ops). */
static int kbox_self_check(void) {
    uintptr_t base = kbox_selfBase();
    if (base == 0) return -1;
    uint32_t h;
    if (kbox_hashImage(base, KBOX_TEXT_SALT, &h) != 0) return -1;
    uint32_t expHash  = (uint32_t)KBOX_EXPECTED;
    uint32_t expMagic = (uint32_t)(KBOX_EXPECTED >> 32);
    if (expMagic == KBOX_EXPECTED_MAGIC) return (h != expHash) ? 1 : 0;
    if (g_imageHash == 0 && kbox_selfCheckInit() != 0) return -1;
    return (h != g_imageHash) ? 1 : 0;
}

/* Hard-die the process without running any agent/cleanup code. */
static void kbox_selfDie(void) {
#if defined(_WIN32)
    TerminateProcess(GetCurrentProcess(), 0x51);
#else
    fflush(NULL);
    _exit(0x51);
#endif
}

/*
 * Poison the operand stack: XOR the top value with 1.
 * This makes subsequent computations silently wrong instead of
 * crashing immediately, frustrating debuggers.
 */
static void kbox_poison_stack(kbox_slot_t* stack, int sp) {
    if (sp > 0) {
        stack[sp - 1].i ^= 0x1;
    }
}

/* ===== Global function pointer table ===== */

/*
 * g_insn_table maps each JVM opcode (0-255) to its handler function.
 * Unused slots are NULL.  The table is initialized once at first call.
 *
 * IDA/Ghidra cannot statically resolve indirect calls through this
 * table, forcing the analyst to trace runtime values.
 */
typedef void (*kbox_handler_t)(kbox_ctx_t*);
static kbox_handler_t g_insn_table[256];
static volatile int g_table_init = 0;

typedef struct kbox_ctx_s {
    jclass*       cp_cls;      int cp_cls_n;
    const char**  cp_cls_names; int cp_cls_names_n;
    const char**  cp_indy_meta; int cp_indy_n;
    const char**  cp_indy_argc; int cp_indy_argc_n;
    const char*   cp_indy_ret;  int cp_indy_ret_n;
    jfieldID*     cp_fld;      int cp_fld_n;
    const char*   cp_fld_rt;   int cp_fld_rt_n;
    jclass*       cp_fld_cls;  int cp_fld_cls_n;
    jmethodID*    cp_mid;      int cp_mid_n;
    const char**  cp_str;      int cp_str_n;
    const jint*   cp_int;      int cp_int_n;
    const jlong*  cp_long;     int cp_long_n;
    const jdouble* cp_double;  int cp_double_n;
    const jfloat* cp_float;    int cp_float_n;
    const int*    cp_mid_ac;   int cp_mid_ac_n;
    const char*   cp_mid_rt;   int cp_mid_rt_n;
    jclass*       cp_mid_cls;  int cp_mid_cls_n;
    const char**  cp_mid_argt; int cp_mid_argt_n;
    const kbox_ex_handler_t* ex_table;
    int                      ex_n;
    kbox_v4_container_t v4;
    uint8_t*            mutable_code;
    kbox_slot_t   stack[KBOX_MAX_SLOTS];
    int           sp;
    kbox_slot_t   locals[KBOX_MAX_SLOTS];
    const uint8_t* code;
    uint32_t      code_len;
    uint32_t      pc;
    kbox_slot_t   retval;
    int           returned;
    int           failed;
    int           caught;
    int           max_locals;
    int           max_stack;
    JNIEnv*       env;
} kbox_ctx_t;

/* Typed call-site argument collection. Returns 1 on success and 0 on an
 * invalid frame/descriptor, letting the caller turn it into status=2. */
KBOX_INLINE int kbox_collect_args_typed(kbox_ctx_t* ctx, int start, int ac,
                                        const char* argt, jvalue* jargs) {
    if (ac < 0 || ac > KBOX_MAX_ARGS) { if (ctx) ctx->failed = 1; return 0; }
    if (ac > 0 && argt == NULL) { if (ctx) ctx->failed = 1; return 0; }
    if (start < 0 || start + ac > KBOX_MAX_SLOTS) { if (ctx) ctx->failed = 1; return 0; }
    if (ac > 0 && (int)strlen(argt) != ac) { if (ctx) ctx->failed = 1; return 0; }
    for (int a = 0; a < ac; a++) {
        kbox_slot_t v = ctx->stack[start + a];
        switch (argt[a]) {
        case 'Z': jargs[a].z = (jboolean)(v.i != 0); break;
        case 'B': jargs[a].b = (jbyte)v.i; break;
        case 'C': jargs[a].c = (jchar)v.i; break;
        case 'S': jargs[a].s = (jshort)v.i; break;
        case 'I': jargs[a].i = v.i; break;
        case 'J': jargs[a].j = v.l; break;
        case 'F': jargs[a].f = v.f; break;
        case 'D': jargs[a].d = v.d; break;
        case 'L': jargs[a].l = (jobject)v.ptr; break;
        default: if (ctx) ctx->failed = 1; return 0;
        }
    }
    return 1;
}

/* ===== Invokedynamic support (JNI boxing + JnicIndy resolver) ===== */
static int      g_indy_inited = 0;
static jclass   g_indy_cls;
static jmethodID g_indy_invoke;
static jclass   g_obj_cls;
static jclass   g_int_cls;    static jmethodID g_mid_intValueOf, g_mid_intValue;
static jclass   g_long_cls;   static jmethodID g_mid_longValueOf, g_mid_longValue;
static jclass   g_float_cls;  static jmethodID g_mid_floatValueOf, g_mid_floatValue;
static jclass   g_double_cls; static jmethodID g_mid_doubleValueOf, g_mid_doubleValue;
static jclass   g_boolean_cls;static jmethodID g_mid_booleanValueOf, g_mid_booleanValue;
static jclass   g_char_cls;   static jmethodID g_mid_charValueOf, g_mid_charValue;
static jclass   g_short_cls;  static jmethodID g_mid_shortValueOf, g_mid_shortValue;
static jclass   g_byte_cls;   static jmethodID g_mid_byteValueOf, g_mid_byteValue;

static void kbox_indy_init(JNIEnv* env) {
    if (g_indy_inited) return;
    jclass je = (*env)->FindClass(env, "com/kbox/runtime/JnicIndy");
    if (!je) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); }
    else { g_indy_cls = (jclass)(*env)->NewGlobalRef(env, je); }
    if (g_indy_cls) {
        g_indy_invoke = (*env)->GetStaticMethodID(env, g_indy_cls, "invoke",
                "(Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/Object;");
        if (g_indy_invoke && (*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    }
    jclass oa = (*env)->FindClass(env, "java/lang/Object");
    if (oa) { g_obj_cls = (jclass)(*env)->NewGlobalRef(env, oa);
              if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); }

    jclass ic = (*env)->FindClass(env, "java/lang/Integer");
    g_int_cls = ic ? (jclass)(*env)->NewGlobalRef(env, ic) : NULL;
    if (ic) { g_mid_intValueOf = (*env)->GetStaticMethodID(env, ic, "valueOf", "(I)Ljava/lang/Integer;"); }
    if (ic) { g_mid_intValue   = (*env)->GetMethodID(env, ic, "intValue", "()I"); }

    jclass lc = (*env)->FindClass(env, "java/lang/Long");
    g_long_cls = lc ? (jclass)(*env)->NewGlobalRef(env, lc) : NULL;
    if (lc) { g_mid_longValueOf = (*env)->GetStaticMethodID(env, lc, "valueOf", "(J)Ljava/lang/Long;"); }
    if (lc) { g_mid_longValue   = (*env)->GetMethodID(env, lc, "longValue", "()J"); }

    jclass fc = (*env)->FindClass(env, "java/lang/Float");
    g_float_cls = fc ? (jclass)(*env)->NewGlobalRef(env, fc) : NULL;
    if (fc) { g_mid_floatValueOf = (*env)->GetStaticMethodID(env, fc, "valueOf", "(F)Ljava/lang/Float;"); }
    if (fc) { g_mid_floatValue   = (*env)->GetMethodID(env, fc, "floatValue", "()F"); }

    jclass dc = (*env)->FindClass(env, "java/lang/Double");
    g_double_cls = dc ? (jclass)(*env)->NewGlobalRef(env, dc) : NULL;
    if (dc) { g_mid_doubleValueOf = (*env)->GetStaticMethodID(env, dc, "valueOf", "(D)Ljava/lang/Double;"); }
    if (dc) { g_mid_doubleValue   = (*env)->GetMethodID(env, dc, "doubleValue", "()D"); }

    jclass bc = (*env)->FindClass(env, "java/lang/Boolean");
    g_boolean_cls = bc ? (jclass)(*env)->NewGlobalRef(env, bc) : NULL;
    if (bc) { g_mid_booleanValueOf = (*env)->GetStaticMethodID(env, bc, "valueOf", "(Z)Ljava/lang/Boolean;"); }
    if (bc) { g_mid_booleanValue   = (*env)->GetMethodID(env, bc, "booleanValue", "()Z"); }

    jclass cc = (*env)->FindClass(env, "java/lang/Character");
    g_char_cls = cc ? (jclass)(*env)->NewGlobalRef(env, cc) : NULL;
    if (cc) { g_mid_charValueOf = (*env)->GetStaticMethodID(env, cc, "valueOf", "(C)Ljava/lang/Character;"); }
    if (cc) { g_mid_charValue   = (*env)->GetMethodID(env, cc, "charValue", "()C"); }

    jclass sc = (*env)->FindClass(env, "java/lang/Short");
    g_short_cls = sc ? (jclass)(*env)->NewGlobalRef(env, sc) : NULL;
    if (sc) { g_mid_shortValueOf = (*env)->GetStaticMethodID(env, sc, "valueOf", "(S)Ljava/lang/Short;"); }
    if (sc) { g_mid_shortValue   = (*env)->GetMethodID(env, sc, "shortValue", "()S"); }

    jclass by = (*env)->FindClass(env, "java/lang/Byte");
    g_byte_cls = by ? (jclass)(*env)->NewGlobalRef(env, by) : NULL;
    if (by) { g_mid_byteValueOf = (*env)->GetStaticMethodID(env, by, "valueOf", "(B)Ljava/lang/Byte;"); }
    if (by) { g_mid_byteValue   = (*env)->GetMethodID(env, by, "byteValue", "()B"); }

    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    g_indy_inited = 1;
}
/* ===== Per-handler helpers: KJV4 absolute/sequential reads ===== */
#define FETCH(ctx)       kbox_v4_fetch(&(ctx)->v4, &(ctx)->pc)
#define FETCH_S16(ctx)   kbox_v4_fetch_s16(&(ctx)->v4, &(ctx)->pc)
#define KBOX_V4_FETCH_I32_AT(ctx, p) kbox_v4_fetch_i32_at(&(ctx)->v4, (p))

/* ===== Debug output (compiled out unless -DKBOX_VMP_DEBUG) =====
 * The interpreter must NEVER emit trace output or short-circuit execution in
 * production. All trace/printf calls are gated behind this macro so a
 * release build compiles them away entirely. */
#ifdef KBOX_VMP_DEBUG
  #define KBOX_DBG(...) fprintf(stderr, __VA_ARGS__)
#else
  #define KBOX_DBG(...) ((void)0)
#endif

/* ===== Opcode handler implementations ===== */

#define KBOX_FAIL(ctx) do { (ctx)->failed = 1; (ctx)->returned = 1; } while (0)
KBOX_INLINE int kbox_push(kbox_ctx_t* ctx, kbox_slot_t v) {
    if (ctx->sp < 0 || ctx->sp >= KBOX_MAX_SLOTS) { ctx->failed = 1; return 0; }
    ctx->stack[ctx->sp++] = v; return 1;
}
KBOX_INLINE int kbox_pop(kbox_ctx_t* ctx, kbox_slot_t* out) {
    if (ctx->sp <= 0 || ctx->sp > KBOX_MAX_SLOTS) { ctx->failed = 1; return 0; }
    *out = ctx->stack[--ctx->sp]; return 1;
}
KBOX_INLINE int kbox_local_ok(kbox_ctx_t* ctx, int idx) {
    if (idx < 0 || idx >= ctx->max_locals || idx >= KBOX_MAX_SLOTS) { ctx->failed = 1; return 0; }
    return 1;
}
#define HANDLER(name) static void fn_##name(kbox_ctx_t* ctx)

HANDLER(NOP) { (void)ctx; /* nothing */ }

HANDLER(ACONST_NULL) { ctx->stack[ctx->sp].ptr = NULL; ctx->sp++; }

HANDLER(ICONST_M1) { ctx->stack[ctx->sp].i = -1; ctx->sp++; }
HANDLER(ICONST_0)  { ctx->stack[ctx->sp].i = 0; ctx->sp++; }
HANDLER(ICONST_1)  { ctx->stack[ctx->sp].i = 1; ctx->sp++; }
HANDLER(ICONST_2)  { ctx->stack[ctx->sp].i = 2; ctx->sp++; }
HANDLER(ICONST_3)  { ctx->stack[ctx->sp].i = 3; ctx->sp++; }
HANDLER(ICONST_4)  { ctx->stack[ctx->sp].i = 4; ctx->sp++; }
HANDLER(ICONST_5)  { ctx->stack[ctx->sp].i = 5; ctx->sp++; }
HANDLER(LCONST_0)  { ctx->stack[ctx->sp].l = 0; ctx->sp++; }
HANDLER(LCONST_1)  { ctx->stack[ctx->sp].l = 1; ctx->sp++; }
HANDLER(FCONST_0)  { ctx->stack[ctx->sp].f = 0.0f; ctx->sp++; }
HANDLER(FCONST_1)  { ctx->stack[ctx->sp].f = 1.0f; ctx->sp++; }
HANDLER(FCONST_2)  { ctx->stack[ctx->sp].f = 2.0f; ctx->sp++; }
HANDLER(DCONST_0)  { ctx->stack[ctx->sp].d = 0.0; ctx->sp++; }
HANDLER(DCONST_1)  { ctx->stack[ctx->sp].d = 1.0; ctx->sp++; }

HANDLER(BIPUSH) {
    int8_t v = (int8_t)FETCH(ctx);
    ctx->stack[ctx->sp].i = (jint)v; ctx->sp++;
}
HANDLER(SIPUSH) {
    int16_t v = FETCH_S16(ctx);
    ctx->stack[ctx->sp].i = (jint)v; ctx->sp++;
}

/* Tagged sequential-CP encoding for LDC/LDC2_W operands (16-bit raw):
 *   bit15 0x8000 -> int constant    (cp_int)
 *   bit14 0x4000 -> long constant   (cp_long)
 *   bit13 0x2000 -> double constant (cp_double)
 *   bit12 0x1000 -> float constant  (cp_float)
 *   bit11 0x0800 -> class constant  (cp_cls)
 *   else         -> string constant (cp_str)
 * The tags occupy bits 11..15; the low 11 bits hold the sequential index. */
#define K_LDC_TAG_INT    0x8000u
#define K_LDC_TAG_LONG   0x4000u
#define K_LDC_TAG_DOUBLE 0x2000u
#define K_LDC_TAG_FLOAT  0x1000u
#define K_LDC_TAG_CLASS  0x0800u
#define K_LDC_TAG_MASK   0xF800u
#define K_LDC_IDX_MASK   0x07FFu

/* Throw NoClassDefFoundError for a class literal that could not be resolved at
 * method-entry pre-resolution time (absent on this runtime, e.g. client-only
 * classes on a dedicated server). Only reached when the instruction actually
 * executes — matching JVM lazy resolution. */
static int kbox_throw_ncdfe(kbox_ctx_t* ctx, const char* name) {
    JNIEnv* env = ctx->env;
    jclass ce = (*env)->FindClass(env, "java/lang/NoClassDefFoundError");
    if (!ce) { (*env)->ExceptionClear(env); return 0; }
    (*env)->ThrowNew(env, ce, name ? name : "KBox");
    return 1;
}

HANDLER(LDC) {
    uint16_t raw = (uint16_t)FETCH_S16(ctx);
    int ii = (int)(raw & K_LDC_IDX_MASK);
    switch (raw & K_LDC_TAG_MASK) {
    case K_LDC_TAG_INT:
        ctx->stack[ctx->sp].i = (ii < ctx->cp_int_n) ? ctx->cp_int[ii] : 0;
        break;
    case K_LDC_TAG_LONG:
        ctx->stack[ctx->sp].l = (ii < ctx->cp_long_n) ? ctx->cp_long[ii] : 0;
        break;
    case K_LDC_TAG_DOUBLE:
        ctx->stack[ctx->sp].d = (ii < ctx->cp_double_n) ? ctx->cp_double[ii] : 0.0;
        break;
    case K_LDC_TAG_FLOAT:
        ctx->stack[ctx->sp].f = (ii < ctx->cp_float_n) ? ctx->cp_float[ii] : 0.0f;
        break;
    case K_LDC_TAG_CLASS: {
        /* jclass IS the java.lang.Class object: push it as a reference.
         * If the class was absent during pre-resolution (cleared to NULL), this
         * instruction is the first real use — resolve lazily and, if it is still
         * unavailable, throw NoClassDefFoundError exactly like the JVM would. */
        jclass c = (ii < ctx->cp_cls_n) ? ctx->cp_cls[ii] : NULL;
        if (!c && ii < ctx->cp_cls_names_n && ctx->cp_cls_names[ii]) {
            const char* nm = ctx->cp_cls_names[ii];
            c = (*ctx->env)->FindClass(ctx->env, nm);
            if (!c) {
                (*ctx->env)->ExceptionClear(ctx->env);
                kbox_throw_ncdfe(ctx, nm);
                return;
            }
            ctx->cp_cls[ii] = (jclass)(*ctx->env)->NewGlobalRef(ctx->env, c);
        }
        ctx->stack[ctx->sp].ptr = (jobject)c;
        break;
    }
    default: {
        jstring s = NULL;
        if (ii < ctx->cp_str_n && ctx->cp_str[ii]) {
            s = (*ctx->env)->NewStringUTF(ctx->env, ctx->cp_str[ii]);
        }
        ctx->stack[ctx->sp].ptr = s;
        break;
    }
    }
    ctx->sp++;
}
HANDLER(LDC2_W) {
    /* The JVM reserves LDC2_W for category-2 constants (long/double). In our
     * tagged layout they reuse the same sequential CP spaces, so this handler
     * only needs the LONG/DOUBLE tags. */
    uint16_t raw = (uint16_t)FETCH_S16(ctx);
    int ii = (int)(raw & K_LDC_IDX_MASK);
    switch (raw & K_LDC_TAG_MASK) {
    case K_LDC_TAG_LONG:
        ctx->stack[ctx->sp].l = (ii < ctx->cp_long_n) ? ctx->cp_long[ii] : 0;
        break;
    case K_LDC_TAG_DOUBLE:
        ctx->stack[ctx->sp].d = (ii < ctx->cp_double_n) ? ctx->cp_double[ii] : 0.0;
        break;
    default: /* malformed operand: push a safe zero rather than corrupt the frame */
        ctx->stack[ctx->sp].l = 0;
        break;
    }
    ctx->sp++;
}
static void kbox_throw_monitor_null(kbox_ctx_t* ctx) {
    JNIEnv* env = ctx->env;
    jclass type = (*env)->FindClass(env, "java/lang/NullPointerException");
    if (type != NULL) {
        (*env)->ThrowNew(env, type, "null monitor");
        (*env)->DeleteLocalRef(env, type);
    }
    /* Preserve a lookup/allocation exception too; the main loop dispatches it. */
}
HANDLER(MONITORENTER) {
    jobject o = (jobject)ctx->stack[--ctx->sp].ptr;
    if (o == NULL) { kbox_throw_monitor_null(ctx); return; }
    (*ctx->env)->MonitorEnter(ctx->env, o);
}
HANDLER(MONITOREXIT) {
    jobject o = (jobject)ctx->stack[--ctx->sp].ptr;
    if (o == NULL) { kbox_throw_monitor_null(ctx); return; }
    (*ctx->env)->MonitorExit(ctx->env, o);
    /* Never clear IllegalMonitorStateException: catch/unwind belongs to the loop. */
}

/* WIDE (0xC4): prefix that widens the index operand of the following
 * instruction. Only the load/store/iinc forms are legal in v52+ class files
 * (jsr/ret were removed from the language model in Java 7); the serializer
 * emits this form when a local index exceeds 255. The modified opcode and its
 * 2-byte index (plus 2-byte signed constant for IINC) follow in the stream.
 * We parse them directly — the index is defensively clamped so a tampered or
 * mis-generated operand can never overrun the fixed-size locals[] array. */
HANDLER(WIDE) {
    int op = FETCH(ctx);
    int idx = (int)FETCH_S16(ctx);
    if (!kbox_local_ok(ctx, idx)) return;
    switch (op) {
    case 0x15: { kbox_slot_t v; v.i = ctx->locals[idx].i; kbox_push(ctx, v); break; }
    case 0x16: { kbox_slot_t v; v.l = ctx->locals[idx].l; kbox_push(ctx, v); break; }
    case 0x17: { kbox_slot_t v; v.f = ctx->locals[idx].f; kbox_push(ctx, v); break; }
    case 0x18: { kbox_slot_t v; v.d = ctx->locals[idx].d; kbox_push(ctx, v); break; }
    case 0x19: { kbox_slot_t v; v.ptr = ctx->locals[idx].ptr; kbox_push(ctx, v); break; }
    case 0x36: { kbox_slot_t v; if (!kbox_pop(ctx,&v)) return; ctx->locals[idx].i = v.i; break; }
    case 0x37: { kbox_slot_t v; if (!kbox_pop(ctx,&v)) return; ctx->locals[idx].l = v.l; break; }
    case 0x38: { kbox_slot_t v; if (!kbox_pop(ctx,&v)) return; ctx->locals[idx].f = v.f; break; }
    case 0x39: { kbox_slot_t v; if (!kbox_pop(ctx,&v)) return; ctx->locals[idx].d = v.d; break; }
    case 0x3A: { kbox_slot_t v; if (!kbox_pop(ctx,&v)) return; ctx->locals[idx].ptr = v.ptr; break; }
    case 0x84: { int16_t incr = FETCH_S16(ctx); ctx->locals[idx].i = kbox_iadd(ctx->locals[idx].i, incr); break; }
    default: KBOX_FAIL(ctx); break;
    }
}

/* ---- Loads ---- */
#define LOAD_H(type, field) \
    HANDLER(type##LOAD) { int idx = FETCH(ctx); if (!kbox_local_ok(ctx,idx)) return; \
        kbox_slot_t v; v.field = ctx->locals[idx].field; kbox_push(ctx,v); }
LOAD_H(I, i) LOAD_H(L, j) LOAD_H(F, f) LOAD_H(D, d)
LOAD_H(A, ptr)

#define LOAD_N(type, field, n) \
    HANDLER(type##LOAD_##n) { if (!kbox_local_ok(ctx,n)) return; \
        kbox_slot_t v; v.field = ctx->locals[n].field; kbox_push(ctx,v); }

LOAD_N(I,i,0) LOAD_N(I,i,1) LOAD_N(I,i,2) LOAD_N(I,i,3)
LOAD_N(L,j,0) LOAD_N(L,j,1) LOAD_N(L,j,2) LOAD_N(L,j,3)
LOAD_N(F,f,0) LOAD_N(F,f,1) LOAD_N(F,f,2) LOAD_N(F,f,3)
LOAD_N(D,d,0) LOAD_N(D,d,1) LOAD_N(D,d,2) LOAD_N(D,d,3)
LOAD_N(A,ptr,0) LOAD_N(A,ptr,1) LOAD_N(A,ptr,2) LOAD_N(A,ptr,3)

/* ---- Stores ---- */
#define STORE_H(type, field) \
    HANDLER(type##STORE) { int idx = FETCH(ctx); if (!kbox_local_ok(ctx,idx)) return; \
        kbox_slot_t v; if (!kbox_pop(ctx,&v)) return; ctx->locals[idx].field = v.field; }
STORE_H(I,i) STORE_H(L,j) STORE_H(F,f) STORE_H(D,d)
STORE_H(A,ptr)

#define STORE_N(type, field, n) \
    HANDLER(type##STORE_##n) { kbox_slot_t v; if (!kbox_pop(ctx,&v)) return; \
        if (!kbox_local_ok(ctx,n)) return; ctx->locals[n].field = v.field; }

STORE_N(I,i,0) STORE_N(I,i,1) STORE_N(I,i,2) STORE_N(I,i,3)
STORE_N(L,j,0) STORE_N(L,j,1) STORE_N(L,j,2) STORE_N(L,j,3)
STORE_N(F,f,0) STORE_N(F,f,1) STORE_N(F,f,2) STORE_N(F,f,3)
STORE_N(D,d,0) STORE_N(D,d,1) STORE_N(D,d,2) STORE_N(D,d,3)
STORE_N(A,ptr,0) STORE_N(A,ptr,1) STORE_N(A,ptr,2) STORE_N(A,ptr,3)

/* ---- Stack manipulation ---- */
HANDLER(POP)      { if (ctx->sp < 1) { KBOX_FAIL(ctx); return; } ctx->sp--; }
HANDLER(POP2)     { if (ctx->sp < 2) { KBOX_FAIL(ctx); return; } ctx->sp -= 2; }
HANDLER(DUP)      { if (ctx->sp < 1) { KBOX_FAIL(ctx); return; } if (!kbox_push(ctx,ctx->stack[ctx->sp-1])) return; }
HANDLER(DUP_X1)   {
    if (ctx->sp < 2 || ctx->sp + 1 > ctx->max_stack || ctx->sp + 1 > KBOX_MAX_SLOTS) { KBOX_FAIL(ctx); return; }
    kbox_slot_t v1 = ctx->stack[ctx->sp-1], v2 = ctx->stack[ctx->sp-2];
    ctx->stack[ctx->sp-2] = v1; ctx->stack[ctx->sp-1] = v2;
    ctx->stack[ctx->sp] = v1; ctx->sp++;
}
HANDLER(DUP2)     { if (ctx->sp < 2 || ctx->sp + 2 > ctx->max_stack) { KBOX_FAIL(ctx); return; } kbox_slot_t a=ctx->stack[ctx->sp-2],b=ctx->stack[ctx->sp-1]; ctx->stack[ctx->sp]=a; ctx->stack[ctx->sp+1]=b; ctx->sp+=2; }
HANDLER(SWAP)     { if (ctx->sp < 2) { KBOX_FAIL(ctx); return; } kbox_slot_t t=ctx->stack[ctx->sp-1];ctx->stack[ctx->sp-1]=ctx->stack[ctx->sp-2];ctx->stack[ctx->sp-2]=t; }

/* ---- Integer arithmetic ---- */
HANDLER(IADD) { if (ctx->sp < 2) { KBOX_FAIL(ctx); return; } ctx->sp--; ctx->stack[ctx->sp-1].i = kbox_iadd(ctx->stack[ctx->sp-1].i, ctx->stack[ctx->sp].i); }
HANDLER(ISUB) { if (ctx->sp < 2) { KBOX_FAIL(ctx); return; } ctx->sp--; ctx->stack[ctx->sp-1].i = kbox_i32((uint32_t)ctx->stack[ctx->sp-1].i - (uint32_t)ctx->stack[ctx->sp].i); }
HANDLER(IMUL) { if (ctx->sp < 2) { KBOX_FAIL(ctx); return; } ctx->sp--; ctx->stack[ctx->sp-1].i = kbox_i32((uint32_t)ctx->stack[ctx->sp-1].i * (uint32_t)ctx->stack[ctx->sp].i); }
/* Division by zero must surface as a Java ArithmeticException (JVMS idiv/irem),
 * NOT trap in C: an unchecked `a / 0` raises #DE on x86 and kills the process
 * with EXCEPTION_INT_DIVIDE_BY_ZERO (observed on `safeDiv(1,0)` inside a
 * try/catch). INT_MIN / -1 likewise overflows in C (UB / #DE) while Java
 * defines the result as INT_MIN. Both cases are handled explicitly; the
 * pending exception is dispatched by the interpreter loop against the method's
 * own exception table.
 * NOTE: keep sp consistent (pop both operands) before any early return. */
static int kbox_throw_div0(kbox_ctx_t* ctx) {
    JNIEnv* env = ctx->env;
    jclass ae = (*env)->FindClass(env, "java/lang/ArithmeticException");
    if (ae != NULL) {
        (*env)->ThrowNew(env, ae, "/ by zero");
        (*env)->DeleteLocalRef(env, ae);
    }
    return 0;
}

HANDLER(IDIV) {
    if (ctx->sp < 2) { KBOX_FAIL(ctx); return; }
    jint b = ctx->stack[ctx->sp-1].i, a = ctx->stack[ctx->sp-2].i;
    ctx->sp -= 2;
    if (b == 0) { kbox_throw_div0(ctx); return; }
    if (b == -1 && a == INT_MIN) { ctx->stack[ctx->sp++].i = INT_MIN; return; }
    ctx->stack[ctx->sp++].i = a / b;
}
HANDLER(IREM) {
    if (ctx->sp < 2) { KBOX_FAIL(ctx); return; }
    jint b = ctx->stack[ctx->sp-1].i, a = ctx->stack[ctx->sp-2].i;
    ctx->sp -= 2;
    if (b == 0) { kbox_throw_div0(ctx); return; }
    if (b == -1) { ctx->stack[ctx->sp++].i = 0; return; }
    ctx->stack[ctx->sp++].i = a % b;
}
HANDLER(INEG) { if (ctx->sp < 1) { KBOX_FAIL(ctx); return; } ctx->stack[ctx->sp-1].i = kbox_i32(0u - (uint32_t)ctx->stack[ctx->sp-1].i); }
HANDLER(ISHL) { ctx->sp--; ctx->stack[ctx->sp-1].i = kbox_i32((uint32_t)ctx->stack[ctx->sp-1].i << ((uint32_t)ctx->stack[ctx->sp].i & 31u)); }
HANDLER(ISHR) { ctx->sp--; ctx->stack[ctx->sp-1].i = kbox_ishr(ctx->stack[ctx->sp-1].i, ctx->stack[ctx->sp].i); }
HANDLER(IUSHR){ ctx->sp--; ctx->stack[ctx->sp-1].i = (jint)(((uint32_t)ctx->stack[ctx->sp-1].i) >> (ctx->stack[ctx->sp].i & 0x1F)); }
HANDLER(IAND) { ctx->sp--; ctx->stack[ctx->sp-1].i &= ctx->stack[ctx->sp].i; }
HANDLER(IOR)  { ctx->sp--; ctx->stack[ctx->sp-1].i |= ctx->stack[ctx->sp].i; }
HANDLER(IXOR) { ctx->sp--; ctx->stack[ctx->sp-1].i ^= ctx->stack[ctx->sp].i; }
HANDLER(IINC) { int idx = FETCH(ctx); if (!kbox_local_ok(ctx,idx)) return; int8_t incr = (int8_t)FETCH(ctx); ctx->locals[idx].i = kbox_iadd(ctx->locals[idx].i, incr); }

/* ---- Long arithmetic ---- */
HANDLER(LADD) { if (ctx->sp < 2) { KBOX_FAIL(ctx); return; } ctx->sp--; ctx->stack[ctx->sp-1].l = kbox_ladd(ctx->stack[ctx->sp-1].l, ctx->stack[ctx->sp].l); }
HANDLER(LSUB) { if (ctx->sp < 2) { KBOX_FAIL(ctx); return; } ctx->sp--; ctx->stack[ctx->sp-1].l = kbox_i64((uint64_t)ctx->stack[ctx->sp-1].l - (uint64_t)ctx->stack[ctx->sp].l); }
HANDLER(LMUL) { if (ctx->sp < 2) { KBOX_FAIL(ctx); return; } ctx->sp--; ctx->stack[ctx->sp-1].l = kbox_i64((uint64_t)ctx->stack[ctx->sp-1].l * (uint64_t)ctx->stack[ctx->sp].l); }
/* Long division: same #DE hazard as the int form (ldiv/lrem also throw
 * ArithmeticException in Java, and LONG_MIN / -1 overflows in C). */
HANDLER(LDIV) {
    if (ctx->sp < 2) { KBOX_FAIL(ctx); return; }
    jlong b = ctx->stack[ctx->sp-1].l, a = ctx->stack[ctx->sp-2].l;
    ctx->sp -= 2;
    if (b == 0) { kbox_throw_div0(ctx); return; }
    if (b == -1 && a == LLONG_MIN) { ctx->stack[ctx->sp++].l = LLONG_MIN; return; }
    ctx->stack[ctx->sp++].l = a / b;
}
HANDLER(LREM) {
    if (ctx->sp < 2) { KBOX_FAIL(ctx); return; }
    jlong b = ctx->stack[ctx->sp-1].l, a = ctx->stack[ctx->sp-2].l;
    ctx->sp -= 2;
    if (b == 0) { kbox_throw_div0(ctx); return; }
    if (b == -1) { ctx->stack[ctx->sp++].l = 0; return; }
    ctx->stack[ctx->sp++].l = a % b;
}
HANDLER(LNEG) { if (ctx->sp < 1) { KBOX_FAIL(ctx); return; } ctx->stack[ctx->sp-1].l = kbox_i64(UINT64_C(0) - (uint64_t)ctx->stack[ctx->sp-1].l); }
HANDLER(LAND) { ctx->sp--; ctx->stack[ctx->sp-1].l &= ctx->stack[ctx->sp].l; }
HANDLER(LOR)  { ctx->sp--; ctx->stack[ctx->sp-1].l |= ctx->stack[ctx->sp].l; }
HANDLER(LXOR) { ctx->sp--; ctx->stack[ctx->sp-1].l ^= ctx->stack[ctx->sp].l; }
HANDLER(LSHL) { ctx->sp--; ctx->stack[ctx->sp-1].l = kbox_i64((uint64_t)ctx->stack[ctx->sp-1].l << ((uint32_t)ctx->stack[ctx->sp].i & 63u)); }
HANDLER(LSHR) { ctx->sp--; ctx->stack[ctx->sp-1].l = kbox_lshr(ctx->stack[ctx->sp-1].l, ctx->stack[ctx->sp].i); }
HANDLER(LUSHR){ ctx->sp--; ctx->stack[ctx->sp-1].l = (jlong)(((uint64_t)ctx->stack[ctx->sp-1].l) >> (ctx->stack[ctx->sp].i & 0x3F)); }

/* ---- Float ---- */
HANDLER(FADD) { ctx->sp--; ctx->stack[ctx->sp-1].f += ctx->stack[ctx->sp].f; }
HANDLER(FSUB) { ctx->sp--; ctx->stack[ctx->sp-1].f -= ctx->stack[ctx->sp].f; }
HANDLER(FMUL) { ctx->sp--; ctx->stack[ctx->sp-1].f *= ctx->stack[ctx->sp].f; }
HANDLER(FDIV) { ctx->sp--; ctx->stack[ctx->sp-1].f /= ctx->stack[ctx->sp].f; }
HANDLER(FNEG) { if (ctx->sp < 1) { KBOX_FAIL(ctx); return; } ctx->stack[ctx->sp-1].f = -ctx->stack[ctx->sp-1].f; }
HANDLER(FREM) {
    if (ctx->sp < 2) { KBOX_FAIL(ctx); return; }
    /* JVM float remainder == IEEE fmod (sign follows the dividend). Truncating
     * via (jint)(a/b) is wrong for large exponents and overflows; use fmodf. */
    float a=ctx->stack[ctx->sp-2].f, b=ctx->stack[ctx->sp-1].f;
    ctx->stack[ctx->sp-2].f = fmodf(a, b); ctx->sp--;
}
HANDLER(FCMPL) {
    /* Pop 2, push 1: result replaces value1 at stack[sp] after sp-=2, then sp++.
     * NaN maps to -1 for FCMPL. (Writing to stack[sp-1] would clobber the slot
     * below the result.) */
    float a=ctx->stack[ctx->sp-2].f, b=ctx->stack[ctx->sp-1].f; ctx->sp-=2;
    if (isnan(a) || isnan(b))      ctx->stack[ctx->sp].i = -1;
    else if (a < b)                ctx->stack[ctx->sp].i = -1;
    else if (a > b)                ctx->stack[ctx->sp].i = 1;
    else                           ctx->stack[ctx->sp].i = 0;
    ctx->sp++;
}
HANDLER(FCMPG) {
    float a=ctx->stack[ctx->sp-2].f, b=ctx->stack[ctx->sp-1].f; ctx->sp-=2;
    if (isnan(a) || isnan(b))      ctx->stack[ctx->sp].i = 1;
    else if (a < b)                ctx->stack[ctx->sp].i = -1;
    else if (a > b)                ctx->stack[ctx->sp].i = 1;
    else                           ctx->stack[ctx->sp].i = 0;
    ctx->sp++;
}

/* ---- Double ---- */
HANDLER(DADD) { ctx->sp--; ctx->stack[ctx->sp-1].d += ctx->stack[ctx->sp].d; }
HANDLER(DSUB) { ctx->sp--; ctx->stack[ctx->sp-1].d -= ctx->stack[ctx->sp].d; }
HANDLER(DMUL) { ctx->sp--; ctx->stack[ctx->sp-1].d *= ctx->stack[ctx->sp].d; }
HANDLER(DDIV) { ctx->sp--; ctx->stack[ctx->sp-1].d /= ctx->stack[ctx->sp].d; }
HANDLER(DNEG) { if (ctx->sp < 1) { KBOX_FAIL(ctx); return; } ctx->stack[ctx->sp-1].d = -ctx->stack[ctx->sp-1].d; }
HANDLER(DREM) {
    if (ctx->sp < 2) { KBOX_FAIL(ctx); return; }
    /* JVM double remainder == IEEE fmod (sign follows the dividend). The naive
     * truncation form a - (jlong)(a/b)*b overflows and is wrong for large
     * exponents (same defect FREM had); use fmod. */
    double a=ctx->stack[ctx->sp-2].d, b=ctx->stack[ctx->sp-1].d;
    ctx->stack[ctx->sp-2].d = fmod(a, b); ctx->sp--;
}
HANDLER(DCMPL) {
    double a=ctx->stack[ctx->sp-2].d, b=ctx->stack[ctx->sp-1].d; ctx->sp-=2;
    if (a>b) ctx->stack[ctx->sp].i=1;
    else if (a==b) ctx->stack[ctx->sp].i=0;
    else ctx->stack[ctx->sp].i=-1;
    if (a!=a||b!=b) { ctx->stack[ctx->sp].i=-1; }
    ctx->sp++;
}
HANDLER(DCMPG) {
    double a=ctx->stack[ctx->sp-2].d, b=ctx->stack[ctx->sp-1].d; ctx->sp-=2;
    if (a>b) ctx->stack[ctx->sp].i=1;
    else if (a==b) ctx->stack[ctx->sp].i=0;
    else ctx->stack[ctx->sp].i=-1;
    if (a!=a||b!=b) { ctx->stack[ctx->sp].i=1; }
    ctx->sp++;
}

/* ---- Type conversions ---- */
HANDLER(I2L) { ctx->stack[ctx->sp-1].l = (jlong)ctx->stack[ctx->sp-1].i; }
HANDLER(I2F) { ctx->stack[ctx->sp-1].f = (jfloat)ctx->stack[ctx->sp-1].i; }
HANDLER(I2D) { ctx->stack[ctx->sp-1].d = (jdouble)ctx->stack[ctx->sp-1].i; }
HANDLER(L2I) { ctx->stack[ctx->sp-1].i = (jint)ctx->stack[ctx->sp-1].l; }
HANDLER(L2F) { ctx->stack[ctx->sp-1].f = (jfloat)ctx->stack[ctx->sp-1].l; }
HANDLER(L2D) { ctx->stack[ctx->sp-1].d = (jdouble)ctx->stack[ctx->sp-1].l; }
HANDLER(F2I) { ctx->stack[ctx->sp-1].i = kbox_to_int(ctx->stack[ctx->sp-1].f); }
HANDLER(F2L) { ctx->stack[ctx->sp-1].l = kbox_to_long(ctx->stack[ctx->sp-1].f); }
HANDLER(F2D) { ctx->stack[ctx->sp-1].d = (jdouble)ctx->stack[ctx->sp-1].f; }
HANDLER(D2I) { ctx->stack[ctx->sp-1].i = kbox_to_int(ctx->stack[ctx->sp-1].d); }
HANDLER(D2L) { ctx->stack[ctx->sp-1].l = kbox_to_long(ctx->stack[ctx->sp-1].d); }
HANDLER(D2F) { ctx->stack[ctx->sp-1].f = (jfloat)ctx->stack[ctx->sp-1].d; }
HANDLER(I2B) { ctx->stack[ctx->sp-1].i = (jint)(int8_t)ctx->stack[ctx->sp-1].i; }
HANDLER(I2C) { ctx->stack[ctx->sp-1].i = (jint)(uint16_t)ctx->stack[ctx->sp-1].i; }
HANDLER(I2S) { ctx->stack[ctx->sp-1].i = (jint)(int16_t)ctx->stack[ctx->sp-1].i; }
HANDLER(LCMP) {
    jlong al=ctx->stack[ctx->sp-2].l, bl=ctx->stack[ctx->sp-1].l; ctx->sp-=2;
    ctx->stack[ctx->sp].i = (al>bl) ? 1 : (al==bl ? 0 : -1); ctx->sp++;
}

/* ---- Returns ---- */
HANDLER(IRETURN) { ctx->sp--; ctx->retval.i = ctx->stack[ctx->sp].i; ctx->returned = 1; }
HANDLER(LRETURN) { ctx->retval.l = ctx->stack[ctx->sp-1].l; ctx->returned = 1; }
HANDLER(FRETURN) { ctx->sp--; ctx->retval.f = ctx->stack[ctx->sp].f; ctx->returned = 1; }
HANDLER(DRETURN) { ctx->retval.d = ctx->stack[ctx->sp-1].d; ctx->returned = 1; }
HANDLER(ARETURN) { ctx->sp--; ctx->retval.ptr = ctx->stack[ctx->sp].ptr; ctx->returned = 1; }
HANDLER(RETURN)  { ctx->retval.i = 0; ctx->returned = 1; }

/* ---- Field access ---- */
/* Field type code (I/J/F/D/L) for JNI Get/Set*Field dispatch; defaults to object. */
static char field_kind(const kbox_ctx_t* ctx, int16_t idx) {
    if (idx < 0 || idx >= ctx->cp_fld_rt_n) return 'L';
    return ctx->cp_fld_rt[idx];
}
HANDLER(GETSTATIC) {
    int16_t idx = FETCH_S16(ctx);
    char k = field_kind(ctx, idx);
    /* Static fields must be read against their OWNING class, NOT the method's
     * own class (cp_cls[0]). cp_fld_cls is the per-field owner (a global ref). */
    jclass cls = (idx >= 0 && idx < ctx->cp_fld_cls_n && ctx->cp_fld_cls[idx])
                 ? ctx->cp_fld_cls[idx]
                 : ((ctx->cp_cls_n > 0) ? ctx->cp_cls[0] : NULL);
    if (idx < ctx->cp_fld_n && cls) {
        switch (k) {
        case 'J': ctx->stack[ctx->sp].l = (*ctx->env)->GetStaticLongField(ctx->env, cls, ctx->cp_fld[idx]); break;
        case 'F': ctx->stack[ctx->sp].f = (*ctx->env)->GetStaticFloatField(ctx->env, cls, ctx->cp_fld[idx]); break;
        case 'D': ctx->stack[ctx->sp].d = (*ctx->env)->GetStaticDoubleField(ctx->env, cls, ctx->cp_fld[idx]); break;
        case 'I': ctx->stack[ctx->sp].i = (*ctx->env)->GetStaticIntField(ctx->env, cls, ctx->cp_fld[idx]); break;
        default:  ctx->stack[ctx->sp].ptr = (*ctx->env)->GetStaticObjectField(ctx->env, cls, ctx->cp_fld[idx]); break;
        }
    } else ctx->stack[ctx->sp].ptr = NULL;
    ctx->sp++;
}
HANDLER(PUTSTATIC) {
    int16_t idx = FETCH_S16(ctx);
    char k = field_kind(ctx, idx);
    ctx->sp--;
    jclass cls = (idx >= 0 && idx < ctx->cp_fld_cls_n && ctx->cp_fld_cls[idx])
                 ? ctx->cp_fld_cls[idx]
                 : ((ctx->cp_cls_n > 0) ? ctx->cp_cls[0] : NULL);
    if (idx < ctx->cp_fld_n && cls) {
        switch (k) {
        case 'J': (*ctx->env)->SetStaticLongField(ctx->env, cls, ctx->cp_fld[idx], ctx->stack[ctx->sp].l); break;
        case 'F': (*ctx->env)->SetStaticFloatField(ctx->env, cls, ctx->cp_fld[idx], ctx->stack[ctx->sp].f); break;
        case 'D': (*ctx->env)->SetStaticDoubleField(ctx->env, cls, ctx->cp_fld[idx], ctx->stack[ctx->sp].d); break;
        case 'I': (*ctx->env)->SetStaticIntField(ctx->env, cls, ctx->cp_fld[idx], ctx->stack[ctx->sp].i); break;
        default:  (*ctx->env)->SetStaticObjectField(ctx->env, cls, ctx->cp_fld[idx], ctx->stack[ctx->sp].ptr); break;
        }
    }
}
HANDLER(GETFIELD) {
    int16_t idx = FETCH_S16(ctx);
    char k = field_kind(ctx, idx);
    ctx->sp--;
    jobject obj = (jobject)ctx->stack[ctx->sp].ptr;
    if (idx < ctx->cp_fld_n) {
        switch (k) {
        case 'J': ctx->stack[ctx->sp].l = (*ctx->env)->GetLongField(ctx->env, obj, ctx->cp_fld[idx]); break;
        case 'F': ctx->stack[ctx->sp].f = (*ctx->env)->GetFloatField(ctx->env, obj, ctx->cp_fld[idx]); break;
        case 'D': ctx->stack[ctx->sp].d = (*ctx->env)->GetDoubleField(ctx->env, obj, ctx->cp_fld[idx]); break;
        case 'I': ctx->stack[ctx->sp].i = (*ctx->env)->GetIntField(ctx->env, obj, ctx->cp_fld[idx]); break;
        default:  ctx->stack[ctx->sp].ptr = (*ctx->env)->GetObjectField(ctx->env, obj, ctx->cp_fld[idx]); break;
        }
    } else ctx->stack[ctx->sp].ptr = NULL;
    ctx->sp++;
}
HANDLER(PUTFIELD) {
    int16_t idx = FETCH_S16(ctx);
    char k = field_kind(ctx, idx);
    ctx->sp--;                                  /* sp -> value */
    jobject obj = (jobject)ctx->stack[ctx->sp - 1].ptr;
    if (idx < ctx->cp_fld_n) {
        switch (k) {
        case 'J': (*ctx->env)->SetLongField(ctx->env, obj, ctx->cp_fld[idx], ctx->stack[ctx->sp].l); break;
        case 'F': (*ctx->env)->SetFloatField(ctx->env, obj, ctx->cp_fld[idx], ctx->stack[ctx->sp].f); break;
        case 'D': (*ctx->env)->SetDoubleField(ctx->env, obj, ctx->cp_fld[idx], ctx->stack[ctx->sp].d); break;
        case 'I': (*ctx->env)->SetIntField(ctx->env, obj, ctx->cp_fld[idx], ctx->stack[ctx->sp].i); break;
        default:  (*ctx->env)->SetObjectField(ctx->env, obj, ctx->cp_fld[idx], ctx->stack[ctx->sp].ptr); break;
        }
    }
    ctx->sp--;                                  /* pop object */
}

/* ---- Method invocations ---- */
HANDLER(INVOKESTATIC) {
    int16_t idx = FETCH_S16(ctx);
    if (idx < 0 || idx >= ctx->cp_mid_n || idx >= ctx->cp_mid_ac_n ||
        idx >= ctx->cp_mid_argt_n || idx >= ctx->cp_mid_cls_n) { KBOX_FAIL(ctx); return; }
    int ac = ctx->cp_mid_ac[idx];
    char rt = (idx < ctx->cp_mid_rt_n) ? ctx->cp_mid_rt[idx] : 'V';
    jclass cls = ctx->cp_mid_cls[idx];
    jmethodID mid = ctx->cp_mid[idx];
    if (!mid || !cls) { KBOX_FAIL(ctx); return; }
    jvalue* jargs = (jvalue*)calloc((size_t)KBOX_MAX_ARGS, sizeof(jvalue));
    if (!jargs) { KBOX_FAIL(ctx); return; }
    int base = ctx->sp - ac;
    if (!kbox_collect_args_typed(ctx, base, ac, ctx->cp_mid_argt[idx], jargs)) { free(jargs); return; }
    ctx->sp = base;
    switch (rt) {
    case 'V': (*ctx->env)->CallStaticVoidMethodA(ctx->env, cls, mid, jargs); break;
    case 'I': case 'Z': case 'B': case 'C': case 'S': {
        kbox_slot_t v; v.i = (*ctx->env)->CallStaticIntMethodA(ctx->env, cls, mid, jargs);
        if (!kbox_push(ctx, v)) { free(jargs); return; } break; }
    case 'J': { kbox_slot_t v; v.l = (*ctx->env)->CallStaticLongMethodA(ctx->env, cls, mid, jargs);
        if (!kbox_push(ctx, v)) { free(jargs); return; } break; }
    case 'F': { kbox_slot_t v; v.f = (*ctx->env)->CallStaticFloatMethodA(ctx->env, cls, mid, jargs);
        if (!kbox_push(ctx, v)) { free(jargs); return; } break; }
    case 'D': { kbox_slot_t v; v.d = (*ctx->env)->CallStaticDoubleMethodA(ctx->env, cls, mid, jargs);
        if (!kbox_push(ctx, v)) { free(jargs); return; } break; }
    default: { kbox_slot_t v; v.ptr = (*ctx->env)->CallStaticObjectMethodA(ctx->env, cls, mid, jargs);
        if (!kbox_push(ctx, v)) { free(jargs); return; } break; }
    }
    free(jargs);
}

HANDLER(INVOKEVIRTUAL_M) { /* INVOKEVIRTUAL / INVOKEINTERFACE */
    int16_t idx = FETCH_S16(ctx);
    if (idx < 0 || idx >= ctx->cp_mid_n || idx >= ctx->cp_mid_ac_n || idx >= ctx->cp_mid_argt_n) {
        KBOX_FAIL(ctx); return;
    }
    int ac = ctx->cp_mid_ac[idx];
    char rt = (idx < ctx->cp_mid_rt_n) ? ctx->cp_mid_rt[idx] : 'V';
    jmethodID mid = ctx->cp_mid[idx];
    if (!mid) { KBOX_FAIL(ctx); return; }
    jvalue* jargs = (jvalue*)calloc((size_t)KBOX_MAX_ARGS, sizeof(jvalue));
    if (!jargs) { KBOX_FAIL(ctx); return; }
    int base = ctx->sp - ac - 1;
    if (base < 0 || base >= KBOX_MAX_SLOTS) { free(jargs); KBOX_FAIL(ctx); return; }
    if (!kbox_collect_args_typed(ctx, base + 1, ac, ctx->cp_mid_argt[idx], jargs)) { free(jargs); return; }
    jobject obj = (jobject)ctx->stack[base].ptr; ctx->sp = base;
    switch (rt) {
    case 'V': (*ctx->env)->CallVoidMethodA(ctx->env, obj, mid, jargs); break;
    case 'I': case 'Z': case 'B': case 'C': case 'S': { kbox_slot_t v;
        v.i = (*ctx->env)->CallIntMethodA(ctx->env, obj, mid, jargs);
        if (!kbox_push(ctx, v)) { free(jargs); return; } break; }
    case 'J': { kbox_slot_t v; v.l = (*ctx->env)->CallLongMethodA(ctx->env, obj, mid, jargs);
        if (!kbox_push(ctx, v)) { free(jargs); return; } break; }
    case 'F': { kbox_slot_t v; v.f = (*ctx->env)->CallFloatMethodA(ctx->env, obj, mid, jargs);
        if (!kbox_push(ctx, v)) { free(jargs); return; } break; }
    case 'D': { kbox_slot_t v; v.d = (*ctx->env)->CallDoubleMethodA(ctx->env, obj, mid, jargs);
        if (!kbox_push(ctx, v)) { free(jargs); return; } break; }
    default: { kbox_slot_t v; v.ptr = (*ctx->env)->CallObjectMethodA(ctx->env, obj, mid, jargs);
        if (!kbox_push(ctx, v)) { free(jargs); return; } break; }
    }
    free(jargs);
}

HANDLER(INVOKESPECIAL) {
    int16_t idx = FETCH_S16(ctx);
    if (idx < 0 || idx >= ctx->cp_mid_n || idx >= ctx->cp_mid_ac_n || idx >= ctx->cp_mid_argt_n) {
        KBOX_FAIL(ctx); return;
    }
    int ac = ctx->cp_mid_ac[idx];
    char rt = (idx < ctx->cp_mid_rt_n) ? ctx->cp_mid_rt[idx] : 'V';
    jmethodID mid = ctx->cp_mid[idx];
    if (!mid) { KBOX_FAIL(ctx); return; }
    jvalue* jargs = (jvalue*)calloc((size_t)KBOX_MAX_ARGS, sizeof(jvalue));
    if (!jargs) { KBOX_FAIL(ctx); return; }
    int base = ctx->sp - ac - 1;
    if (base < 0 || base >= KBOX_MAX_SLOTS) { free(jargs); KBOX_FAIL(ctx); return; }
    if (!kbox_collect_args_typed(ctx, base + 1, ac, ctx->cp_mid_argt[idx], jargs)) { free(jargs); return; }
    jobject obj = (jobject)ctx->stack[base].ptr; ctx->sp = base;
    jclass cls = (idx < ctx->cp_mid_cls_n) ? ctx->cp_mid_cls[idx] : NULL;
    if (cls == NULL) { free(jargs); KBOX_FAIL(ctx); return; }
    switch (rt) {
    case 'V': (*ctx->env)->CallNonvirtualVoidMethodA(ctx->env, obj, cls, mid, jargs); break;
    case 'I': case 'Z': case 'B': case 'C': case 'S': { kbox_slot_t v;
        v.i = (*ctx->env)->CallNonvirtualIntMethodA(ctx->env, obj, cls, mid, jargs);
        if (!kbox_push(ctx, v)) { free(jargs); return; } break; }
    case 'J': { kbox_slot_t v; v.l = (*ctx->env)->CallNonvirtualLongMethodA(ctx->env, obj, cls, mid, jargs);
        if (!kbox_push(ctx, v)) { free(jargs); return; } break; }
    case 'F': { kbox_slot_t v; v.f = (*ctx->env)->CallNonvirtualFloatMethodA(ctx->env, obj, cls, mid, jargs);
        if (!kbox_push(ctx, v)) { free(jargs); return; } break; }
    case 'D': { kbox_slot_t v; v.d = (*ctx->env)->CallNonvirtualDoubleMethodA(ctx->env, obj, cls, mid, jargs);
        if (!kbox_push(ctx, v)) { free(jargs); return; } break; }
    default: { kbox_slot_t v; v.ptr = (*ctx->env)->CallNonvirtualObjectMethodA(ctx->env, obj, cls, mid, jargs);
        if (!kbox_push(ctx, v)) { free(jargs); return; } break; }
    }
    free(jargs);
}

/* ---- Object creation ---- */
HANDLER(NEW) {
    int16_t idx = FETCH_S16(ctx);
    jclass cls = (idx < ctx->cp_cls_n) ? ctx->cp_cls[idx] : NULL;
    if (cls) {
        /* AllocObject without running any constructor: the matching
           INVOKESPECIAL <init> later initializes it with its real args.
           (NewObject with a hardcoded "()V" ctor breaks parameterized
           constructors such as Circle(Double).) */
        jobject obj = (*ctx->env)->AllocObject(ctx->env, cls);
        ctx->stack[ctx->sp].ptr = obj;
    } else ctx->stack[ctx->sp].ptr = NULL;
    ctx->sp++;
}

/* ---- Arrays ---- */
HANDLER(NEWARRAY) {
    int at = FETCH(ctx); int count = ctx->stack[--ctx->sp].i; jobject arr = NULL;
    switch (at) {
    case 4: arr=(*ctx->env)->NewBooleanArray(ctx->env,count); break;
    case 5: arr=(*ctx->env)->NewCharArray(ctx->env,count); break;
    case 6: arr=(*ctx->env)->NewFloatArray(ctx->env,count); break;
    case 7: arr=(*ctx->env)->NewDoubleArray(ctx->env,count); break;
    case 8: arr=(*ctx->env)->NewByteArray(ctx->env,count); break;
    case 9: arr=(*ctx->env)->NewShortArray(ctx->env,count); break;
    case 10: arr=(*ctx->env)->NewIntArray(ctx->env,count); break;
    case 11: arr=(*ctx->env)->NewLongArray(ctx->env,count); break;
    }
    ctx->stack[ctx->sp].ptr = arr; ctx->sp++;
}
HANDLER(ANEWARRAY) {
    int16_t idx = FETCH_S16(ctx); int count = ctx->stack[--ctx->sp].i;
    jclass cls = (idx < ctx->cp_cls_n) ? ctx->cp_cls[idx] : NULL;
    jobject arr = (*ctx->env)->NewObjectArray(ctx->env, count, cls, NULL);
    ctx->stack[ctx->sp].ptr = arr; ctx->sp++;
}

/* ---- Multi-dimensional arrays (MULTIANEWARRAY) ---- */
/* Build a single-dimension array whose element type is `elem` (desc[1..] of a
 * "[..." array descriptor), e.g. 'I'->int[], "Ljava/lang/String;"->String[]. */
static jobject kbox_new_single_dim(JNIEnv* env, const char* elem, int n) {
    if (!elem || elem[0]=='\0') return NULL;
    switch (elem[0]) {
    case 'I': return (*env)->NewIntArray(env,n);
    case 'J': return (*env)->NewLongArray(env,n);
    case 'S': return (*env)->NewShortArray(env,n);
    case 'B': return (*env)->NewByteArray(env,n);
    case 'C': return (*env)->NewCharArray(env,n);
    case 'Z': return (*env)->NewBooleanArray(env,n);
    case 'F': return (*env)->NewFloatArray(env,n);
    case 'D': return (*env)->NewDoubleArray(env,n);
    default: { jclass c=(*env)->FindClass(env,elem); return c?(*env)->NewObjectArray(env,n,c,NULL):NULL; }
    }
}
/* Recursively allocate a `depth`-dimensional array. `desc` is the running
 * array descriptor ("[[I", then "[I", then "I"); `counts[at]` is the size of
 * each dimension, topmost dimension first. */
static jobject kbox_alloc_multi(JNIEnv* env, const char* desc, const jint* counts,
                                int at, int depth) {
    if (at >= depth && depth > 0) return NULL;
    int n = counts[at];
    if (at == depth - 1) return kbox_new_single_dim(env, desc + 1, n);
    jclass comp = (*env)->FindClass(env, desc + 1);
    if (!comp) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); return NULL; }
    jobject arr = (*env)->NewObjectArray(env, n, comp, NULL);
    if (!arr) return NULL;
    for (int i = 0; i < n; i++) {
        jobject sub = kbox_alloc_multi(env, desc + 1, counts, at + 1, depth);
        (*env)->SetObjectArrayElement(env, arr, i, sub);
    }
    return arr;
}
HANDLER(MULTIANEWARRAY) {
    int16_t idx = FETCH_S16(ctx);
    int dims = FETCH(ctx);
    if (idx < 0 || idx >= ctx->cp_cls_names_n || ctx->cp_cls_names[idx] == NULL ||
        dims < 1 || dims > KBOX_MAX_SLOTS || ctx->sp < dims) { KBOX_FAIL(ctx); return; }
    jint counts[KBOX_MAX_SLOTS];
    for (int i = 0; i < dims; i++) counts[i] = ctx->stack[ctx->sp - dims + i].i;
    ctx->sp -= dims;
    const char* desc = ctx->cp_cls_names[idx];
    if (desc[0] != '[') { KBOX_FAIL(ctx); return; }
    jobject arr = kbox_alloc_multi(ctx->env, desc, counts, 0, dims);
    kbox_slot_t v; v.ptr = arr;
    kbox_push(ctx, v);
}

/* ---- switch dispatch ---- */
HANDLER(TABLESWITCH) {
    kbox_slot_t v;
    if (!kbox_pop(ctx, &v)) return;
    int t = v.i;
    uint32_t base = ctx->pc;
    if (base < 1 || base > ctx->v4.raw_len || ctx->v4.raw_len - base < 12u) { KBOX_FAIL(ctx); return; }
    int32_t def  = KBOX_V4_FETCH_I32_AT(ctx, base+0);
    int32_t lo   = KBOX_V4_FETCH_I32_AT(ctx, base+4);
    int32_t hi   = KBOX_V4_FETCH_I32_AT(ctx, base+8);
    if (hi < lo) { KBOX_FAIL(ctx); return; }
    uint64_t n64 = (uint64_t)((int64_t)hi - (int64_t)lo + 1);
    if (n64 > (ctx->v4.raw_len - base - 12u) / 4u) { KBOX_FAIL(ctx); return; }
    int32_t off = def;
    if (t >= lo && t <= hi) {
        uint32_t o = base + 12u + (uint32_t)((int64_t)t - (int64_t)lo) * 4u;
        off = KBOX_V4_FETCH_I32_AT(ctx, o);
    }
    int64_t target = (int64_t)(base - 1u) + (int64_t)off;
    if (target < 0 || (uint64_t)target >= ctx->v4.raw_len) { KBOX_FAIL(ctx); return; }
    ctx->pc = (uint32_t)target;
}

HANDLER(LOOKUPSWITCH) {
    kbox_slot_t v;
    if (!kbox_pop(ctx, &v)) return;
    int t = v.i;
    uint32_t base = ctx->pc;
    if (base < 1 || base > ctx->v4.raw_len || ctx->v4.raw_len - base < 8u) { KBOX_FAIL(ctx); return; }
    int32_t def = KBOX_V4_FETCH_I32_AT(ctx, base+0);
    int32_t np  = KBOX_V4_FETCH_I32_AT(ctx, base+4);
    if (np < 0 || (uint64_t)np > (ctx->v4.raw_len - base - 8u) / 8u) { KBOX_FAIL(ctx); return; }
    int32_t off = def;
    for (int32_t i = 0; i < np; i++) {
        uint32_t o = base + 8u + (uint32_t)i * 8u;
        int32_t key = KBOX_V4_FETCH_I32_AT(ctx, o+0);
        int32_t to  = KBOX_V4_FETCH_I32_AT(ctx, o+4);
        if (key == t) { off = to; break; }
    }
    int64_t target = (int64_t)(base - 1u) + (int64_t)off;
    if (target < 0 || (uint64_t)target >= ctx->v4.raw_len) { KBOX_FAIL(ctx); return; }
    ctx->pc = (uint32_t)target;
}

HANDLER(INVOKEDYNAMIC) {
    if (!g_indy_inited) kbox_indy_init(ctx->env);
    int16_t idx = FETCH_S16(ctx);
    if (idx < 0 || idx >= ctx->cp_indy_n || !g_indy_cls || !g_indy_invoke || !g_obj_cls) {
        /* Not resolvable: surface a NoSuchMethodError-like failure without crashing. */
        return;
    }
    const char* meta = ctx->cp_indy_meta[idx];
    const char* argc = ctx->cp_indy_argc[idx];
    char ret = (idx < ctx->cp_indy_ret_n) ? ctx->cp_indy_ret[idx] : 'L';
    if (!meta || !argc) return;

    int n = (int)strlen(argc);
    int base = ctx->sp - n; if (base < 0) base = 0;
    jobjectArray boxed = (*ctx->env)->NewObjectArray(ctx->env, n, g_obj_cls, NULL);
    if (boxed) {
        for (int j = 0; j < n; j++) {
            kbox_slot_t v = ctx->stack[base + j];
            jobject b = NULL;
            switch (argc[j]) {
            case 'I': if (g_int_cls && g_mid_intValueOf) b = (*ctx->env)->CallStaticObjectMethod(ctx->env, g_int_cls, g_mid_intValueOf, v.i); break;
            case 'J': if (g_long_cls && g_mid_longValueOf) b = (*ctx->env)->CallStaticObjectMethod(ctx->env, g_long_cls, g_mid_longValueOf, v.l); break;
            case 'F': if (g_float_cls && g_mid_floatValueOf) b = (*ctx->env)->CallStaticObjectMethod(ctx->env, g_float_cls, g_mid_floatValueOf, v.f); break;
            case 'D': if (g_double_cls && g_mid_doubleValueOf) b = (*ctx->env)->CallStaticObjectMethod(ctx->env, g_double_cls, g_mid_doubleValueOf, v.d); break;
            case 'Z': if (g_boolean_cls && g_mid_booleanValueOf) b = (*ctx->env)->CallStaticObjectMethod(ctx->env, g_boolean_cls, g_mid_booleanValueOf, (jboolean)(v.i != 0)); break;
            case 'C': if (g_char_cls && g_mid_charValueOf) b = (*ctx->env)->CallStaticObjectMethod(ctx->env, g_char_cls, g_mid_charValueOf, (jchar)v.i); break;
            case 'S': if (g_short_cls && g_mid_shortValueOf) b = (*ctx->env)->CallStaticObjectMethod(ctx->env, g_short_cls, g_mid_shortValueOf, (jshort)v.i); break;
            case 'B': if (g_byte_cls && g_mid_byteValueOf) b = (*ctx->env)->CallStaticObjectMethod(ctx->env, g_byte_cls, g_mid_byteValueOf, (jbyte)v.i); break;
            default:  b = (jobject)v.ptr; break;
            }
            (*ctx->env)->SetObjectArrayElement(ctx->env, boxed, j, b);
        }
    }
    ctx->sp = base;
    if ((*ctx->env)->ExceptionCheck(ctx->env)) { (*ctx->env)->ExceptionClear(ctx->env); }

    jstring jm = (*ctx->env)->NewStringUTF(ctx->env, meta);
    jobject res = (*ctx->env)->CallStaticObjectMethod(ctx->env, g_indy_cls, g_indy_invoke, jm, boxed);
    if ((*ctx->env)->ExceptionCheck(ctx->env)) {
        /* Bootstrap/target threw: propagate it out of the native frame. */
        ctx->returned = 1; ctx->retval.i = 0; return;
    }
    switch (ret) {
    case 'I': if (res && g_mid_intValue) ctx->stack[ctx->sp].i = (*ctx->env)->CallIntMethod(ctx->env, res, g_mid_intValue); else ctx->stack[ctx->sp].i = 0; break;
    case 'J': if (res && g_mid_longValue) ctx->stack[ctx->sp].l = (*ctx->env)->CallLongMethod(ctx->env, res, g_mid_longValue); else ctx->stack[ctx->sp].l = 0; break;
    case 'F': if (res && g_mid_floatValue) ctx->stack[ctx->sp].f = (*ctx->env)->CallFloatMethod(ctx->env, res, g_mid_floatValue); else ctx->stack[ctx->sp].f = 0; break;
    case 'D': if (res && g_mid_doubleValue) ctx->stack[ctx->sp].d = (*ctx->env)->CallDoubleMethod(ctx->env, res, g_mid_doubleValue); else ctx->stack[ctx->sp].d = 0; break;
    case 'Z': if (res && g_mid_booleanValue) ctx->stack[ctx->sp].i = (*ctx->env)->CallBooleanMethod(ctx->env, res, g_mid_booleanValue); else ctx->stack[ctx->sp].i = 0; break;
    case 'C': if (res && g_mid_charValue) ctx->stack[ctx->sp].i = (*ctx->env)->CallCharMethod(ctx->env, res, g_mid_charValue); else ctx->stack[ctx->sp].i = 0; break;
    case 'S': if (res && g_mid_shortValue) ctx->stack[ctx->sp].i = (*ctx->env)->CallShortMethod(ctx->env, res, g_mid_shortValue); else ctx->stack[ctx->sp].i = 0; break;
    case 'B': if (res && g_mid_byteValue) ctx->stack[ctx->sp].i = (*ctx->env)->CallByteMethod(ctx->env, res, g_mid_byteValue); else ctx->stack[ctx->sp].i = 0; break;
    case 'V': break; /* void call site: no value pushed */
    default:  ctx->stack[ctx->sp].ptr = res; break;
    }
    if (ret != 'V') ctx->sp++;
    if ((*ctx->env)->ExceptionCheck(ctx->env)) { (*ctx->env)->ExceptionClear(ctx->env); }
}
HANDLER(ARRAYLENGTH) {
    jobject arr = (jobject)ctx->stack[ctx->sp-1].ptr;
    ctx->stack[ctx->sp-1].i = (*ctx->env)->GetArrayLength(ctx->env, arr);
}
HANDLER(IALOAD){int ix=ctx->stack[--ctx->sp].i;jobject a=(jobject)ctx->stack[--ctx->sp].ptr;jint b;(*ctx->env)->GetIntArrayRegion(ctx->env,a,ix,1,&b);ctx->stack[ctx->sp].i=b;ctx->sp++;}
HANDLER(AALOAD){int ix=ctx->stack[--ctx->sp].i;jobject a=(jobject)ctx->stack[--ctx->sp].ptr;ctx->stack[ctx->sp].ptr=(*ctx->env)->GetObjectArrayElement(ctx->env,a,ix);ctx->sp++;}
HANDLER(BALOAD){int ix=ctx->stack[--ctx->sp].i;jobject a=(jobject)ctx->stack[--ctx->sp].ptr;jbyte b;(*ctx->env)->GetByteArrayRegion(ctx->env,a,ix,1,&b);ctx->stack[ctx->sp].i=(jint)b;ctx->sp++;}
HANDLER(CALOAD){int ix=ctx->stack[--ctx->sp].i;jobject a=(jobject)ctx->stack[--ctx->sp].ptr;jchar b;(*ctx->env)->GetCharArrayRegion(ctx->env,a,ix,1,&b);ctx->stack[ctx->sp].i=(jint)b;ctx->sp++;}
HANDLER(SALOAD){int ix=ctx->stack[--ctx->sp].i;jobject a=(jobject)ctx->stack[--ctx->sp].ptr;jshort b;(*ctx->env)->GetShortArrayRegion(ctx->env,a,ix,1,&b);ctx->stack[ctx->sp].i=(jint)b;ctx->sp++;}
HANDLER(IASTORE){jint v=ctx->stack[--ctx->sp].i;int ix=ctx->stack[--ctx->sp].i;jobject a=(jobject)ctx->stack[--ctx->sp].ptr;(*ctx->env)->SetIntArrayRegion(ctx->env,a,ix,1,&v);}
HANDLER(AASTORE){jobject v=(jobject)ctx->stack[--ctx->sp].ptr;int ix=ctx->stack[--ctx->sp].i;jobject a=(jobject)ctx->stack[--ctx->sp].ptr;(*ctx->env)->SetObjectArrayElement(ctx->env,a,ix,v);}
HANDLER(BASTORE){jbyte v=(jbyte)ctx->stack[--ctx->sp].i;int ix=ctx->stack[--ctx->sp].i;jobject a=(jobject)ctx->stack[--ctx->sp].ptr;(*ctx->env)->SetByteArrayRegion(ctx->env,a,ix,1,&v);}
HANDLER(CASTORE){jchar v=(jchar)ctx->stack[--ctx->sp].i;int ix=ctx->stack[--ctx->sp].i;jobject a=(jobject)ctx->stack[--ctx->sp].ptr;(*ctx->env)->SetCharArrayRegion(ctx->env,a,ix,1,&v);}
HANDLER(SASTORE){jshort v=(jshort)ctx->stack[--ctx->sp].i;int ix=ctx->stack[--ctx->sp].i;jobject a=(jobject)ctx->stack[--ctx->sp].ptr;(*ctx->env)->SetShortArrayRegion(ctx->env,a,ix,1,&v);}

HANDLER(ATHROW)  { ctx->sp--; jobject ex=(jobject)ctx->stack[ctx->sp].ptr; (*ctx->env)->Throw(ctx->env,(jthrowable)ex); ctx->retval.i=0; /* do NOT set returned: the loop's exception dispatch may still catch this locally */ }
HANDLER(CHECKCAST) {
    /* JVMS 6.5 checkcast: pop the reference, then push it back unchanged
     * (the JVM keeps the objectref on the stack in both the success and the
     * failure case — an exception merely unwinds it via the dispatch loop).
     * Null always passes; a non-assignable reference throws a descriptive
     * ClassCastException. */
    int16_t idx = FETCH_S16(ctx);
    ctx->sp--;
    jobject obj = (jobject)ctx->stack[ctx->sp].ptr;
    jclass cls = (idx >= 0 && idx < ctx->cp_cls_n) ? ctx->cp_cls[idx] : NULL;
    if (obj != NULL && cls != NULL && !(*ctx->env)->IsInstanceOf(ctx->env, obj, cls)) {
        jclass cce = (*ctx->env)->FindClass(ctx->env, "java/lang/ClassCastException");
        if (cce != NULL) {
            jclass clsCls = (*ctx->env)->FindClass(ctx->env, "java/lang/Class");
            jmethodID getName = (clsCls != NULL)
                ? (*ctx->env)->GetMethodID(ctx->env, clsCls, "getName", "()Ljava/lang/String;")
                : NULL;
            jstring objName = NULL, clsName = NULL;
            if (getName != NULL) {
                jclass oc = (*ctx->env)->GetObjectClass(ctx->env, obj);
                objName = (jstring)(*ctx->env)->CallObjectMethod(ctx->env, oc, getName);
                clsName = (jstring)(*ctx->env)->CallObjectMethod(ctx->env, cls, getName);
                (*ctx->env)->DeleteLocalRef(ctx->env, oc);
            }
            const char* oc = objName ? (*ctx->env)->GetStringUTFChars(ctx->env, objName, NULL) : "?";
            const char* cc = clsName ? (*ctx->env)->GetStringUTFChars(ctx->env, clsName, NULL) : "?";
            char buf[256];
            snprintf(buf, sizeof(buf), "%s cannot be cast to %s", oc ? oc : "?", cc ? cc : "?");
            if (objName) (*ctx->env)->ReleaseStringUTFChars(ctx->env, objName, oc);
            if (clsName) (*ctx->env)->ReleaseStringUTFChars(ctx->env, clsName, cc);
            (*ctx->env)->DeleteLocalRef(ctx->env, objName);
            (*ctx->env)->DeleteLocalRef(ctx->env, clsName);
            jstring msg = (*ctx->env)->NewStringUTF(ctx->env, buf);
            jmethodID ctor = (*ctx->env)->GetMethodID(ctx->env, cce, "<init>", "(Ljava/lang/String;)V");
            jthrowable ex = (ctor != NULL)
                ? (jthrowable)(*ctx->env)->NewObject(ctx->env, cce, ctor, msg) : NULL;
            if (ex != NULL) (*ctx->env)->Throw(ctx->env, ex);
            (*ctx->env)->DeleteLocalRef(ctx->env, msg);
            (*ctx->env)->DeleteLocalRef(ctx->env, ex);
            (*ctx->env)->DeleteLocalRef(ctx->env, clsCls);
        }
        (*ctx->env)->DeleteLocalRef(ctx->env, cce);
    }
    ctx->stack[ctx->sp].ptr = obj;
    ctx->sp++;
}
HANDLER(INSTANCEOF) {
    int16_t idx = FETCH_S16(ctx);
    jclass cls = (idx < ctx->cp_cls_n) ? ctx->cp_cls[idx] : NULL;
    ctx->sp--;
    jobject obj = (jobject)ctx->stack[ctx->sp].ptr;
    jboolean isInst = (*ctx->env)->IsInstanceOf(ctx->env, obj, cls);
    ctx->stack[ctx->sp].i = isInst ? 1 : 0;
    ctx->sp++;
}

/* ---- Branch handlers ---- */
#define BRANCH_IF_COND(cond) do { \
    int t = ctx->stack[--ctx->sp].i; \
    int16_t off = FETCH_S16(ctx); \
    if (cond) ctx->pc += (int16_t)(off - 3); \
} while(0)
#define BRANCH_IF_CMP(cond) do { \
    int b = ctx->stack[--ctx->sp].i, a = ctx->stack[--ctx->sp].i; \
    int16_t off = FETCH_S16(ctx); \
    if (cond) ctx->pc += (int16_t)(off - 3); \
} while(0)

HANDLER(IFEQ) { BRANCH_IF_COND(t == 0); }
HANDLER(IFNE) { BRANCH_IF_COND(t != 0); }
HANDLER(IFLT) { BRANCH_IF_COND(t < 0); }
HANDLER(IFGE) { BRANCH_IF_COND(t >= 0); }
HANDLER(IFGT) { BRANCH_IF_COND(t > 0); }
HANDLER(IFLE) { BRANCH_IF_COND(t <= 0); }

HANDLER(IF_ICMPEQ) { BRANCH_IF_CMP(a == b); }
HANDLER(IF_ICMPNE) { BRANCH_IF_CMP(a != b); }
HANDLER(IF_ICMPLT) { BRANCH_IF_CMP(a < b); }
HANDLER(IF_ICMPGE) { BRANCH_IF_CMP(a >= b); }
HANDLER(IF_ICMPGT) { BRANCH_IF_CMP(a > b); }
HANDLER(IF_ICMPLE) { BRANCH_IF_CMP(a <= b); }

/* IF_ACMPEQ / IF_ACMPNE: see separate fn_IF_ACMPEQ2 / fn_IF_ACMPNE2 below */
/* GOTO handler */

HANDLER(GOTO) { int16_t off = FETCH_S16(ctx); ctx->pc += (int16_t)(off - 3); }

/* IFNULL / IFNONNULL: see separate fn_IFNULL2 / fn_IFNONNULL2 below */

/* ===== IF_ACMP and IFNULL/IFNONNULL distinct handlers ===== */
/* These require separate handlers because they encode the comparison direction. */
static void fn_IF_ACMPEQ2(kbox_ctx_t* ctx) {
    ctx->sp--; jobject b = (jobject)ctx->stack[ctx->sp].ptr;
    ctx->sp--; jobject a = (jobject)ctx->stack[ctx->sp].ptr;
    int16_t off = FETCH_S16(ctx);
    if ((*ctx->env)->IsSameObject(ctx->env, a, b))
        ctx->pc += (int16_t)(off - 3);
}
static void fn_IF_ACMPNE2(kbox_ctx_t* ctx) {
    ctx->sp--; jobject b = (jobject)ctx->stack[ctx->sp].ptr;
    ctx->sp--; jobject a = (jobject)ctx->stack[ctx->sp].ptr;
    int16_t off = FETCH_S16(ctx);
    if (!(*ctx->env)->IsSameObject(ctx->env, a, b))
        ctx->pc += (int16_t)(off - 3);
}
static void fn_IFNULL2(kbox_ctx_t* ctx) {
    ctx->sp--; jobject r = (jobject)ctx->stack[ctx->sp].ptr;
    int16_t off = FETCH_S16(ctx);
    if (r == NULL) ctx->pc += (int16_t)(off - 3);
}
static void fn_IFNONNULL2(kbox_ctx_t* ctx) {
    ctx->sp--; jobject r = (jobject)ctx->stack[ctx->sp].ptr;
    int16_t off = FETCH_S16(ctx);
    if (r != NULL) ctx->pc += (int16_t)(off - 3);
}

/* ===== DUP_X2 / DUP2_X1 / DUP2_X2 ===== */
/* FALOAD/FASTORE: see fn_FALOAD2/fn_FASTORE2 below */
/* DALOAD/DASTORE: see fn_DALOAD2/fn_DASTORE2 below */

/* DUP_X2 (JVMS 6.5): ..., v3, v2, v1 -> ..., v1, v3, v2, v1
 * (single-slot model: every value, including long/double, is one slot). */
HANDLER(DUP_X2) {
    if (ctx->sp < 3 || ctx->sp + 1 > ctx->max_stack || ctx->sp + 1 > KBOX_MAX_SLOTS) { KBOX_FAIL(ctx); return; }
    kbox_slot_t v1 = ctx->stack[ctx->sp-1], v2 = ctx->stack[ctx->sp-2], v3 = ctx->stack[ctx->sp-3];
    ctx->stack[ctx->sp-3] = v1;
    ctx->stack[ctx->sp-2] = v3;
    ctx->stack[ctx->sp-1] = v2;
    ctx->stack[ctx->sp]   = v1;
    ctx->sp++;
}
/* DUP2_X1 (JVMS 6.5): ..., v3, v2, v1 -> ..., v2, v1, v3, v2, v1 */
HANDLER(DUP2_X1) {
    if (ctx->sp < 3 || ctx->sp + 2 > ctx->max_stack || ctx->sp + 2 > KBOX_MAX_SLOTS) { KBOX_FAIL(ctx); return; }
    kbox_slot_t v1 = ctx->stack[ctx->sp-1], v2 = ctx->stack[ctx->sp-2], v3 = ctx->stack[ctx->sp-3];
    ctx->stack[ctx->sp-3] = v2;
    ctx->stack[ctx->sp-2] = v1;
    ctx->stack[ctx->sp-1] = v3;
    ctx->stack[ctx->sp]   = v2;
    ctx->stack[ctx->sp+1] = v1;
    ctx->sp += 2;
}
/* DUP2_X2 (JVMS 6.5): ..., v4, v3, v2, v1 -> ..., v2, v1, v4, v3, v2, v1 */
HANDLER(DUP2_X2) {
    if (ctx->sp < 4 || ctx->sp + 2 > ctx->max_stack || ctx->sp + 2 > KBOX_MAX_SLOTS) { KBOX_FAIL(ctx); return; }
    kbox_slot_t v1 = ctx->stack[ctx->sp-1], v2 = ctx->stack[ctx->sp-2], v3 = ctx->stack[ctx->sp-3], v4 = ctx->stack[ctx->sp-4];
    ctx->stack[ctx->sp-4] = v2;
    ctx->stack[ctx->sp-3] = v1;
    ctx->stack[ctx->sp-2] = v4;
    ctx->stack[ctx->sp-1] = v3;
    ctx->stack[ctx->sp]   = v2;
    ctx->stack[ctx->sp+1] = v1;
    ctx->sp += 2;
}
HANDLER(LALOAD) {
    int ix=ctx->stack[--ctx->sp].i;jobject a=(jobject)ctx->stack[--ctx->sp].ptr;
    jlong b;(*ctx->env)->GetLongArrayRegion(ctx->env,a,ix,1,&b);
    ctx->stack[ctx->sp].l=b;ctx->sp++;
}
HANDLER(LASTORE) {
    jlong v=ctx->stack[--ctx->sp].l;int ix=ctx->stack[--ctx->sp].i;
    jobject a=(jobject)ctx->stack[--ctx->sp].ptr;
    (*ctx->env)->SetLongArrayRegion(ctx->env,a,ix,1,&v);
}
HANDLER(FALOAD2) {
    int ix=ctx->stack[--ctx->sp].i;jobject a=(jobject)ctx->stack[--ctx->sp].ptr;
    jfloat b;(*ctx->env)->GetFloatArrayRegion(ctx->env,a,ix,1,&b);
    ctx->stack[ctx->sp].f=b;ctx->sp++;
}
HANDLER(FASTORE2) {
    jfloat v=ctx->stack[--ctx->sp].f;int ix=ctx->stack[--ctx->sp].i;
    jobject a=(jobject)ctx->stack[--ctx->sp].ptr;
    (*ctx->env)->SetFloatArrayRegion(ctx->env,a,ix,1,&v);
}
HANDLER(DALOAD2) {
    int ix=ctx->stack[--ctx->sp].i;jobject a=(jobject)ctx->stack[--ctx->sp].ptr;
    jdouble b;(*ctx->env)->GetDoubleArrayRegion(ctx->env,a,ix,1,&b);
    ctx->stack[ctx->sp].d=b;ctx->sp++;
}
HANDLER(DASTORE2) {
    jdouble v=ctx->stack[--ctx->sp].d;int ix=ctx->stack[--ctx->sp].i;
    jobject a=(jobject)ctx->stack[--ctx->sp].ptr;
    (*ctx->env)->SetDoubleArrayRegion(ctx->env,a,ix,1,&v);
}

/* ===== Special: bogus op handler (dead/noise opcodes) ===== */
static void fn_bogus(kbox_ctx_t* ctx) {
    KBOX_FAIL(ctx);
}

/* ===== Function pointer table initialisation ===== */

typedef void (*ctx_handler_t)(kbox_ctx_t*);

static void kbox_init_table(void) {
    if (g_table_init) return;

    /* Zero the table first */
    int i; for (i = 0; i < 256; i++) g_insn_table[i] = (kbox_handler_t)fn_bogus;

    /* Map each opcode to its handler.
     * The order here is deliberately scrambled across opcode space
     * so the table layout reveals nothing about the instruction set. */
    g_insn_table[K_NOP]           = (kbox_handler_t)fn_NOP;
    g_insn_table[K_ACONST_NULL]   = (kbox_handler_t)fn_ACONST_NULL;
    g_insn_table[K_ICONST_M1]     = (kbox_handler_t)fn_ICONST_M1;
    g_insn_table[K_ICONST_0]      = (kbox_handler_t)fn_ICONST_0;
    g_insn_table[K_ICONST_1]      = (kbox_handler_t)fn_ICONST_1;
    g_insn_table[K_ICONST_2]      = (kbox_handler_t)fn_ICONST_2;
    g_insn_table[K_ICONST_3]      = (kbox_handler_t)fn_ICONST_3;
    g_insn_table[K_ICONST_4]      = (kbox_handler_t)fn_ICONST_4;
    g_insn_table[K_ICONST_5]      = (kbox_handler_t)fn_ICONST_5;
    g_insn_table[K_LCONST_0]      = (kbox_handler_t)fn_LCONST_0;
    g_insn_table[K_LCONST_1]      = (kbox_handler_t)fn_LCONST_1;
    g_insn_table[K_FCONST_0]      = (kbox_handler_t)fn_FCONST_0;
    g_insn_table[K_FCONST_1]      = (kbox_handler_t)fn_FCONST_1;
    g_insn_table[K_FCONST_2]      = (kbox_handler_t)fn_FCONST_2;
    g_insn_table[K_DCONST_0]      = (kbox_handler_t)fn_DCONST_0;
    g_insn_table[K_DCONST_1]      = (kbox_handler_t)fn_DCONST_1;
    g_insn_table[K_BIPUSH]        = (kbox_handler_t)fn_BIPUSH;
    g_insn_table[K_SIPUSH]        = (kbox_handler_t)fn_SIPUSH;
    g_insn_table[K_LDC]           = (kbox_handler_t)fn_LDC;
    g_insn_table[K_LDC2_W]        = (kbox_handler_t)fn_LDC2_W;
    g_insn_table[K_ILOAD]         = (kbox_handler_t)fn_ILOAD;
    g_insn_table[K_LLOAD]         = (kbox_handler_t)fn_LLOAD;
    g_insn_table[K_FLOAD]         = (kbox_handler_t)fn_FLOAD;
    g_insn_table[K_DLOAD]         = (kbox_handler_t)fn_DLOAD;
    g_insn_table[K_ALOAD]         = (kbox_handler_t)fn_ALOAD;
    g_insn_table[K_ILOAD_0]       = (kbox_handler_t)fn_ILOAD_0;
    g_insn_table[K_ILOAD_1]       = (kbox_handler_t)fn_ILOAD_1;
    g_insn_table[K_ILOAD_2]       = (kbox_handler_t)fn_ILOAD_2;
    g_insn_table[K_ILOAD_3]       = (kbox_handler_t)fn_ILOAD_3;
    g_insn_table[K_LLOAD_0]       = (kbox_handler_t)fn_LLOAD_0;
    g_insn_table[K_LLOAD_1]       = (kbox_handler_t)fn_LLOAD_1;
    g_insn_table[K_LLOAD_2]       = (kbox_handler_t)fn_LLOAD_2;
    g_insn_table[K_LLOAD_3]       = (kbox_handler_t)fn_LLOAD_3;
    g_insn_table[K_FLOAD_0]       = (kbox_handler_t)fn_FLOAD_0;
    g_insn_table[K_FLOAD_1]       = (kbox_handler_t)fn_FLOAD_1;
    g_insn_table[K_FLOAD_2]       = (kbox_handler_t)fn_FLOAD_2;
    g_insn_table[K_FLOAD_3]       = (kbox_handler_t)fn_FLOAD_3;
    g_insn_table[K_DLOAD_0]       = (kbox_handler_t)fn_DLOAD_0;
    g_insn_table[K_DLOAD_1]       = (kbox_handler_t)fn_DLOAD_1;
    g_insn_table[K_DLOAD_2]       = (kbox_handler_t)fn_DLOAD_2;
    g_insn_table[K_DLOAD_3]       = (kbox_handler_t)fn_DLOAD_3;
    g_insn_table[K_ALOAD_0]       = (kbox_handler_t)fn_ALOAD_0;
    g_insn_table[K_ALOAD_1]       = (kbox_handler_t)fn_ALOAD_1;
    g_insn_table[K_ALOAD_2]       = (kbox_handler_t)fn_ALOAD_2;
    g_insn_table[K_ALOAD_3]       = (kbox_handler_t)fn_ALOAD_3;
    g_insn_table[K_IALOAD]        = (kbox_handler_t)fn_IALOAD;
    g_insn_table[K_LALOAD]        = (kbox_handler_t)fn_LALOAD;
    g_insn_table[K_FALOAD]        = (kbox_handler_t)fn_FALOAD2;
    g_insn_table[K_DALOAD]        = (kbox_handler_t)fn_DALOAD2;
    g_insn_table[K_AALOAD]        = (kbox_handler_t)fn_AALOAD;
    g_insn_table[K_BALOAD]        = (kbox_handler_t)fn_BALOAD;
    g_insn_table[K_CALOAD]        = (kbox_handler_t)fn_CALOAD;
    g_insn_table[K_SALOAD]        = (kbox_handler_t)fn_SALOAD;
    g_insn_table[K_ISTORE]        = (kbox_handler_t)fn_ISTORE;
    g_insn_table[K_LSTORE]        = (kbox_handler_t)fn_LSTORE;
    g_insn_table[K_FSTORE]        = (kbox_handler_t)fn_FSTORE;
    g_insn_table[K_DSTORE]        = (kbox_handler_t)fn_DSTORE;
    g_insn_table[K_ASTORE]        = (kbox_handler_t)fn_ASTORE;
    g_insn_table[K_ISTORE_0]      = (kbox_handler_t)fn_ISTORE_0;
    g_insn_table[K_ISTORE_1]      = (kbox_handler_t)fn_ISTORE_1;
    g_insn_table[K_ISTORE_2]      = (kbox_handler_t)fn_ISTORE_2;
    g_insn_table[K_ISTORE_3]      = (kbox_handler_t)fn_ISTORE_3;
    g_insn_table[K_LSTORE_0]      = (kbox_handler_t)fn_LSTORE_0;
    g_insn_table[K_LSTORE_1]      = (kbox_handler_t)fn_LSTORE_1;
    g_insn_table[K_LSTORE_2]      = (kbox_handler_t)fn_LSTORE_2;
    g_insn_table[K_LSTORE_3]      = (kbox_handler_t)fn_LSTORE_3;
    g_insn_table[K_FSTORE_0]      = (kbox_handler_t)fn_FSTORE_0;
    g_insn_table[K_FSTORE_1]      = (kbox_handler_t)fn_FSTORE_1;
    g_insn_table[K_FSTORE_2]      = (kbox_handler_t)fn_FSTORE_2;
    g_insn_table[K_FSTORE_3]      = (kbox_handler_t)fn_FSTORE_3;
    g_insn_table[K_DSTORE_0]      = (kbox_handler_t)fn_DSTORE_0;
    g_insn_table[K_DSTORE_1]      = (kbox_handler_t)fn_DSTORE_1;
    g_insn_table[K_DSTORE_2]      = (kbox_handler_t)fn_DSTORE_2;
    g_insn_table[K_DSTORE_3]      = (kbox_handler_t)fn_DSTORE_3;
    g_insn_table[K_ASTORE_0]      = (kbox_handler_t)fn_ASTORE_0;
    g_insn_table[K_ASTORE_1]      = (kbox_handler_t)fn_ASTORE_1;
    g_insn_table[K_ASTORE_2]      = (kbox_handler_t)fn_ASTORE_2;
    g_insn_table[K_ASTORE_3]      = (kbox_handler_t)fn_ASTORE_3;
    g_insn_table[K_IASTORE]       = (kbox_handler_t)fn_IASTORE;
    g_insn_table[K_LASTORE]       = (kbox_handler_t)fn_LASTORE;
    g_insn_table[K_FASTORE]       = (kbox_handler_t)fn_FASTORE2;
    g_insn_table[K_DASTORE]       = (kbox_handler_t)fn_DASTORE2;
    g_insn_table[K_AASTORE]       = (kbox_handler_t)fn_AASTORE;
    g_insn_table[K_BASTORE]       = (kbox_handler_t)fn_BASTORE;
    g_insn_table[K_CASTORE]       = (kbox_handler_t)fn_CASTORE;
    g_insn_table[K_SASTORE]       = (kbox_handler_t)fn_SASTORE;
    g_insn_table[K_POP]           = (kbox_handler_t)fn_POP;
    g_insn_table[K_POP2]          = (kbox_handler_t)fn_POP2;
    g_insn_table[K_DUP]           = (kbox_handler_t)fn_DUP;
    g_insn_table[K_DUP_X1]        = (kbox_handler_t)fn_DUP_X1;
    g_insn_table[K_DUP_X2]        = (kbox_handler_t)fn_DUP_X2;
    g_insn_table[K_DUP2]          = (kbox_handler_t)fn_DUP2;
    g_insn_table[K_DUP2_X1]       = (kbox_handler_t)fn_DUP2_X1;
    g_insn_table[K_DUP2_X2]       = (kbox_handler_t)fn_DUP2_X2;
    g_insn_table[K_SWAP]          = (kbox_handler_t)fn_SWAP;
    g_insn_table[K_IADD]          = (kbox_handler_t)fn_IADD;
    g_insn_table[K_LADD]          = (kbox_handler_t)fn_LADD;
    g_insn_table[K_FADD]          = (kbox_handler_t)fn_FADD;
    g_insn_table[K_DADD]          = (kbox_handler_t)fn_DADD;
    g_insn_table[K_ISUB]          = (kbox_handler_t)fn_ISUB;
    g_insn_table[K_LSUB]          = (kbox_handler_t)fn_LSUB;
    g_insn_table[K_FSUB]          = (kbox_handler_t)fn_FSUB;
    g_insn_table[K_DSUB]          = (kbox_handler_t)fn_DSUB;
    g_insn_table[K_IMUL]          = (kbox_handler_t)fn_IMUL;
    g_insn_table[K_LMUL]          = (kbox_handler_t)fn_LMUL;
    g_insn_table[K_FMUL]          = (kbox_handler_t)fn_FMUL;
    g_insn_table[K_DMUL]          = (kbox_handler_t)fn_DMUL;
    g_insn_table[K_IDIV]          = (kbox_handler_t)fn_IDIV;
    g_insn_table[K_LDIV]          = (kbox_handler_t)fn_LDIV;
    g_insn_table[K_FDIV]          = (kbox_handler_t)fn_FDIV;
    g_insn_table[K_DDIV]          = (kbox_handler_t)fn_DDIV;
    g_insn_table[K_IREM]          = (kbox_handler_t)fn_IREM;
    g_insn_table[K_LREM]          = (kbox_handler_t)fn_LREM;
    g_insn_table[K_FREM]          = (kbox_handler_t)fn_FREM;
    g_insn_table[K_DREM]          = (kbox_handler_t)fn_DREM;
    g_insn_table[K_INEG]          = (kbox_handler_t)fn_INEG;
    g_insn_table[K_LNEG]          = (kbox_handler_t)fn_LNEG;
    g_insn_table[K_FNEG]          = (kbox_handler_t)fn_FNEG;
    g_insn_table[K_DNEG]          = (kbox_handler_t)fn_DNEG;
    g_insn_table[K_ISHL]          = (kbox_handler_t)fn_ISHL;
    g_insn_table[K_LSHL]          = (kbox_handler_t)fn_LSHL;
    g_insn_table[K_ISHR]          = (kbox_handler_t)fn_ISHR;
    g_insn_table[K_LSHR]          = (kbox_handler_t)fn_LSHR;
    g_insn_table[K_IUSHR]         = (kbox_handler_t)fn_IUSHR;
    g_insn_table[K_LUSHR]         = (kbox_handler_t)fn_LUSHR;
    g_insn_table[K_IAND]          = (kbox_handler_t)fn_IAND;
    g_insn_table[K_LAND]          = (kbox_handler_t)fn_LAND;
    g_insn_table[K_IOR]           = (kbox_handler_t)fn_IOR;
    g_insn_table[K_LOR]           = (kbox_handler_t)fn_LOR;
    g_insn_table[K_IXOR]          = (kbox_handler_t)fn_IXOR;
    g_insn_table[K_LXOR]          = (kbox_handler_t)fn_LXOR;
    g_insn_table[K_IINC]          = (kbox_handler_t)fn_IINC;
    g_insn_table[K_I2L]           = (kbox_handler_t)fn_I2L;
    g_insn_table[K_I2F]           = (kbox_handler_t)fn_I2F;
    g_insn_table[K_I2D]           = (kbox_handler_t)fn_I2D;
    g_insn_table[K_L2I]           = (kbox_handler_t)fn_L2I;
    g_insn_table[K_L2F]           = (kbox_handler_t)fn_L2F;
    g_insn_table[K_L2D]           = (kbox_handler_t)fn_L2D;
    g_insn_table[K_F2I]           = (kbox_handler_t)fn_F2I;
    g_insn_table[K_F2L]           = (kbox_handler_t)fn_F2L;
    g_insn_table[K_F2D]           = (kbox_handler_t)fn_F2D;
    g_insn_table[K_D2I]           = (kbox_handler_t)fn_D2I;
    g_insn_table[K_D2L]           = (kbox_handler_t)fn_D2L;
    g_insn_table[K_D2F]           = (kbox_handler_t)fn_D2F;
    g_insn_table[K_I2B]           = (kbox_handler_t)fn_I2B;
    g_insn_table[K_I2C]           = (kbox_handler_t)fn_I2C;
    g_insn_table[K_I2S]           = (kbox_handler_t)fn_I2S;
    g_insn_table[K_LCMP]          = (kbox_handler_t)fn_LCMP;
    g_insn_table[K_FCMPL]         = (kbox_handler_t)fn_FCMPL;
    g_insn_table[K_FCMPG]         = (kbox_handler_t)fn_FCMPG;
    g_insn_table[K_DCMPL]         = (kbox_handler_t)fn_DCMPL;
    g_insn_table[K_DCMPG]         = (kbox_handler_t)fn_DCMPG;
    g_insn_table[K_IFEQ]          = (kbox_handler_t)fn_IFEQ;
    g_insn_table[K_IFNE]          = (kbox_handler_t)fn_IFNE;
    g_insn_table[K_IFLT]          = (kbox_handler_t)fn_IFLT;
    g_insn_table[K_IFGE]          = (kbox_handler_t)fn_IFGE;
    g_insn_table[K_IFGT]          = (kbox_handler_t)fn_IFGT;
    g_insn_table[K_IFLE]          = (kbox_handler_t)fn_IFLE;
    g_insn_table[K_IF_ICMPEQ]     = (kbox_handler_t)fn_IF_ICMPEQ;
    g_insn_table[K_IF_ICMPNE]     = (kbox_handler_t)fn_IF_ICMPNE;
    g_insn_table[K_IF_ICMPLT]     = (kbox_handler_t)fn_IF_ICMPLT;
    g_insn_table[K_IF_ICMPGE]     = (kbox_handler_t)fn_IF_ICMPGE;
    g_insn_table[K_IF_ICMPGT]     = (kbox_handler_t)fn_IF_ICMPGT;
    g_insn_table[K_IF_ICMPLE]     = (kbox_handler_t)fn_IF_ICMPLE;
    g_insn_table[K_IF_ACMPEQ]     = (kbox_handler_t)fn_IF_ACMPEQ2;
    g_insn_table[K_IF_ACMPNE]     = (kbox_handler_t)fn_IF_ACMPNE2;
    g_insn_table[K_GOTO]          = (kbox_handler_t)fn_GOTO;
    g_insn_table[K_IRETURN]       = (kbox_handler_t)fn_IRETURN;
    g_insn_table[K_LRETURN]       = (kbox_handler_t)fn_LRETURN;
    g_insn_table[K_FRETURN]       = (kbox_handler_t)fn_FRETURN;
    g_insn_table[K_DRETURN]       = (kbox_handler_t)fn_DRETURN;
    g_insn_table[K_ARETURN]       = (kbox_handler_t)fn_ARETURN;
    g_insn_table[K_RETURN]        = (kbox_handler_t)fn_RETURN;
    g_insn_table[K_GETSTATIC]     = (kbox_handler_t)fn_GETSTATIC;
    g_insn_table[K_PUTSTATIC]     = (kbox_handler_t)fn_PUTSTATIC;
    g_insn_table[K_GETFIELD]      = (kbox_handler_t)fn_GETFIELD;
    g_insn_table[K_PUTFIELD]      = (kbox_handler_t)fn_PUTFIELD;
    g_insn_table[K_INVOKEVIRTUAL] = (kbox_handler_t)fn_INVOKEVIRTUAL_M;
    g_insn_table[K_INVOKESPECIAL] = (kbox_handler_t)fn_INVOKESPECIAL;
    g_insn_table[K_INVOKESTATIC]  = (kbox_handler_t)fn_INVOKESTATIC;
    g_insn_table[K_INVOKEINTERFACE]= (kbox_handler_t)fn_INVOKEVIRTUAL_M;
    g_insn_table[K_NEW]           = (kbox_handler_t)fn_NEW;
    g_insn_table[K_NEWARRAY]      = (kbox_handler_t)fn_NEWARRAY;
    g_insn_table[K_ANEWARRAY]     = (kbox_handler_t)fn_ANEWARRAY;
    g_insn_table[K_ARRAYLENGTH]   = (kbox_handler_t)fn_ARRAYLENGTH;
    g_insn_table[K_ATHROW]        = (kbox_handler_t)fn_ATHROW;
    g_insn_table[K_CHECKCAST]     = (kbox_handler_t)fn_CHECKCAST;
    g_insn_table[K_INSTANCEOF]    = (kbox_handler_t)fn_INSTANCEOF;
    g_insn_table[K_MONITORENTER]  = (kbox_handler_t)fn_MONITORENTER;
    g_insn_table[K_MONITOREXIT]   = (kbox_handler_t)fn_MONITOREXIT;
    g_insn_table[K_WIDE]          = (kbox_handler_t)fn_WIDE;
    g_insn_table[K_IFNULL]        = (kbox_handler_t)fn_IFNULL2;
    g_insn_table[K_IFNONNULL]     = (kbox_handler_t)fn_IFNONNULL2;
    g_insn_table[K_TABLESWITCH]   = (kbox_handler_t)fn_TABLESWITCH;
    g_insn_table[K_LOOKUPSWITCH]  = (kbox_handler_t)fn_LOOKUPSWITCH;
    g_insn_table[K_MULTIANEWARRAY]= (kbox_handler_t)fn_MULTIANEWARRAY;
    g_insn_table[K_INVOKEDYNAMIC] = (kbox_handler_t)fn_INVOKEDYNAMIC;

    g_table_init = 1;
}

/* ===== Main interpreter loop (function-pointer dispatch) ===== */

/*
 * Consult the method's exception table after a handler surfaced a JNI
 * exception. If the throwing pc is covered by a matching catch clause, empty
 * the operand stack, push the (unwrapped) exception, jump to the handler pc
 * and resume dispatch. Returns 1 when handled; 0 when the caller must
 * propagate the pending exception. Mirrors JVM exception dispatch (JVMS 6.5
 * athrow): at the catch-clause entry the operand stack contains exactly one
 * element — the thrown exception — and nothing else (see the stack-map frame
 * required for every handler, which has a single stack entry).
 */
static int kbox_try_dispatch(kbox_ctx_t* ctx, uint32_t insnPc) {
    JNIEnv* env = ctx->env;
    if (ctx->ex_n <= 0 || ctx->ex_table == NULL) return 0;
    jthrowable exc = (*env)->ExceptionOccurred(env);
    if (exc == NULL) return 0;
    (*env)->ExceptionClear(env);
    jclass excCls = (*env)->GetObjectClass(env, exc);
    const kbox_ex_handler_t* tab = ctx->ex_table;
    for (int i = 0; i < ctx->ex_n; i++) {
        if (tab[i].start_pc > tab[i].end_pc || tab[i].end_pc > ctx->v4.raw_len ||
            tab[i].handler_pc >= ctx->v4.raw_len) { ctx->failed = 1; continue; }
        if (insnPc < tab[i].start_pc || insnPc >= tab[i].end_pc) continue;
        if (tab[i].catch_type != KBOX_CATCH_ALL) {
            if (tab[i].catch_type >= (uint32_t)ctx->cp_cls_n) { ctx->failed = 1; continue; }
            jclass cc = ctx->cp_cls[tab[i].catch_type];
            if (cc == NULL || !(*env)->IsAssignableFrom(env, excCls, cc)) continue;
        }
        /* match: empty the operand stack, push the exception, jump to handler */
        ctx->sp = 0;
        ctx->stack[ctx->sp++].ptr = exc;   /* raw local ref, valid for this native call */
        ctx->pc = tab[i].handler_pc;
        ctx->caught = 1;
        (*env)->DeleteLocalRef(env, excCls);
        return 1;
    }
    (*env)->DeleteLocalRef(env, excCls);
    (*env)->Throw(env, exc);   /* no local handler: re-raise for the caller */
    (*env)->DeleteLocalRef(env, exc);
    return 0;
}

/*
 * Execute the bytecode program using indirect calls through g_insn_table.
 * The KJV4 container is validated in full before the first instruction can
 * execute. Any decode or bounds failure terminates the invocation without
 * falling through into attacker-controlled memory.
 */
static void kbox_interp_run(kbox_ctx_t* ctx) {
    ctx->returned = 0;
    if (ctx->v4.failed) { ctx->failed = 1; return; }
    while (!ctx->returned) {
        uint32_t insnPc = ctx->pc;
        if (ctx->pc >= ctx->v4.raw_len) { ctx->failed = 1; return; }
        uint8_t op = FETCH(ctx);
        if (ctx->v4.failed) { ctx->failed = 1; return; }
        kbox_handler_t handler = g_insn_table[op];
        if (handler == NULL || handler == (kbox_handler_t)fn_bogus) { ctx->failed = 1; return; }
        ((ctx_handler_t)handler)(ctx);
        if (ctx->v4.failed || ctx->failed) { ctx->failed = 1; return; }
        if (ctx->sp < 0 || ctx->sp > ctx->max_stack || ctx->sp > KBOX_MAX_SLOTS) {
            ctx->failed = 1; return;
        }
        if ((*ctx->env)->ExceptionCheck(ctx->env)) {
            if (kbox_try_dispatch(ctx, insnPc)) continue;
            ctx->caught = 0;
            return;
        }
    }
}

/* ===== Public API: ISA-4 entry point ===== */
/*
 * The generated ISA-4 stub passes the complete KJV4 container and a mutable
 * copy owned by the stub. Full header validation and all block CRCs are
 * checked before execution. This layer is an integrity/obfuscation container,
 * not AEAD and not a substitute for cryptographic authenticated encryption.
 */
kbox_v4_result_t kbox_jvm_interp_v4(JNIEnv* env, jobject receiver,
                                     int is_static,
                                     const unsigned char* bytecode, int bc_len,
                                     void** args,
                                     const kbox_arg_t* typed_args, int argc,
                                     int max_locals, int max_stack,
                                     uint8_t* mutable_code) {
    kbox_v4_result_t result;
    memset(&result, 0, sizeof(result));
    result.status = 2;
    if (env == NULL || bytecode == NULL || args == NULL || bc_len < (int)KBOX_V4_HEADER_SIZE ||
        max_locals < 0 || max_stack < 0 || max_locals > KBOX_MAX_SLOTS ||
        max_stack > KBOX_MAX_SLOTS || argc < 0 || argc > KBOX_MAX_ARGS ||
        (argc > 0 && typed_args == NULL)) {
        return result;
    }
    if (!is_static && receiver == NULL) return result;
    if (!g_table_init) kbox_init_table();
    if (kbox_self_check() == 1) return result;

    kbox_ctx_t* ctx = (kbox_ctx_t*)calloc(1, sizeof(kbox_ctx_t));
    if (ctx == NULL) return result;
    ctx->cp_cls       = (jclass*)args[0];        ctx->cp_cls_n       = (int)(intptr_t)args[1];
    ctx->cp_fld       = (jfieldID*)args[2];      ctx->cp_fld_n       = (int)(intptr_t)args[3];
    ctx->cp_mid       = (jmethodID*)args[4];     ctx->cp_mid_n       = (int)(intptr_t)args[5];
    ctx->cp_str       = (const char**)args[6];   ctx->cp_str_n       = (int)(intptr_t)args[7];
    ctx->cp_int       = (const jint*)args[8];    ctx->cp_int_n       = (int)(intptr_t)args[9];
    ctx->cp_mid_ac    = (const int*)args[10];    ctx->cp_mid_ac_n    = (int)(intptr_t)args[11];
    ctx->cp_mid_rt    = (const char*)args[12];   ctx->cp_mid_rt_n    = (int)(intptr_t)args[13];
    ctx->cp_mid_cls   = (jclass*)args[14];       ctx->cp_mid_cls_n   = (int)(intptr_t)args[15];
    ctx->cp_fld_rt    = (const char*)args[16];   ctx->cp_fld_rt_n    = (int)(intptr_t)args[17];
    ctx->cp_fld_cls   = (jclass*)args[18];       ctx->cp_fld_cls_n   = (int)(intptr_t)args[19];
    ctx->cp_cls_names = (const char**)args[20];  ctx->cp_cls_names_n = (int)(intptr_t)args[21];
    ctx->cp_indy_meta = (const char**)args[22];  ctx->cp_indy_n      = (int)(intptr_t)args[23];
    ctx->cp_indy_argc = (const char**)args[24];  ctx->cp_indy_argc_n = (int)(intptr_t)args[25];
    ctx->cp_indy_ret  = (const char*)args[26];   ctx->cp_indy_ret_n  = (int)(intptr_t)args[27];
    ctx->cp_long      = (const jlong*)args[28];  ctx->cp_long_n      = (int)(intptr_t)args[29];
    ctx->cp_double    = (const jdouble*)args[30];ctx->cp_double_n    = (int)(intptr_t)args[31];
    ctx->cp_float     = (const jfloat*)args[32]; ctx->cp_float_n     = (int)(intptr_t)args[33];
    ctx->ex_table     = (const kbox_ex_handler_t*)args[34];
    ctx->ex_n         = (int)(intptr_t)args[35];
    ctx->cp_mid_argt  = (const char**)args[36];
    ctx->cp_mid_argt_n= (ctx->cp_mid_argt != NULL) ? ctx->cp_mid_n : 0;
    ctx->env          = env;
    ctx->code         = bytecode;
    ctx->code_len     = (uint32_t)bc_len;
    ctx->max_locals   = max_locals;
    ctx->max_stack    = max_stack;
    ctx->sp           = 0;
    ctx->pc           = 0;
    ctx->mutable_code = mutable_code;
    ctx->v4.mutable_code = mutable_code;

    if (!kbox_v4_parse_header(&ctx->v4, bytecode, (uint32_t)bc_len) ||
        !kbox_v4_verify_crc(&ctx->v4)) {
        result.status = 2; free(ctx); return result;
    }

    int slot = 0;
    if (!is_static) {
        if (max_locals < 1) { result.status = 2; free(ctx); return result; }
        ctx->locals[slot++].ptr = receiver;
    }
    for (int i = 0; i < argc; i++) {
        const kbox_arg_t* a = &typed_args[i];
        int need = (a->tag == 'J' || a->tag == 'D') ? 2 : 1;
        if (a->raw_slots != need || slot + need > max_locals) {
            result.status = 2; free(ctx); return result;
        }
        switch (a->tag) {
        case 'Z': case 'B': case 'C': case 'S': case 'I': ctx->locals[slot++].i = a->value.i; break;
        case 'J': ctx->locals[slot++].l = a->value.l; slot++; break;
        case 'F': ctx->locals[slot++].f = a->value.f; break;
        case 'D': ctx->locals[slot++].d = a->value.d; slot++; break;
        case 'L': ctx->locals[slot++].ptr = a->value.ptr; break;
        default: result.status = 2; free(ctx); return result;
        }
    }

    kbox_interp_run(ctx);
    kbox_v4_erase(&ctx->v4);
    if (ctx->failed || ctx->v4.failed) {
        result.status = 2;
    } else if ((*env)->ExceptionCheck(env)) {
        result.status = 1;
    } else {
        result.status = 0;
        result.value = ctx->retval;
    }
    free(ctx);
    return result;
}
