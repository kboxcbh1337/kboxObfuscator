/* Tests include the production interpreter: no copied arithmetic implementation. */
#include "../../main/resources/kbox_jnic_interp_v3.c"

JNIEXPORT jlong JNICALL Java_com_kbox_core_verification_NativeSemanticsRegression_eval
  (JNIEnv* env, jclass cls, jint op, jlong a, jlong b) {
    kbox_ctx_t ctx; memset(&ctx, 0, sizeof(ctx)); ctx.env = env; ctx.sp = 2;
    (void)cls;
    if (op == K_LADD || op == K_LSUB || op == K_LMUL || op == K_LDIV || op == K_LREM
            || op == K_LNEG || op == K_LSHL || op == K_LSHR || op == K_LUSHR) {
        ctx.stack[0].j = a; ctx.stack[1].j = b;
        if (op == K_LSHL || op == K_LSHR || op == K_LUSHR) ctx.stack[1].i = (jint)b;
        if (op == K_LNEG) ctx.sp = 1;
        if (!g_table_init) kbox_init_table();
        ((ctx_handler_t)g_insn_table[op])(&ctx);
        return ctx.stack[0].j;
    }
    ctx.stack[0].i = (jint)a; ctx.stack[1].i = (jint)b;
    if (op == K_INEG) ctx.sp = 1;
    if (!g_table_init) kbox_init_table();
    ((ctx_handler_t)g_insn_table[op])(&ctx);
    return ctx.stack[0].i;
}

JNIEXPORT jlong JNICALL Java_com_kbox_core_verification_NativeSemanticsRegression_convert
  (JNIEnv* env, jclass cls, jint op, jdouble x) {
    kbox_ctx_t ctx; memset(&ctx, 0, sizeof(ctx)); ctx.env = env; ctx.sp = 1; (void)cls;
    if (op == K_F2I || op == K_F2L) ctx.stack[0].f = (jfloat)x;
    else ctx.stack[0].d = x;
    if (!g_table_init) kbox_init_table();
    ((ctx_handler_t)g_insn_table[op])(&ctx);
    return op == K_F2I || op == K_D2I ? ctx.stack[0].i : ctx.stack[0].j;
}

JNIEXPORT void JNICALL Java_com_kbox_core_verification_NativeSemanticsRegression_monitor
  (JNIEnv* env, jclass cls, jobject obj, jboolean exitOnly) {
    kbox_ctx_t ctx; memset(&ctx, 0, sizeof(ctx)); ctx.env = env; ctx.sp = 1;
    ctx.stack[0].ptr = obj; (void)cls;
    if (exitOnly) fn_MONITOREXIT(&ctx);
    else {
        fn_MONITORENTER(&ctx);
        if (!(*env)->ExceptionCheck(env)) { ctx.sp = 1; fn_MONITOREXIT(&ctx); }
    }
}

JNIEXPORT jint JNICALL Java_com_kbox_core_verification_NativeSemanticsRegression_caughtMonitorNull
  (JNIEnv* env, jclass cls) {
    const uint8_t code[] = {K_ACONST_NULL,K_MONITORENTER,K_RETURN,K_POP,K_ICONST_5,K_IRETURN};
    const kbox_ex_handler_t ex = {0,2,3,KBOX_CATCH_ALL};
    kbox_ctx_t ctx; memset(&ctx, 0, sizeof(ctx)); ctx.env = env; (void)cls;
    ctx.code = code; ctx.code_len = sizeof(code); ctx.ex_table = &ex; ctx.ex_n = 1;
    if (!g_table_init) kbox_init_table();
    g_debugged = 0;
    kbox_interp_run(&ctx);
    return ctx.retval.i;
}
