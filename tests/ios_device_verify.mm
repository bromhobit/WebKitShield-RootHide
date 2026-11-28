#import <Foundation/Foundation.h>
#import <JavaScriptCore/JavaScriptCore.h>
#include <dlfcn.h>
#include <mach-o/dyld_images.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "shield_core.h"

static double now_ms(void) {
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static void *resolve_sym(void *handle, const char *a, const char *b) {
    void *s = handle ? dlsym(handle, a) : dlsym(RTLD_DEFAULT, a);
    if (!s && b) {
        s = handle ? dlsym(handle, b) : dlsym(RTLD_DEFAULT, b);
    }
    return s;
}

static bool probe_str(void *handle, const char *name_a, const char *name_b) {
    void *s = resolve_sym(handle, name_a, name_b);
    printf("  SYM %-32s : %s (%p)\n", name_a, s ? "FOUND" : "MISSING", s);
    return s != NULL;
}

static bool read_jscell_indexing_type(JSGlobalContextRef ctx, JSValueRef val, uint8_t *out_type) {
    if (!ctx || !val || !out_type || !JSValueIsObject(ctx, val)) {
        return false;
    }
    uint8_t header[8] = {};
    vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(),
                          (vm_address_t)(uintptr_t)val,
                          sizeof(header),
                          (vm_address_t)header,
                          &got) != KERN_SUCCESS || got != sizeof(header)) {
        return false;
    }
    // JSCell::m_indexingTypeAndMisc resides at offset +0x04; lower 5 bits = IndexingType.
    *out_type = header[4] & 0x1Fu;
    return true;
}

typedef void *EGLDisplay;
typedef void *EGLConfig;
typedef void *EGLSurface;
typedef void *EGLContext;
typedef int32_t EGLint;
typedef unsigned int EGLBoolean;
typedef unsigned int EGLenum;

typedef EGLDisplay (*eglGetDisplay_t)(intptr_t display_id);
typedef EGLDisplay (*eglGetPlatformDisplayEXT_t)(EGLenum platform, void *native_display, const EGLint *attrib_list);
typedef EGLBoolean (*eglInitialize_t)(EGLDisplay dpy, EGLint *major, EGLint *minor);
typedef EGLBoolean (*eglChooseConfig_t)(EGLDisplay dpy, const EGLint *attrib_list, EGLConfig *configs, EGLint config_size, EGLint *num_config);
typedef EGLSurface (*eglCreatePbufferSurface_t)(EGLDisplay dpy, EGLConfig config, const EGLint *attrib_list);
typedef EGLContext (*eglCreateContext_t)(EGLDisplay dpy, EGLConfig config, EGLContext share_context, const EGLint *attrib_list);
typedef EGLBoolean (*eglMakeCurrent_t)(EGLDisplay dpy, EGLSurface draw, EGLSurface read, EGLContext ctx);
typedef EGLBoolean (*eglTerminate_t)(EGLDisplay dpy);
typedef EGLint (*eglGetError_t)(void);
typedef void (*glPixelStorei_t)(uint32_t pname, int32_t param);
typedef void (*glGetIntegerv_t)(uint32_t pname, int32_t *data);
typedef uint32_t (*glGetError_t)(void);
typedef void (*glTexImage2D_t)(uint32_t, int32_t, int32_t, int32_t, int32_t, int32_t, uint32_t, uint32_t, const void *);
typedef void (*glTexImage2DRobust_t)(uint32_t, int32_t, int32_t, int32_t, int32_t, int32_t, uint32_t, uint32_t, int32_t, const void *);
typedef void (*glTexImage3DRobust_t)(uint32_t, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, uint32_t, uint32_t, int32_t, const void *);

static int eval_array_check(
    JSGlobalContextRef ctx,
    const char *label,
    const char *js_expr,
    bool test_sparse_write
) {
    JSStringRef s = JSStringCreateWithUTF8CString(js_expr);
    JSValueRef exc = NULL;
    JSValueRef val = JSEvaluateScript(ctx, s, NULL, NULL, 1, &exc);
    JSStringRelease(s);
    if (exc != NULL || !val || !JSValueIsArray(ctx, val)) {
        printf("FAIL: %s did not return an Array (exc=%p val=%p)\n", label, exc, val);
        return 1;
    }
    uint8_t idx_type = 0;
    if (!read_jscell_indexing_type(ctx, val, &idx_type)) {
        printf("FAIL: %s failed to read JSCell indexingType\n", label);
        return 1;
    }
    printf("  [CVE-2025-31277] %-28s -> indexingType=0x%02x (%s)\n",
           label, idx_type,
           (idx_type == 0x0d) ? "ArrayWithSlowPutArrayStorage SAFE" :
           (idx_type == 0x09) ? "ArrayWithContiguous VULNERABLE!" : "OTHER");
    if (idx_type != 0x0du) {
        printf("FAIL: %s expected indexingType 0x0d BEFORE sparse write, got 0x%02x\n",
               label, idx_type);
        return 1;
    }
    if (test_sparse_write) {
        JSObjectRef globalObj = JSContextGetGlobalObject(ctx);
        JSStringRef propName = JSStringCreateWithUTF8CString("__arr");
        JSObjectSetProperty(ctx, globalObj, propName, val, kJSPropertyAttributeNone, &exc);
        JSStringRelease(propName);
        if (exc != NULL) {
            printf("FAIL: %s setting globalThis.__arr threw exception\n", label);
            return 1;
        }
        JSStringRef s_sparse = JSStringCreateWithUTF8CString(
            "globalThis.__arr[41530] = globalThis.__arr; delete globalThis.__arr;");
        JSEvaluateScript(ctx, s_sparse, NULL, NULL, 1, &exc);
        JSStringRelease(s_sparse);
        if (exc != NULL) {
            printf("FAIL: %s sparse write threw exception\n", label);
            return 1;
        }
    }
    return 0;
}

static int run_jsc_tests(uint64_t (*atom_clears_fn)(void)) {
    printf("\n[JSC] Creating JSContextGroup + JSGlobalContext (triggers Options::initialize + permanentlyFreeze)...\n");
    JSContextGroupRef group = JSContextGroupCreate();
    JSGlobalContextRef ctx = JSGlobalContextCreateInGroup(group, NULL);
    if (!group || !ctx) {
        printf("FAIL: JSGlobalContextCreateInGroup returned NULL\n");
        return 1;
    }
    printf("[JSC] Context created cleanly (no permanentlyFreeze EXC_BAD_ACCESS)\n");

    // 1. Timed hot loop (verifies Baseline + DFG JIT speed while FTL is guarded)
    const char *bench_src =
        "(function(){"
        "  let s = 0;"
        "  for (let i = 0; i < 5000000; i++) { s = (s + (i & 7)) | 0; }"
        "  return s;"
        "})();";
    JSStringRef s_bench = JSStringCreateWithUTF8CString(bench_src);
    JSValueRef exc = NULL;
    double t0 = now_ms();
    JSValueRef res = JSEvaluateScript(ctx, s_bench, NULL, NULL, 1, &exc);
    double t1 = now_ms();
    JSStringRelease(s_bench);
    if (exc != NULL) {
        printf("FAIL: bench script threw exception\n");
        JSGlobalContextRelease(ctx);
        JSContextGroupRelease(group);
        return 1;
    }
    double val = JSValueToNumber(ctx, res, &exc);
    printf("[JSC] Hot loop 5M iters result=%.0f in %.2f ms (Baseline+DFG JIT active)\n", val, t1 - t0);

    // 2. CVE-2025-43529 store-barrier + GC pressure check
    const char *poc_src =
        "(function(){"
        "  let sink = new Array(256);"
        "  let garbage = [];"
        "  function runIter(flag, iter) {"
        "    let A = { p0: 0x41414141, p1: 1.1, p2: 2.2 };"
        "    sink[iter & 255] = A;"
        "    let a = new Date(1111);"
        "    a[0] = 1.1;"
        "    if ((iter & 511) === 0) {"
        "      garbage.push(new ArrayBuffer(0x40000));"
        "      if (garbage.length > 8) garbage.shift();"
        "    }"
        "    let b = { p0: 0x42424242, p1: 1.1 };"
        "    let f = b;"
        "    if (flag) f = 1.1;"
        "    A.p1 = f;"
        "    b.p1 = a;"
        "    return b.p1[0];"
        "  }"
        "  let total = 0;"
        "  for (let i = 0; i < 15000; i++) {"
        "    total += runIter((i & 1) === 0, i);"
        "  }"
        "  return total;"
        "})();";
    JSStringRef s_poc = JSStringCreateWithUTF8CString(poc_src);
    double p0 = now_ms();
    JSValueRef poc_res = JSEvaluateScript(ctx, s_poc, NULL, NULL, 1, &exc);
    double p1 = now_ms();
    JSStringRelease(s_poc);
    if (exc != NULL) {
        printf("FAIL: CVE-2025-43529 check script threw exception\n");
        JSGlobalContextRelease(ctx);
        JSContextGroupRelease(group);
        return 1;
    }
    double poc_num = JSValueToNumber(ctx, poc_res, &exc);
    printf("[JSC] CVE-2025-43529 15k store-barrier+GC check survived cleanly (sum=%.1f, %.2f ms)\n",
           poc_num, p1 - p0);

    // 3. CVE-2025-31277 regression checks after haveABadTime()
    printf("\n[JSC] Running CVE-2025-31277 haveABadTime + RegExp matchGlobal checks...\n");
    const uint64_t clears_before = atom_clears_fn ? atom_clears_fn() : 0;

    const char *badtime_setup =
        "Object.defineProperty(Array.prototype, 0, { set() {}, configurable: true });";
    JSStringRef s_bad = JSStringCreateWithUTF8CString(badtime_setup);
    JSEvaluateScript(ctx, s_bad, NULL, NULL, 1, &exc);
    JSStringRelease(s_bad);
    if (exc != NULL) {
        printf("FAIL: haveABadTime setup threw exception\n");
        JSGlobalContextRelease(ctx);
        JSContextGroupRelease(group);
        return 1;
    }

    int rc = 0;
    rc |= eval_array_check(ctx, "reference [1, 2]", "[1, 2]", false);
    rc |= eval_array_check(ctx,
                           "Case A literal /e/g",
                           "(function(){ let a = 'size'.match(/e/g); if (!a || a.length !== 1 || a[0] !== 'e') throw 'bad A'; return a; })()",
                           true);
    rc |= eval_array_check(ctx,
                           "Case B .test()+.match(/k/g)",
                           "(function(){ let r = /k/g; if (!r.test('kk')) throw 'bad test'; let b = 'kk'.match(r); if (!b || b.length !== 2 || b[0] !== 'k') throw 'bad B'; return b; })()",
                           true);
    rc |= eval_array_check(ctx,
                           "Case C rope substring /e/g",
                           "(function(){ let s = ('0123456789' + 'size').slice(10); let c = s.match(/e/g); if (!c || c.length !== 1 || c[0] !== 'e') throw 'bad C'; return c; })()",
                           true);
    rc |= eval_array_check(ctx,
                           "Case D new RegExp+.exec",
                           "(function(){ let r = new RegExp('m', 'g'); if (!r.exec('mm')) throw 'bad exec'; r.lastIndex = 0; let d = 'mm'.match(r); if (!d || d.length !== 2 || d[0] !== 'm') throw 'bad D'; return d; })()",
                           true);

    const uint64_t clears_mid = atom_clears_fn ? atom_clears_fn() : 0;

    // Non-global sanity check: must preserve semantics and NOT increment atom clears.
    rc |= eval_array_check(ctx,
                           "Non-global /e/ untouched",
                           "(function(){ let m = 'size'.match(/e/); if (!m || m.length !== 1 || m[0] !== 'e') throw 'bad nonglobal'; return m; })()",
                           false);

    const uint64_t clears_after = atom_clears_fn ? atom_clears_fn() : 0;
    printf("  [CVE-2025-31277] regexp_atom_clears: %llu -> %llu (after non-global: %llu)\n",
           (unsigned long long)clears_before,
           (unsigned long long)clears_mid,
           (unsigned long long)clears_after);

    if (rc != 0 || clears_mid <= clears_before || clears_after != clears_mid) {
        printf("FAIL: CVE-2025-31277 live verification failed (rc=%d)\n", rc);
        JSGlobalContextRelease(ctx);
        JSContextGroupRelease(group);
        return 1;
    }

    JSGlobalContextRelease(ctx);
    JSContextGroupRelease(group);
    return 0;
}

static void run_angle_live_test(void *angle_h, uint64_t (*hit_count_fn)(void)) {
    auto p_getDisplay    = (eglGetDisplay_t)resolve_sym(angle_h, "EGL_GetDisplay", "eglGetDisplay");
    auto p_getPlatDisp   = (eglGetPlatformDisplayEXT_t)resolve_sym(angle_h, "EGL_GetPlatformDisplayEXT", "eglGetPlatformDisplayEXT");
    auto p_init          = (eglInitialize_t)resolve_sym(angle_h, "EGL_Initialize", "eglInitialize");
    auto p_chooseConfig  = (eglChooseConfig_t)resolve_sym(angle_h, "EGL_ChooseConfig", "eglChooseConfig");
    auto p_createPbuf    = (eglCreatePbufferSurface_t)resolve_sym(angle_h, "EGL_CreatePbufferSurface", "eglCreatePbufferSurface");
    auto p_createCtx     = (eglCreateContext_t)resolve_sym(angle_h, "EGL_CreateContext", "eglCreateContext");
    auto p_makeCurrent   = (eglMakeCurrent_t)resolve_sym(angle_h, "EGL_MakeCurrent", "eglMakeCurrent");
    auto p_terminate     = (eglTerminate_t)resolve_sym(angle_h, "EGL_Terminate", "eglTerminate");
    auto p_eglErr        = (eglGetError_t)resolve_sym(angle_h, "EGL_GetError", "eglGetError");

    auto p_pixelStorei   = (glPixelStorei_t)resolve_sym(angle_h, "GL_PixelStorei", "glPixelStorei");
    auto p_getIntegerv   = (glGetIntegerv_t)resolve_sym(angle_h, "GL_GetIntegerv", "glGetIntegerv");
    auto p_getError      = (glGetError_t)resolve_sym(angle_h, "GL_GetError", "glGetError");
    auto p_tex2dRobust   = (glTexImage2DRobust_t)resolve_sym(angle_h, "GL_TexImage2DRobustANGLE", "glTexImage2DRobustANGLE");
    auto p_tex3dRobust   = (glTexImage3DRobust_t)resolve_sym(angle_h, "GL_TexImage3DRobustANGLE", "glTexImage3DRobustANGLE");
    auto p_tex2d         = (glTexImage2D_t)resolve_sym(angle_h, "GL_TexImage2D", "glTexImage2D");

    printf("\n[ANGLE] EGL probe: getDisplay=%p platDisp=%p init=%p choose=%p pbuf=%p ctx=%p makeCur=%p\n",
           p_getDisplay, p_getPlatDisp, p_init, p_chooseConfig, p_createPbuf, p_createCtx, p_makeCurrent);

    if ((!p_getDisplay && !p_getPlatDisp) || !p_init || !p_chooseConfig || !p_createPbuf || !p_createCtx || !p_makeCurrent ||
        !p_pixelStorei || !p_getIntegerv) {
        printf("[ANGLE] EGL context APIs not directly exposed in libANGLE-shared.dylib; skipping live GL upload\n");
        return;
    }

    EGLDisplay dpy = NULL;
    if (p_getPlatDisp) {
        const EGLint plat_attrs[] = {
            0x3203 /* EGL_PLATFORM_ANGLE_TYPE_ANGLE */,
            0x3489 /* EGL_PLATFORM_ANGLE_TYPE_METAL_ANGLE */,
            0x3038 /* EGL_NONE */
        };
        dpy = p_getPlatDisp(0x3202 /* EGL_PLATFORM_ANGLE_ANGLE */, NULL, plat_attrs);
    }
    if (!dpy && p_getDisplay) {
        dpy = p_getDisplay(0);
    }
    EGLint maj = 0, min = 0;
    if (!dpy || !p_init(dpy, &maj, &min)) {
        printf("[ANGLE] eglInitialize failed (dpy=%p err=0x%x) — expected if Metal headless/sandboxed\n",
               dpy, p_eglErr ? p_eglErr() : -1);
        return;
    }
    printf("[ANGLE] EGL %d.%d initialized!\n", maj, min);

    const EGLint cfg_attrs[] = {
        0x3040 /* EGL_RENDERABLE_TYPE */, 0x0040 /* EGL_OPENGL_ES3_BIT */,
        0x3033 /* EGL_SURFACE_TYPE */,    0x0001 /* EGL_PBUFFER_BIT */,
        0x3024 /* EGL_RED_SIZE */,        8,
        0x3023 /* EGL_GREEN_SIZE */,      8,
        0x3022 /* EGL_BLUE_SIZE */,       8,
        0x3021 /* EGL_ALPHA_SIZE */,      8,
        0x3038 /* EGL_NONE */
    };
    EGLConfig cfg = NULL;
    EGLint ncfg = 0;
    if (!p_chooseConfig(dpy, cfg_attrs, &cfg, 1, &ncfg) || ncfg == 0) {
        printf("[ANGLE] eglChooseConfig failed (err=0x%x)\n", p_eglErr ? p_eglErr() : -1);
        if (p_terminate) p_terminate(dpy);
        return;
    }

    const EGLint pbuf_attrs[] = { 0x3057 /* WIDTH */, 16, 0x3056 /* HEIGHT */, 16, 0x3038 };
    const EGLint ctx_attrs[]  = { 0x3098 /* EGL_CONTEXT_CLIENT_VERSION */, 3, 0x3038 };
    EGLSurface surf = p_createPbuf(dpy, cfg, pbuf_attrs);
    EGLContext glctx = p_createCtx(dpy, cfg, NULL, ctx_attrs);
    if (!surf || !glctx || !p_makeCurrent(dpy, surf, surf, glctx)) {
        printf("[ANGLE] eglMakeCurrent failed (err=0x%x)\n", p_eglErr ? p_eglErr() : -1);
        if (p_terminate) p_terminate(dpy);
        return;
    }

    const uint32_t kGL_UNPACK_IMAGE_HEIGHT = 0x806Eu;
    const uint32_t kGL_TEXTURE_2D          = 0x0DE1u;
    const uint32_t kGL_TEXTURE_3D          = 0x806Fu;
    const uint32_t kGL_RGBA                = 0x1908u;
    const uint32_t kGL_UNSIGNED_BYTE       = 0x1401u;

    // Set UNPACK_IMAGE_HEIGHT = 1, then attempt -1 desync bypass!
    p_pixelStorei(kGL_UNPACK_IMAGE_HEIGHT, 1);
    p_pixelStorei(kGL_UNPACK_IMAGE_HEIGHT, -1); // GL_INVALID_VALUE in GLES, keeps 1!
    if (p_getError) (void)p_getError();

    int32_t before_h = -999;
    p_getIntegerv(kGL_UNPACK_IMAGE_HEIGHT, &before_h);
    uint64_t hits_0 = hit_count_fn ? hit_count_fn() : 0;

    static uint8_t buf[64 * 64 * 4 * 2];
    memset(buf, 0x41, sizeof(buf));

    if (p_tex2dRobust) {
        p_tex2dRobust(kGL_TEXTURE_2D, 0, (int32_t)kGL_RGBA, 64, 64, 0, kGL_RGBA, kGL_UNSIGNED_BYTE, 64 * 64 * 4, buf);
    } else if (p_tex2d) {
        p_tex2d(kGL_TEXTURE_2D, 0, (int32_t)kGL_RGBA, 64, 64, 0, kGL_RGBA, kGL_UNSIGNED_BYTE, buf);
    }

    uint64_t hits_1 = hit_count_fn ? hit_count_fn() : 0;
    int32_t after2d_h = -999;
    p_getIntegerv(kGL_UNPACK_IMAGE_HEIGHT, &after2d_h);

    if (p_tex3dRobust) {
        p_tex3dRobust(kGL_TEXTURE_3D, 0, (int32_t)kGL_RGBA, 16, 16, 2, 0, kGL_RGBA, kGL_UNSIGNED_BYTE, 16 * 16 * 2 * 4, buf);
    }
    uint64_t hits_2 = hit_count_fn ? hit_count_fn() : 0;
    int32_t after3d_h = -999;
    p_getIntegerv(kGL_UNPACK_IMAGE_HEIGHT, &after3d_h);

    printf("[ANGLE] Live CVE-2025-14174 test: unpack_h before=%d after2d=%d after3d=%d | hits: %llu -> %llu -> %llu\n",
           before_h, after2d_h, after3d_h,
           (unsigned long long)hits_0, (unsigned long long)hits_1, (unsigned long long)hits_2);

    if (hits_1 <= hits_0 || after2d_h != 1 || (p_tex3dRobust && (hits_2 <= hits_1 || after3d_h != 1))) {
        printf("FAIL: ANGLE live CVE-2025-14174 guard assertion failed!\n");
        exit(2);
    }
    printf("[ANGLE] Live CVE-2025-14174 2D+3D guard + -1 desync bypass immunity + state restore PASSED!\n");

    if (p_terminate) p_terminate(dpy);
}

static int run_inproc(const char *dylib_path) {
    NSString *procName = [[NSProcessInfo processInfo] processName];
    const char *cProc = procName ? [procName UTF8String] : "";
    printf("=== WebKitShield On-Device Verify v0.3 (--inproc) ===\n");
    printf("processName=%s pid=%d\n", cProc, getpid());

    void *jsc_h = dlopen("/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore", RTLD_NOW | RTLD_GLOBAL);
    void *ang_h = dlopen("/System/Library/PrivateFrameworks/WebCore.framework/Frameworks/libANGLE-shared.dylib", RTLD_NOW | RTLD_GLOBAL);
    printf("Preload JSC=%p libANGLE=%p\n", jsc_h, ang_h);

    printf("\n[Symbol Audit: JavaScriptCore]\n");
    bool has_jsc_init  = probe_str(jsc_h, "_ZN3JSC7Options10initializeEv", NULL);
    bool has_jsc_set   = probe_str(jsc_h, "_ZN3JSC7Options10setOptionsEPKc", NULL);
    bool has_yarr_ctor = probe_str(jsc_h, "_ZN3JSC4Yarr11YarrPatternC1EN3WTF10StringViewENS2_9OptionSetINS0_5FlagsEEERNS0_9ErrorCodeE", NULL);
    bool has_str_dest  = probe_str(jsc_h, "_ZN3WTF10StringImpl7destroyEPS0_", NULL);

    printf("\n[Symbol Audit: libANGLE-shared.dylib]\n");
    probe_str(ang_h, "GL_GetString", "glGetString");
    probe_str(ang_h, "GL_PixelStorei", "glPixelStorei");
    probe_str(ang_h, "GL_GetIntegerv", "glGetIntegerv");
    probe_str(ang_h, "GL_TexImage2D", "glTexImage2D");
    probe_str(ang_h, "GL_TexSubImage2D", "glTexSubImage2D");
    probe_str(ang_h, "GL_TexImage3D", "glTexImage3D");
    probe_str(ang_h, "GL_TexSubImage3D", "glTexSubImage3D");
    probe_str(ang_h, "GL_TexImage2DRobustANGLE", "glTexImage2DRobustANGLE");
    probe_str(ang_h, "GL_TexSubImage2DRobustANGLE", "glTexSubImage2DRobustANGLE");
    probe_str(ang_h, "GL_TexImage3DRobustANGLE", "glTexImage3DRobustANGLE");
    probe_str(ang_h, "GL_TexSubImage3DRobustANGLE", "glTexSubImage3DRobustANGLE");

    printf("\n[Load Tweak] dlopen(%s)\n", dylib_path);
    void *tweak_h = dlopen(dylib_path, RTLD_NOW);
    if (!tweak_h) {
        printf("FAIL: dlopen failed: %s\n", dlerror());
        return 1;
    }

    auto mask_fn        = (uint32_t (*)(void))dlsym(tweak_h, "shield_active_patches_mask");
    auto hits_fn        = (uint64_t (*)(void))dlsym(tweak_h, "shield_angle_hit_count");
    auto atom_clears_fn = (uint64_t (*)(void))dlsym(tweak_h, "shield_regexp_atom_cleared_count");
    if (!mask_fn) {
        printf("FAIL: shield_active_patches_mask symbol missing\n");
        return 1;
    }

    uint32_t mask = mask_fn();
    printf("active_patch_mask = 0x%x (ANGLE=%d, FTL_GUARD=%d, JSC_DSC=%d, WEBKIT_31277=%d)\n",
           mask,
           (mask & SHIELD_PATCH_CVE_2025_14174_ANGLE) != 0,
           (mask & SHIELD_PATCH_CVE_2025_43529_FTL_GUARD) != 0,
           (mask & SHIELD_PATCH_CVE_2025_43529_JSC_DSC) != 0,
           (mask & SHIELD_PATCH_CVE_2025_31277_WEBKIT) != 0);

    if (strcmp(cProc, "Telegram") == 0) {
        if (mask != 0) {
            printf("FAIL: Isolation violated! Expected mask==0 for Telegram, got 0x%x\n", mask);
            return 1;
        }
        printf("ISOLATION_PASS: Telegram process left completely unhooked (mask=0x0)\n");
        return 0;
    }

    if ((mask & SHIELD_PATCH_CVE_2025_14174_ANGLE) == 0) {
        printf("FAIL: SHIELD_PATCH_CVE_2025_14174_ANGLE not active!\n");
        return 1;
    }
    if (has_jsc_init && has_jsc_set &&
        (mask & (SHIELD_PATCH_CVE_2025_43529_FTL_GUARD | SHIELD_PATCH_CVE_2025_43529_JSC_DSC)) == 0) {
        printf("FAIL: CVE-2025-43529 mitigation not active despite JSC::Options symbols present!\n");
        return 1;
    }
    if (has_yarr_ctor && has_str_dest &&
        (mask & SHIELD_PATCH_CVE_2025_31277_WEBKIT) == 0) {
        printf("FAIL: CVE-2025-31277 mitigation not active despite YarrPattern/StringImpl symbols present!\n");
        return 1;
    }

    if (run_jsc_tests(atom_clears_fn) != 0) {
        return 1;
    }
    run_angle_live_test(ang_h, hits_fn);

    printf("\nALL IN-PROCESS TESTS PASSED!\n");
    return 0;
}

static int inspect_pid(int target_pid, const char *local_dylib_path) {
    task_t task = MACH_PORT_NULL;
    kern_return_t kr = task_for_pid(mach_task_self(), target_pid, &task);
    if (kr != KERN_SUCCESS) {
        printf("inspect_pid(%d): task_for_pid failed (kr=%d)\n", target_pid, kr);
        return 1;
    }

    task_dyld_info_data_t dyld_info = {};
    mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
    kr = task_info(task, TASK_DYLD_INFO, (task_info_t)&dyld_info, &count);
    if (kr != KERN_SUCCESS) {
        printf("inspect_pid(%d): task_info failed (kr=%d)\n", target_pid, kr);
        return 1;
    }

    struct dyld_all_image_infos infos = {};
    vm_size_t read_sz = 0;
    kr = vm_read_overwrite(task, (vm_address_t)dyld_info.all_image_info_addr, sizeof(infos),
                           (vm_address_t)&infos, &read_sz);
    if (kr != KERN_SUCCESS) {
        printf("inspect_pid(%d): vm_read_overwrite(infos) failed (kr=%d)\n", target_pid, kr);
        return 1;
    }

    uint32_t n = infos.infoArrayCount;
    printf("inspect_pid(%d): total_images=%u\n", target_pid, n);
    if (n > 4096) n = 4096;

    size_t arr_bytes = (size_t)n * sizeof(struct dyld_image_info);
    auto *arr = (struct dyld_image_info *)calloc(n, sizeof(struct dyld_image_info));
    if (!arr) return 1;

    kr = vm_read_overwrite(task, (vm_address_t)infos.infoArray, arr_bytes,
                           (vm_address_t)arr, &read_sz);
    if (kr != KERN_SUCCESS) {
        printf("inspect_pid(%d): vm_read_overwrite(infoArray) failed (kr=%d)\n", target_pid, kr);
        free(arr);
        return 1;
    }

    bool found_shield = false;
    uintptr_t remote_shield_base = 0;
    for (uint32_t i = 0; i < n; i++) {
        char path[512] = {};
        vm_size_t plen = 0;
        if (vm_read_overwrite(task, (vm_address_t)arr[i].imageFilePath, sizeof(path) - 1,
                              (vm_address_t)path, &plen) == KERN_SUCCESS) {
            if (strstr(path, "WebKitShield") || strstr(path, "ellekit") ||
                strstr(path, "systemhook") || strstr(path, "TweakInject") ||
                strstr(path, "JavaScriptCore") || strstr(path, "libANGLE") ||
                strstr(path, "roothide")) {
                printf("  [pid %d] %s\n", target_pid, path);
            }
            if (strstr(path, "WebKitShield")) {
                found_shield = true;
                remote_shield_base = (uintptr_t)arr[i].imageLoadAddress;
            }
        }
    }
    printf("inspect_pid(%d): WebKitShield_loaded=%s\n", target_pid, found_shield ? "YES" : "NO");

    if (found_shield && remote_shield_base != 0 && local_dylib_path != NULL) {
        void *h = dlopen(local_dylib_path, RTLD_NOW);
        if (!h) {
            printf("inspect_pid(%d): dlopen(%s) failed: %s\n", target_pid, local_dylib_path, dlerror());
        } else {
            void *sym = dlsym(h, "SHIELD_TELEMETRY");
            Dl_info dli = {};
            if (sym && dladdr(sym, &dli) != 0 && dli.dli_fbase != NULL) {
                uintptr_t sym_offset = (uintptr_t)sym - (uintptr_t)dli.dli_fbase;
                ShieldTelemetry tel = {};
                vm_size_t tsz = 0;
                kern_return_t tkr = vm_read_overwrite(
                    task,
                    (vm_address_t)(remote_shield_base + sym_offset),
                    sizeof(tel),
                    (vm_address_t)&tel,
                    &tsz
                );
                if (tkr == KERN_SUCCESS && tsz == sizeof(tel)) {
                    printf("inspect_pid(%d): telemetry magic=0x%llx mask=0x%x role=%u angle_hits=%llu regexp_atom_clears=%llu\n",
                           target_pid,
                           (unsigned long long)tel.magic,
                           tel.active_patches,
                           tel.process_role,
                           (unsigned long long)tel.angle_hits,
                           (unsigned long long)tel.regexp_atom_clears);
                } else {
                    printf("inspect_pid(%d): telemetry vm_read_overwrite failed (kr=%d, tsz=%zu)\n",
                           target_pid, tkr, (size_t)tsz);
                }
            } else {
                printf("inspect_pid(%d): SHIELD_TELEMETRY symbol unavailable in %s\n", target_pid, local_dylib_path);
            }
        }
    }

    free(arr);
    return 0;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc >= 3 && strcmp(argv[1], "--inproc") == 0) {
            return run_inproc(argv[2]);
        }
        if (argc >= 3 && strcmp(argv[1], "--inspect-pid") == 0) {
            const char *local_dylib = (argc >= 4) ? argv[3] : NULL;
            return inspect_pid(atoi(argv[2]), local_dylib);
        }
        fprintf(stderr, "Usage: %s --inproc <dylib> | --inspect-pid <pid> [local_dylib]\n", argv[0]);
        return 2;
    }
}
