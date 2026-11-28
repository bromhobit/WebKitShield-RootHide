#import <Foundation/Foundation.h>
#include <dispatch/dispatch.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <os/log.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "pac_helpers.h"
#include "shield_core.h"

extern bool shield_mach_header_matches_suffix(const struct mach_header *mh, const char *suffix);
extern bool shield_is_image_loaded(const char *image_suffix);
extern void shield_dyld_set_in_callback(bool in_callback);
extern void *shield_resolve_exported_symbol_default(const char *symbol_name);
extern void *shield_resolve_exported_symbol(const char *image_suffix, const char *symbol_name);
extern os_log_t shield_log(void);

// OpenGL ES 3.0 constants
static const uint32_t kGL_VERSION                     = 0x1F02u;
static const uint32_t kGL_UNPACK_SKIP_IMAGES          = 0x806Du;
static const uint32_t kGL_UNPACK_IMAGE_HEIGHT         = 0x806Eu;
static const uint32_t kGL_PIXEL_UNPACK_BUFFER_BINDING = 0x88EFu;
static const char    *kAngleImageSuffix               = "/libANGLE-shared.dylib";

typedef const unsigned char *(*glGetString_t)(uint32_t name);
typedef void (*glPixelStorei_t)(uint32_t pname, int32_t param);
typedef void (*glGetIntegerv_t)(uint32_t pname, int32_t *data);

typedef void (*glTexImage2D_t)(
    uint32_t target, int32_t level, int32_t internalformat,
    int32_t width, int32_t height, int32_t border,
    uint32_t format, uint32_t type, const void *pixels);
typedef void (*glTexSubImage2D_t)(
    uint32_t target, int32_t level,
    int32_t xoffset, int32_t yoffset,
    int32_t width, int32_t height,
    uint32_t format, uint32_t type, const void *pixels);
typedef void (*glTexImage3D_t)(
    uint32_t target, int32_t level, int32_t internalformat,
    int32_t width, int32_t height, int32_t depth, int32_t border,
    uint32_t format, uint32_t type, const void *pixels);
typedef void (*glTexSubImage3D_t)(
    uint32_t target, int32_t level,
    int32_t xoffset, int32_t yoffset, int32_t zoffset,
    int32_t width, int32_t height, int32_t depth,
    uint32_t format, uint32_t type, const void *pixels);

typedef void (*glTexImage2DRobustANGLE_t)(
    uint32_t target, int32_t level, int32_t internalformat,
    int32_t width, int32_t height, int32_t border,
    uint32_t format, uint32_t type, int32_t bufSize, const void *pixels);
typedef void (*glTexSubImage2DRobustANGLE_t)(
    uint32_t target, int32_t level,
    int32_t xoffset, int32_t yoffset,
    int32_t width, int32_t height,
    uint32_t format, uint32_t type, int32_t bufSize, const void *pixels);
typedef void (*glTexImage3DRobustANGLE_t)(
    uint32_t target, int32_t level, int32_t internalformat,
    int32_t width, int32_t height, int32_t depth, int32_t border,
    uint32_t format, uint32_t type, int32_t bufSize, const void *pixels);
typedef void (*glTexSubImage3DRobustANGLE_t)(
    uint32_t target, int32_t level,
    int32_t xoffset, int32_t yoffset, int32_t zoffset,
    int32_t width, int32_t height, int32_t depth,
    uint32_t format, uint32_t type, int32_t bufSize, const void *pixels);

// Resolved helper entry points (NEVER hooked; only called to query/clamp/restore state).
static glGetString_t   orig_glGetString   = NULL;
static glPixelStorei_t orig_glPixelStorei = NULL;
static glGetIntegerv_t orig_glGetIntegerv = NULL;

// Separate trampoline slots [0]=GL_* and [1]=gl* so distinct non-aliased entry points
// never clobber each other's original trampoline.
static glTexImage2D_t              orig_texImage2D[2]              = { NULL, NULL };
static glTexSubImage2D_t           orig_texSubImage2D[2]           = { NULL, NULL };
static glTexImage3D_t              orig_texImage3D[2]              = { NULL, NULL };
static glTexSubImage3D_t           orig_texSubImage3D[2]           = { NULL, NULL };
static glTexImage2DRobustANGLE_t   orig_texImage2DRobust[2]        = { NULL, NULL };
static glTexSubImage2DRobustANGLE_t orig_texSubImage2DRobust[2]    = { NULL, NULL };
static glTexImage3DRobustANGLE_t   orig_texImage3DRobust[2]        = { NULL, NULL };
static glTexSubImage3DRobustANGLE_t orig_texSubImage3DRobust[2]    = { NULL, NULL };

static atomic_bool g_angle_hooks_installed      = false;
static atomic_bool g_angle_async_retry_scheduled = false;

// Re-entrancy guard prevents double-clamping or corrupting saved state when
// gl* forwards internally into GL_*.
#ifdef __cplusplus
static thread_local bool tls_in_angle_guard = false;
#else
static _Thread_local bool tls_in_angle_guard = false;
#endif

static inline bool upload_has_pixel_source(const void *pixels) {
    if (pixels != NULL) {
        return true;
    }
    if (orig_glGetIntegerv != NULL) {
        int32_t pbo = 0;
        orig_glGetIntegerv(kGL_PIXEL_UNPACK_BUFFER_BINDING, &pbo);
        return pbo != 0;
    }
    return false;
}

template <typename CallOrigFn>
static inline void run_with_angle_upload_guard(
    const char *fn_name,
    int32_t width,
    int32_t height,
    int32_t depth,
    const void *pixels,
    bool is_3d_cmd,
    CallOrigFn &&call_orig
) {
    if (tls_in_angle_guard) {
        call_orig();
        return;
    }

    tls_in_angle_guard = true;

    // Only ES 3.x / WebGL 2 contexts support GL_UNPACK_IMAGE_HEIGHT / GL_UNPACK_SKIP_IMAGES / PBO queries.
    // Skipping ES 2.0 / WebGL 1 and missing current contexts avoids spuriously
    // dirtying glGetError() with GL_INVALID_ENUM / GL_INVALID_OPERATION.
    if (orig_glGetString != NULL) {
        const char *gl_ver = (const char *)orig_glGetString(kGL_VERSION);
        if (gl_ver == NULL || !shield_angle_supports_unpack_queries(gl_ver)) {
            call_orig();
            tls_in_angle_guard = false;
            return;
        }
    }

    const bool has_pixels = upload_has_pixel_source(pixels);
    int32_t actual_unpack_h = -1;
    if (orig_glGetIntegerv != NULL) {
        orig_glGetIntegerv(kGL_UNPACK_IMAGE_HEIGHT, &actual_unpack_h);
    }
    int32_t actual_skip_images = 0;
    if (!is_3d_cmd) {
        actual_skip_images = -1;
        if (orig_glGetIntegerv != NULL) {
            orig_glGetIntegerv(kGL_UNPACK_SKIP_IMAGES, &actual_skip_images);
        }
    }

    const ShieldAngleGuardDecision decision = shield_angle_evaluate_upload(
        width,
        height,
        depth,
        actual_unpack_h,
        actual_skip_images,
        has_pixels,
        is_3d_cmd
    );

    if (decision.action == SHIELD_ANGLE_REJECT_INVALID_VALUE) {
        os_log_fault(shield_log(),
                     "[CVE-2025-14174] Blocked invalid %{public}s (dims=%dx%dx%d, unpack_h=%d, skip_img=%d, is_3d=%d)",
                     fn_name, width, height, depth, actual_unpack_h, actual_skip_images, (int)is_3d_cmd);
        tls_in_angle_guard = false;
        return;
    }

    if (decision.action == SHIELD_ANGLE_CLAMP_UNPACK_IMG_HEIGHT) {
        if (orig_glPixelStorei != NULL) {
            os_log(shield_log(),
                   "[CVE-2025-14174] Normalized 2D unpack state in %{public}s (dims=%dx%d, img_h=%d->0 [%d], skip_img=%d->0 [%d])",
                   fn_name,
                   width,
                   height,
                   decision.saved_unpack_image_height,
                   (int)decision.clamp_image_height,
                   decision.saved_unpack_skip_images,
                   (int)decision.clamp_skip_images);
            if (decision.clamp_image_height) {
                orig_glPixelStorei(kGL_UNPACK_IMAGE_HEIGHT, decision.clamped_height);
            }
            if (decision.clamp_skip_images) {
                orig_glPixelStorei(kGL_UNPACK_SKIP_IMAGES, 0);
            }
            call_orig();
            if (decision.clamp_image_height) {
                orig_glPixelStorei(kGL_UNPACK_IMAGE_HEIGHT, decision.saved_unpack_image_height);
            }
            if (decision.clamp_skip_images) {
                orig_glPixelStorei(kGL_UNPACK_SKIP_IMAGES, decision.saved_unpack_skip_images);
            }
        } else {
            os_log_fault(shield_log(),
                         "[CVE-2025-14174] Blocked %{public}s: missing glPixelStorei to normalize 2D unpack state",
                         fn_name);
        }
        tls_in_angle_guard = false;
        return;
    }

    call_orig();
    tls_in_angle_guard = false;
}

template <int Slot>
static void hooked_texImage2D(
    uint32_t target, int32_t level, int32_t internalformat,
    int32_t width, int32_t height, int32_t border,
    uint32_t format, uint32_t type, const void *pixels
) {
    run_with_angle_upload_guard("TexImage2D", width, height, 1, pixels, false, [&] {
        if (orig_texImage2D[Slot] != NULL) {
            orig_texImage2D[Slot](target, level, internalformat, width, height, border, format, type, pixels);
        }
    });
}

template <int Slot>
static void hooked_texSubImage2D(
    uint32_t target, int32_t level,
    int32_t xoffset, int32_t yoffset,
    int32_t width, int32_t height,
    uint32_t format, uint32_t type, const void *pixels
) {
    run_with_angle_upload_guard("TexSubImage2D", width, height, 1, pixels, false, [&] {
        if (orig_texSubImage2D[Slot] != NULL) {
            orig_texSubImage2D[Slot](target, level, xoffset, yoffset, width, height, format, type, pixels);
        }
    });
}

template <int Slot>
static void hooked_texImage3D(
    uint32_t target, int32_t level, int32_t internalformat,
    int32_t width, int32_t height, int32_t depth, int32_t border,
    uint32_t format, uint32_t type, const void *pixels
) {
    run_with_angle_upload_guard("TexImage3D", width, height, depth, pixels, true, [&] {
        if (orig_texImage3D[Slot] != NULL) {
            orig_texImage3D[Slot](target, level, internalformat, width, height, depth, border, format, type, pixels);
        }
    });
}

template <int Slot>
static void hooked_texSubImage3D(
    uint32_t target, int32_t level,
    int32_t xoffset, int32_t yoffset, int32_t zoffset,
    int32_t width, int32_t height, int32_t depth,
    uint32_t format, uint32_t type, const void *pixels
) {
    run_with_angle_upload_guard("TexSubImage3D", width, height, depth, pixels, true, [&] {
        if (orig_texSubImage3D[Slot] != NULL) {
            orig_texSubImage3D[Slot](target, level, xoffset, yoffset, zoffset, width, height, depth, format, type, pixels);
        }
    });
}

template <int Slot>
static void hooked_texImage2DRobust(
    uint32_t target, int32_t level, int32_t internalformat,
    int32_t width, int32_t height, int32_t border,
    uint32_t format, uint32_t type, int32_t bufSize, const void *pixels
) {
    run_with_angle_upload_guard("TexImage2DRobustANGLE", width, height, 1, pixels, false, [&] {
        if (orig_texImage2DRobust[Slot] != NULL) {
            orig_texImage2DRobust[Slot](target, level, internalformat, width, height, border, format, type, bufSize, pixels);
        }
    });
}

template <int Slot>
static void hooked_texSubImage2DRobust(
    uint32_t target, int32_t level,
    int32_t xoffset, int32_t yoffset,
    int32_t width, int32_t height,
    uint32_t format, uint32_t type, int32_t bufSize, const void *pixels
) {
    run_with_angle_upload_guard("TexSubImage2DRobustANGLE", width, height, 1, pixels, false, [&] {
        if (orig_texSubImage2DRobust[Slot] != NULL) {
            orig_texSubImage2DRobust[Slot](target, level, xoffset, yoffset, width, height, format, type, bufSize, pixels);
        }
    });
}

template <int Slot>
static void hooked_texImage3DRobust(
    uint32_t target, int32_t level, int32_t internalformat,
    int32_t width, int32_t height, int32_t depth, int32_t border,
    uint32_t format, uint32_t type, int32_t bufSize, const void *pixels
) {
    run_with_angle_upload_guard("TexImage3DRobustANGLE", width, height, depth, pixels, true, [&] {
        if (orig_texImage3DRobust[Slot] != NULL) {
            orig_texImage3DRobust[Slot](target, level, internalformat, width, height, depth, border, format, type, bufSize, pixels);
        }
    });
}

template <int Slot>
static void hooked_texSubImage3DRobust(
    uint32_t target, int32_t level,
    int32_t xoffset, int32_t yoffset, int32_t zoffset,
    int32_t width, int32_t height, int32_t depth,
    uint32_t format, uint32_t type, int32_t bufSize, const void *pixels
) {
    run_with_angle_upload_guard("TexSubImage3DRobustANGLE", width, height, depth, pixels, true, [&] {
        if (orig_texSubImage3DRobust[Slot] != NULL) {
            orig_texSubImage3DRobust[Slot](target, level, xoffset, yoffset, zoffset, width, height, depth, format, type, bufSize, pixels);
        }
    });
}

typedef struct {
    const char *name_upper;
    const char *name_lower;
    void       *repl_upper;
    void      **orig_upper;
    void       *repl_lower;
    void      **orig_lower;
} AnglePairHookSpec;

static const AnglePairHookSpec kAngleUploadSpecs[8] = {
    {
        "GL_TexImage2D", "glTexImage2D",
        (void *)&hooked_texImage2D<0>, (void **)&orig_texImage2D[0],
        (void *)&hooked_texImage2D<1>, (void **)&orig_texImage2D[1],
    },
    {
        "GL_TexSubImage2D", "glTexSubImage2D",
        (void *)&hooked_texSubImage2D<0>, (void **)&orig_texSubImage2D[0],
        (void *)&hooked_texSubImage2D<1>, (void **)&orig_texSubImage2D[1],
    },
    {
        "GL_TexImage3D", "glTexImage3D",
        (void *)&hooked_texImage3D<0>, (void **)&orig_texImage3D[0],
        (void *)&hooked_texImage3D<1>, (void **)&orig_texImage3D[1],
    },
    {
        "GL_TexSubImage3D", "glTexSubImage3D",
        (void *)&hooked_texSubImage3D<0>, (void **)&orig_texSubImage3D[0],
        (void *)&hooked_texSubImage3D<1>, (void **)&orig_texSubImage3D[1],
    },
    {
        "GL_TexImage2DRobustANGLE", "glTexImage2DRobustANGLE",
        (void *)&hooked_texImage2DRobust<0>, (void **)&orig_texImage2DRobust[0],
        (void *)&hooked_texImage2DRobust<1>, (void **)&orig_texImage2DRobust[1],
    },
    {
        "GL_TexSubImage2DRobustANGLE", "glTexSubImage2DRobustANGLE",
        (void *)&hooked_texSubImage2DRobust<0>, (void **)&orig_texSubImage2DRobust[0],
        (void *)&hooked_texSubImage2DRobust<1>, (void **)&orig_texSubImage2DRobust[1],
    },
    {
        "GL_TexImage3DRobustANGLE", "glTexImage3DRobustANGLE",
        (void *)&hooked_texImage3DRobust<0>, (void **)&orig_texImage3DRobust[0],
        (void *)&hooked_texImage3DRobust<1>, (void **)&orig_texImage3DRobust[1],
    },
    {
        "GL_TexSubImage3DRobustANGLE", "glTexSubImage3DRobustANGLE",
        (void *)&hooked_texSubImage3DRobust<0>, (void **)&orig_texSubImage3DRobust[0],
        (void *)&hooked_texSubImage3DRobust<1>, (void **)&orig_texSubImage3DRobust[1],
    },
};

static inline void *resolve_angle_symbol(bool from_dyld_callback, const char *symbol_name) {
    if (from_dyld_callback) {
        return shield_resolve_exported_symbol_default(symbol_name);
    }
    return shield_resolve_exported_symbol(kAngleImageSuffix, symbol_name);
}

static void try_install_angle_hooks_now(bool from_dyld_callback) {
    if (atomic_load(&g_angle_hooks_installed)) {
        return;
    }

    // Outside dyld add_image callbacks, bail in a single pass if libANGLE isn't loaded yet
    // instead of probing 18 symbols across every loaded image.
    if (!from_dyld_callback && !shield_is_image_loaded(kAngleImageSuffix)) {
        return;
    }

    void *sym_get_str = resolve_angle_symbol(from_dyld_callback, "GL_GetString");
    if (sym_get_str == NULL) {
        sym_get_str = resolve_angle_symbol(from_dyld_callback, "glGetString");
    }

    void *sym_pixel_store = resolve_angle_symbol(from_dyld_callback, "GL_PixelStorei");
    if (sym_pixel_store == NULL) {
        sym_pixel_store = resolve_angle_symbol(from_dyld_callback, "glPixelStorei");
    }

    void *sym_get_int = resolve_angle_symbol(from_dyld_callback, "GL_GetIntegerv");
    if (sym_get_int == NULL) {
        sym_get_int = resolve_angle_symbol(from_dyld_callback, "glGetIntegerv");
    }

    void *resolved_upper[8] = {};
    void *resolved_lower[8] = {};
    bool has_any_upload = false;
    for (size_t i = 0; i < 8; i++) {
        resolved_upper[i] = resolve_angle_symbol(from_dyld_callback, kAngleUploadSpecs[i].name_upper);
        resolved_lower[i] = resolve_angle_symbol(from_dyld_callback, kAngleUploadSpecs[i].name_lower);
        if (resolved_upper[i] != NULL || resolved_lower[i] != NULL) {
            has_any_upload = true;
        }
    }

    if (sym_get_str == NULL || sym_pixel_store == NULL || sym_get_int == NULL || !has_any_upload) {
        if (from_dyld_callback) {
            bool retry_expected = false;
            if (atomic_compare_exchange_strong(&g_angle_async_retry_scheduled, &retry_expected, true)) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    try_install_angle_hooks_now(false);
                });
            }
        }
        return;
    }

    bool expected = false;
    if (!atomic_compare_exchange_strong(&g_angle_hooks_installed, &expected, true)) {
        return;
    }

    // Set state helper pointers BEFORE installing upload hooks so hooks can immediately
    // check GL_VERSION, query GL_UNPACK_IMAGE_HEIGHT / PBO binding, and clamp/restore.
    orig_glGetString   = (glGetString_t)sym_get_str;
    orig_glPixelStorei = (glPixelStorei_t)sym_pixel_store;
    orig_glGetIntegerv = (glGetIntegerv_t)sym_get_int;

    size_t hooked_count = 0;
    bool all_ok = true;
    for (size_t i = 0; i < 8; i++) {
        void *sym_u = resolved_upper[i];
        void *sym_l = resolved_lower[i];

        if (sym_u != NULL) {
            if (shield_hook_function(sym_u, kAngleUploadSpecs[i].repl_upper, kAngleUploadSpecs[i].orig_upper)) {
                hooked_count++;
            } else {
                all_ok = false;
            }
        }

        if (sym_l != NULL) {
            const bool aliases_upper =
                (sym_u != NULL) &&
                (SHIELD_STRIP_CODE_PTR(sym_u) == SHIELD_STRIP_CODE_PTR(sym_l));
            if (!aliases_upper) {
                if (shield_hook_function(sym_l, kAngleUploadSpecs[i].repl_lower, kAngleUploadSpecs[i].orig_lower)) {
                    hooked_count++;
                } else {
                    all_ok = false;
                }
            }
        }
    }

    if (all_ok && hooked_count > 0) {
        shield_mark_patch_active(SHIELD_PATCH_CVE_2025_14174_ANGLE);
        os_log(shield_log(),
               "[CVE-2025-14174] Active: ANGLE Metal guard hooked %zu entry points (2D+3D+RobustANGLE, ES3 check, zero glPixelStorei hook)",
               hooked_count);
    } else {
        os_log_error(shield_log(),
                     "[CVE-2025-14174] Hook install incomplete (hooked=%zu all_ok=%d get_int=%d)",
                     hooked_count, (int)all_ok, (int)(orig_glGetIntegerv != NULL));
    }
}

static void on_dyld_image_added(const struct mach_header *mh, intptr_t vmaddr_slide) {
    (void)vmaddr_slide;
    if (atomic_load(&g_angle_hooks_installed)) {
        return;
    }
    if (!shield_mach_header_matches_suffix(mh, kAngleImageSuffix)) {
        return;
    }
    shield_dyld_set_in_callback(true);
    try_install_angle_hooks_now(true);
    shield_dyld_set_in_callback(false);
}

void shield_install_angle_mitigations(void) {
    try_install_angle_hooks_now(false);
    if (!atomic_load(&g_angle_hooks_installed)) {
        // libANGLE-shared.dylib is often loaded lazily on first WebGL context creation.
        _dyld_register_func_for_add_image(on_dyld_image_added);
        os_log(shield_log(),
               "[CVE-2025-14174] Deferred: O(1) dladdr watcher armed for libANGLE-shared.dylib");
    }
}
