#pragma once

#include <dlfcn.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(__arm64e__) && __has_feature(ptrauth_calls)
#include <ptrauth.h>
#define SHIELD_STRIP_CODE_PTR(ptr) \
    ptrauth_strip((void *)(ptr), ptrauth_key_function_pointer)
#else
#define SHIELD_STRIP_CODE_PTR(ptr) ((void *)(ptr))
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*MSHookFunction_t)(void *symbol, void *replace, void **result);

#ifdef __cplusplus
}
#endif

// Resolve ElleKit / Substrate MSHookFunction dynamically via RTLD_DEFAULT so we
// never hardcode jailbreak root paths (preserves RootHide randomized jbroot isolation).
static inline MSHookFunction_t shield_resolve_hook_fn(void) {
    static MSHookFunction_t cached = NULL;
    MSHookFunction_t fn = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        return fn;
    }

    void *sym = dlsym(RTLD_DEFAULT, "EKHookFunction");
    if (sym == NULL) {
        sym = dlsym(RTLD_DEFAULT, "MSHookFunction");
    }
    if (sym == NULL) {
        static const char *const kFallbackLibs[2] = {
            "@rpath/libellekit.dylib",
            "@rpath/CydiaSubstrate.framework/CydiaSubstrate",
        };
        for (size_t i = 0; i < 2 && sym == NULL; i++) {
            void *handle = dlopen(kFallbackLibs[i], RTLD_LAZY);
            if (handle != NULL) {
                sym = dlsym(handle, "EKHookFunction");
                if (sym == NULL) {
                    sym = dlsym(handle, "MSHookFunction");
                }
                if (sym == NULL) {
                    dlclose(handle);
                }
            }
        }
    }
    if (sym != NULL) {
        fn = (MSHookFunction_t)sym;
        __atomic_store_n(&cached, fn, __ATOMIC_RELEASE);
    }
    return fn;
}

// Pass function pointers directly to hook_fn without emitting local PAC signing
// gadgets: dlsym results and local function pointers already carry valid signatures,
// and ElleKit handles target stripping and trampoline signing internally.
static inline bool shield_hook_function(void *target, void *replacement, void **original_out) {
    if (target == NULL || replacement == NULL) {
        return false;
    }
    MSHookFunction_t hook_fn = shield_resolve_hook_fn();
    if (hook_fn == NULL) {
        return false;
    }
    if (original_out != NULL) {
        *original_out = NULL;
    }
    hook_fn(target, replacement, original_out);
    return (original_out == NULL) || (*original_out != NULL);
}
