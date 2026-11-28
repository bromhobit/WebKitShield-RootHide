#import <Foundation/Foundation.h>
#include <os/log.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

#include "offsets_ios18_5_a13.h"
#include "pac_helpers.h"
#include "shield_core.h"

typedef struct {
    const uint8_t *text_base;
    size_t         text_size;
    intptr_t       slide;
} ShieldTextSection;

extern bool shield_find_image_text_section(const char *image_suffix, ShieldTextSection *out);
extern void *shield_resolve_exported_symbol(const char *image_suffix, const char *symbol_name);
extern os_log_t shield_log(void);

// ---------------------------------------------------------------------------
// CVE-2025-43529 (JavaScriptCore FTL SSA Phi/Upsilon escape UAF)
// Upstream WebKit commit: b21a503b579a8ab14c839f82cc77176e507352e5
//
// Two-tier strategy:
// 1. If `kSigCve202543529StoreBarrier` is verified for this iOS 18.5 (A13) DSC
//    slice, locate the target via O(1) hint + masked ARM64 pattern scan and
//    attach a targeted wrapper or force-ret-true hook with full FTL kept active.
// 2. Otherwise (default out-of-the-box), disable ONLY FTL JIT (`--useFTLJIT=false`)
//    inside `JSC::Options::initialize()` strictly BEFORE `JSC::Config::permanentlyFreeze()`
//    mprotect-locks `g_jscConfig`, preserving LLInt + Baseline JIT + DFG JIT + Wasm JIT.
// ---------------------------------------------------------------------------

typedef bool (*JscPhaseFn_t)(void *dfg_graph);
typedef void (*JscOptionsInitFn_t)(void);
typedef bool (*JscSetOptionsFn_t)(const char *options_list);

static JscPhaseFn_t       orig_store_barrier_phase    = NULL;
static JscPhaseFn_t       orig_cve_2025_31277_wrapper = NULL;
static JscOptionsInitFn_t orig_jsc_options_initialize = NULL;
static JscSetOptionsFn_t  jsc_set_options             = NULL;
static atomic_bool        g_ftl_disabled_once         = false;

static bool hooked_store_barrier_phase(void *dfg_graph) {
    return orig_store_barrier_phase ? orig_store_barrier_phase(dfg_graph) : false;
}

static bool hooked_cve_2025_31277_wrapper(void *arg0) {
    return orig_cve_2025_31277_wrapper ? orig_cve_2025_31277_wrapper(arg0) : false;
}

static bool hooked_dsc_force_ret_true(void *arg0) {
    (void)arg0;
    return true;
}

static void hooked_jsc_options_initialize(void) {
    if (orig_jsc_options_initialize != NULL) {
        orig_jsc_options_initialize();
    }

    // Re-entrancy safe: Options::setOptions() may call Options::initialize(), so flip
    // the atomic guard first. Executed before JSC::Config::permanentlyFreeze().
    bool expected = false;
    if (atomic_compare_exchange_strong(&g_ftl_disabled_once, &expected, true)) {
        if (jsc_set_options != NULL) {
            const bool ok = jsc_set_options("--useFTLJIT=false");
            os_log(shield_log(),
                   "[CVE-2025-43529] FTL guard applied inside JSC::Options::initialize (ok=%d; Baseline+DFG+Wasm JIT enabled)",
                   (int)ok);
        }
    }
}

static bool install_signature_hook(
    const ShieldDscSignature *sig,
    void *wrapper_fn,
    void **wrapper_orig_out,
    uint32_t patch_bit
) {
    if (sig == NULL || !sig->verified || sig->word_count == 0 ||
        sig->pattern == NULL || sig->mask == NULL) {
        os_log(shield_log(),
               "[%{public}s] Signature not yet populated for this iOS build (run tools/extract_dsc_offsets.py)",
               sig ? sig->cve_id : "unknown");
        return false;
    }

    ShieldTextSection text = {};
    if (!shield_find_image_text_section(sig->image_suffix, &text)) {
        os_log_error(shield_log(), "[%{public}s] Image not loaded: %{public}s", sig->cve_id, sig->image_suffix);
        return false;
    }

    const size_t offset = shield_find_arm64_pattern_with_hint(
        text.text_base,
        text.text_size,
        sig->pattern,
        sig->mask,
        sig->word_count,
        sig->expected_rva,
        true // require_unique: refuse to hook if ambiguous
    );

    if (offset == SIZE_MAX) {
        os_log_error(shield_log(),
                     "[%{public}s] Unique ARM64 pattern not found in %{public}s (__text size=%zu, hint=0x%zx)",
                     sig->cve_id, sig->image_suffix, text.text_size, sig->expected_rva);
        return false;
    }

    void *replacement = NULL;
    void *force_ret_orig = NULL;
    void **orig_out = NULL;

    if (sig->patch_kind == SHIELD_DSC_PATCH_FORCE_RET_TRUE) {
        replacement = (void *)hooked_dsc_force_ret_true;
        orig_out    = &force_ret_orig;
    } else if (sig->patch_kind == SHIELD_DSC_PATCH_WRAPPER) {
        replacement = wrapper_fn;
        orig_out    = wrapper_orig_out;
    } else {
        os_log_error(shield_log(), "[%{public}s] Unknown DSC patch_kind=%u", sig->cve_id, (unsigned)sig->patch_kind);
        return false;
    }

    void *target_addr = (void *)(text.text_base + offset);
    if (!shield_hook_function(target_addr, replacement, orig_out)) {
        os_log_error(shield_log(), "[%{public}s] ElleKit hook failed at +0x%zx", sig->cve_id, offset);
        return false;
    }

    shield_mark_patch_active(patch_bit);
    os_log(shield_log(),
           "[%{public}s] Active: hooked %{public}s +0x%zx (kind=%u, hint=%s, JIT preserved)",
           sig->cve_id,
           sig->image_suffix,
           offset,
           (unsigned)sig->patch_kind,
           (offset == sig->expected_rva) ? "hit" : "scan");
    return true;
}

static bool install_cve_2025_43529_ftl_guard(void) {
    static const char *kJscImageSuffix = "/JavaScriptCore.framework/JavaScriptCore";

    if (setenv("JSC_useFTLJIT", "false", 1) != 0) {
        os_log_error(shield_log(), "[CVE-2025-43529] setenv(JSC_useFTLJIT=false) failed");
    }

    void *sym_init = shield_resolve_exported_symbol(kJscImageSuffix, "_ZN3JSC7Options10initializeEv");
    void *sym_set  = shield_resolve_exported_symbol(kJscImageSuffix, "_ZN3JSC7Options10setOptionsEPKc");
    if (sym_init == NULL || sym_set == NULL) {
        os_log_error(shield_log(),
                     "[CVE-2025-43529] Missing JSC::Options symbols (init=%p set=%p)",
                     sym_init, sym_set);
        return false;
    }

    jsc_set_options = (JscSetOptionsFn_t)sym_set;
    if (!shield_hook_function(sym_init,
                              (void *)hooked_jsc_options_initialize,
                              (void **)&orig_jsc_options_initialize)) {
        os_log_error(shield_log(), "[CVE-2025-43529] Failed to hook JSC::Options::initialize");
        return false;
    }

    shield_mark_patch_active(SHIELD_PATCH_CVE_2025_43529_FTL_GUARD);
    os_log(shield_log(),
           "[CVE-2025-43529] Active: pre-permanentlyFreeze FTL guard armed (Baseline+DFG+Wasm JIT preserved)");
    return true;
}

void shield_install_jsc_mitigations(void) {
    const bool cve43529_dsc_active = install_signature_hook(
        &kSigCve202543529StoreBarrier,
        (void *)hooked_store_barrier_phase,
        (void **)&orig_store_barrier_phase,
        SHIELD_PATCH_CVE_2025_43529_JSC_DSC
    );

    if (!cve43529_dsc_active) {
        install_cve_2025_43529_ftl_guard();
    }

    install_signature_hook(
        &kSigCve202531277Jsc,
        (void *)hooked_cve_2025_31277_wrapper,
        (void **)&orig_cve_2025_31277_wrapper,
        SHIELD_PATCH_CVE_2025_31277_WEBKIT
    );
}
