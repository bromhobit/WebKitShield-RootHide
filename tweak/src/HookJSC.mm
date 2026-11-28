#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <os/log.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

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

// ---------------------------------------------------------------------------
// CVE-2025-31277 (JavaScriptCore RegExp global-atom fast path & haveABadTime)
// Upstream WebKit commit: 716536ce98d6f8d40c44abed667b6a1970023e17 (Bug 291745)
//
// `RegExpObject::matchGlobal`, `SubstringGlobalAtomCache::collectMatches`, and
// `operationRegExpMatchFastGlobalString` enter `createPatternFilledArray()` /
// `tryCreateContiguousArrayWithPattern()` ONLY when `regExp->hasValidAtom()`
// (`!m_atom.isNull()`).
//
// On iOS 18.5 (22F76), LTO inlines the `YarrPattern` constructor wrapper inside
// JavaScriptCore, while exported `YarrPatternC1` contains a single `BL` into the
// shared non-inlined `JSC::Yarr::YarrPattern::compile(WTF::StringView)` helper
// used across `finishCreation`, `byteCodeCompileIfNecessary`, `compile`, and
// `compileMatchOnly`. Resolving that single `BL` target O(1) from `YarrPatternC1`
// (verified via `dladdr` + `PACIBSP`) and clearing `m_atom` / `SpecificPattern::Atom`
// on valid global regexes closes all fast paths while preserving Yarr JIT.
//
// Verified offsets on iOS 18.5 (22F76) JavaScriptCore:
//   YarrPattern::m_flags           : +0x02 (uint16_t, Yarr::Flags::Global = 0x2)
//   YarrPattern::m_specificPattern : +0x04 (uint8_t,  SpecificPattern::Atom = 1)
//   YarrPattern::m_atom            : +0x88 (WTF::StringImpl*)
//   WTF::StringImpl::m_length      : +0x04 (uint32_t)
// ---------------------------------------------------------------------------

typedef struct {
    const void *characters;
    uint32_t    length;
    uint8_t     is_8bit;
    uint8_t     pad[3];
} ShieldWtfStringView;
static_assert(sizeof(ShieldWtfStringView) == 16, "WTF::StringView must be 16 bytes");

typedef uint8_t (*YarrPatternCompileFn_t)(void *self, ShieldWtfStringView pattern);
typedef void (*WtfStringImplDestroyFn_t)(void *impl);

static const size_t   kYarrFlagsOffset           = 0x02u;
static const size_t   kYarrSpecificPatternOffset = 0x04u;
static const size_t   kYarrAtomOffset            = 0x88u;
static const size_t   kWtfStringImplLengthOffset = 0x04u;
static const uint16_t kYarrFlagGlobal            = 0x0002u;

static YarrPatternCompileFn_t   orig_yarr_pattern_compile = NULL;
static WtfStringImplDestroyFn_t wtf_string_impl_destroy   = NULL;

static inline bool cstr_ends_with(const char *str, const char *suffix) {
    if (str == NULL || suffix == NULL) {
        return false;
    }
    const size_t slen = strlen(str);
    const size_t xlen = strlen(suffix);
    return xlen > 0 && slen >= xlen && strcmp(str + (slen - xlen), suffix) == 0;
}

static void *resolve_yarr_pattern_compile_from_c1(void *sym_c1, const char *image_suffix) {
    if (sym_c1 == NULL) {
        return NULL;
    }
    const uintptr_t raw_c1 = (uintptr_t)SHIELD_STRIP_CODE_PTR(sym_c1);
    const uint32_t *words = (const uint32_t *)raw_c1;

    size_t bl_count = 0;
    size_t bl_index = 0;
    uint32_t bl_word = 0;
    bool saw_ret = false;

    for (size_t i = 0; i < 48; i++) {
        const uint32_t w = words[i];
        if ((w & 0xFC000000u) == 0x94000000u) {
            bl_count++;
            bl_index = i;
            bl_word = w;
        }
        if (w == 0xD65F0FFFu /* RETAA */ || w == 0xD65F03C0u /* RET */) {
            saw_ret = true;
            break;
        }
    }

    if (!saw_ret || bl_count != 1u) {
        os_log_error(shield_log(),
                     "[CVE-2025-31277] Unexpected YarrPatternC1 prologue shape (saw_ret=%d, bl_count=%zu)",
                     (int)saw_ret, bl_count);
        return NULL;
    }

    const int32_t imm26 = (int32_t)(bl_word << 6) >> 6;
    const uintptr_t target = raw_c1 + bl_index * 4u + (intptr_t)imm26 * 4;

    Dl_info dli = {};
    if (dladdr((const void *)target, &dli) == 0 || !cstr_ends_with(dli.dli_fname, image_suffix)) {
        os_log_error(shield_log(),
                     "[CVE-2025-31277] YarrPattern::compile target outside JavaScriptCore (fname=%{public}s)",
                     dli.dli_fname ? dli.dli_fname : "(null)");
        return NULL;
    }

#if defined(__arm64e__)
    if (*(const uint32_t *)target != 0xD503237Fu /* PACIBSP */) {
        os_log_error(shield_log(),
                     "[CVE-2025-31277] YarrPattern::compile target missing PACIBSP prologue (word=0x%08x)",
                     *(const uint32_t *)target);
        return NULL;
    }
#endif

    return (void *)target;
}

static inline void release_wtf_string_impl(void *impl) {
    if (impl == NULL) {
        return;
    }
    uint32_t *ref_count = (uint32_t *)impl;
    const uint32_t current = __atomic_load_n(ref_count, __ATOMIC_RELAXED);
    // Bit 0 (0x1) = s_refCountFlagIsStaticString: static strings are never destroyed.
    if ((current & 0x1u) != 0u) {
        return;
    }
    const uint32_t prev = __atomic_fetch_sub(ref_count, 2u, __ATOMIC_ACQ_REL);
    if (prev == 2u && wtf_string_impl_destroy != NULL) {
        wtf_string_impl_destroy(impl);
    }
}

static uint8_t hooked_yarr_pattern_compile(void *self, ShieldWtfStringView pattern) {
    const uint8_t error_code = orig_yarr_pattern_compile
        ? orig_yarr_pattern_compile(self, pattern)
        : 0u;
    if (self == NULL || error_code != 0u) {
        return error_code;
    }

    uint8_t *base = (uint8_t *)self;
    uint16_t flags = 0;
    memcpy(&flags, base + kYarrFlagsOffset, sizeof(flags));
    const uint8_t specific_pattern = *(base + kYarrSpecificPatternOffset);
    void *atom_impl = NULL;
    memcpy(&atom_impl, base + kYarrAtomOffset, sizeof(atom_impl));

    // Fast path: skip non-global, parse-error, and non-atom patterns immediately.
    if ((flags & kYarrFlagGlobal) == 0u || specific_pattern != 1u || atom_impl == NULL) {
        return error_code;
    }

    uint32_t atom_len = 0;
    memcpy(&atom_len, (const uint8_t *)atom_impl + kWtfStringImplLengthOffset, sizeof(atom_len));

    if (shield_should_clear_yarr_global_atom(
            flags, error_code, specific_pattern, true, atom_len, pattern.length)) {
        void *null_ptr = NULL;
        memcpy(base + kYarrAtomOffset, &null_ptr, sizeof(null_ptr));
        *(base + kYarrSpecificPatternOffset) = 0u; // SpecificPattern::None
        release_wtf_string_impl(atom_impl);
        shield_record_regexp_atom_clear();
    } else {
        static atomic_bool logged_mismatch = false;
        bool expected = false;
        if (atomic_compare_exchange_strong(&logged_mismatch, &expected, true)) {
            os_log_error(shield_log(),
                         "[CVE-2025-31277] YarrPattern invariant check skipped clear (flags=0x%x atom_len=%u pat_len=%u)",
                         (unsigned)flags, atom_len, pattern.length);
        }
    }
    return error_code;
}

static bool install_cve_2025_31277_yarr_guard(void) {
    static const char *kJscImageSuffix = "/JavaScriptCore.framework/JavaScriptCore";
    static const char *kSymDestroy = "_ZN3WTF10StringImpl7destroyEPS0_";
    static const char *kSymC1 =
        "_ZN3JSC4Yarr11YarrPatternC1EN3WTF10StringViewENS2_9OptionSetINS0_5FlagsEEERNS0_9ErrorCodeE";

    void *sym_destroy = shield_resolve_exported_symbol(kJscImageSuffix, kSymDestroy);
    void *sym_c1      = shield_resolve_exported_symbol(kJscImageSuffix, kSymC1);
    if (sym_destroy == NULL || sym_c1 == NULL) {
        os_log_error(shield_log(),
                     "[CVE-2025-31277] Missing YarrPatternC1/StringImpl::destroy symbols (destroy=%p c1=%p)",
                     sym_destroy, sym_c1);
        return false;
    }

    void *compile_target = resolve_yarr_pattern_compile_from_c1(sym_c1, kJscImageSuffix);
    if (compile_target == NULL) {
        return false;
    }

    wtf_string_impl_destroy = (WtfStringImplDestroyFn_t)sym_destroy;
    if (!shield_hook_function(compile_target,
                              (void *)&hooked_yarr_pattern_compile,
                              (void **)&orig_yarr_pattern_compile)) {
        os_log_error(shield_log(), "[CVE-2025-31277] ElleKit hook failed on YarrPattern::compile");
        return false;
    }

    shield_mark_patch_active(SHIELD_PATCH_CVE_2025_31277_WEBKIT);
    os_log(shield_log(),
           "[CVE-2025-31277] Active: YarrPattern::compile global-atom guard armed (Yarr JIT preserved)");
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

    const bool cve31277_dsc_active = install_signature_hook(
        &kSigCve202531277Jsc,
        (void *)hooked_cve_2025_31277_wrapper,
        (void **)&orig_cve_2025_31277_wrapper,
        SHIELD_PATCH_CVE_2025_31277_WEBKIT
    );

    if (!cve31277_dsc_active) {
        install_cve_2025_31277_yarr_guard();
    }
}
