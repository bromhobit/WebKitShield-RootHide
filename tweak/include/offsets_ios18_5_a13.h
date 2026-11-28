#pragma once

#include <stddef.h>
#include <stdint.h>

// Target profile: iPhone 11 Pro (A13 Bionic, arm64e), iOS 18.5, Dopamine 3 RootHide.
//
// IMPORTANT:
// - CVE-2025-14174 (ANGLE Metal backend OOB write) hooks exported C symbols in
//   libANGLE-shared.dylib and works immediately with ZERO hardcoded offsets.
// - CVE-2025-43529 (JSC FTL SSA Phi/Upsilon escape UAF) is mitigated out-of-the-box
//   via the pre-permanentlyFreeze FTL guard (--useFTLJIT=false), keeping LLInt,
//   Baseline JIT, DFG JIT, and WebAssembly JIT active with zero hardcoded offsets.
// - CVE-2025-31277 (JSC tryCreateContiguousArrayWithPattern / haveABadTime) is
//   mitigated out-of-the-box via exported Yarr::YarrPattern constructor hooks with
//   runtime flags layout verification, keeping Yarr JIT active.
// - Populate verified ARM64 instruction signatures and __TEXT,__text RVAs below
//   using `tools/extract_dsc_offsets.py` against your iOS 18.5 A13 JavaScriptCore
//   binary to activate optional O(1) DSC binary patching.

enum ShieldDscPatchKind {
    SHIELD_DSC_PATCH_WRAPPER        = 0,
    SHIELD_DSC_PATCH_FORCE_RET_TRUE = 1,
};

typedef struct {
    const char     *cve_id;
    const char     *image_suffix;
    const uint32_t *pattern;
    const uint32_t *mask;
    size_t          word_count;
    size_t          expected_rva; // SIZE_MAX if unknown; O(1) offset inside __TEXT,__text
    uint8_t         patch_kind;   // ShieldDscPatchKind
    uint8_t         verified;     // 1 once verified against iOS 18.5 (A13) dyld_shared_cache
} ShieldDscSignature;

// Placeholder until populated by tools/extract_dsc_offsets.py on iOS 18.5 A13 JSC.
static const uint32_t kCve202543529Pattern[1] = { 0x00000000u };
static const uint32_t kCve202543529Mask[1]    = { 0x00000000u };

static const ShieldDscSignature kSigCve202543529StoreBarrier = {
    .cve_id       = "CVE-2025-43529",
    .image_suffix = "/JavaScriptCore.framework/JavaScriptCore",
    .pattern      = kCve202543529Pattern,
    .mask         = kCve202543529Mask,
    .word_count   = 0,
    .expected_rva = SIZE_MAX,
    .patch_kind   = SHIELD_DSC_PATCH_WRAPPER,
    .verified     = 0,
};

static const uint32_t kCve202531277Pattern[1] = { 0x00000000u };
static const uint32_t kCve202531277Mask[1]    = { 0x00000000u };

static const ShieldDscSignature kSigCve202531277Jsc = {
    .cve_id       = "CVE-2025-31277",
    .image_suffix = "/JavaScriptCore.framework/JavaScriptCore",
    .pattern      = kCve202531277Pattern,
    .mask         = kCve202531277Mask,
    .word_count   = 0,
    .expected_rva = SIZE_MAX,
    .patch_kind   = SHIELD_DSC_PATCH_WRAPPER,
    .verified     = 0,
};
