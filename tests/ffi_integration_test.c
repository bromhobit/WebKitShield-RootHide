#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "offsets_ios18_5_a13.h"
#include "shield_core.h"

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

static void write_le32(uint8_t *buf, size_t offset, uint32_t word) {
    buf[offset + 0] = (uint8_t)(word & 0xFFu);
    buf[offset + 1] = (uint8_t)((word >> 8) & 0xFFu);
    buf[offset + 2] = (uint8_t)((word >> 16) & 0xFFu);
    buf[offset + 3] = (uint8_t)((word >> 24) & 0xFFu);
}

static void test_process_classification_and_patch_mask(void) {
    CHECK(shield_init_for_process("com.apple.WebKit.WebContent") == SHIELD_PROC_WEBCONTENT);
    CHECK(shield_init_for_process("com.apple.WebKit.WebContent.CaptivePortal") == SHIELD_PROC_WEBCONTENT);
    CHECK(shield_init_for_process("com.apple.WebKit.GPU") == SHIELD_PROC_GPU);
    CHECK(shield_init_for_process("com.apple.WebKit.Networking") == SHIELD_PROC_NETWORKING);

    CHECK(shield_init_for_process("Telegram") == SHIELD_PROC_UNKNOWN);
    CHECK(shield_init_for_process("MobileSafari") == SHIELD_PROC_UNKNOWN);
    CHECK(shield_init_for_process("Sileo") == SHIELD_PROC_UNKNOWN);
    CHECK(shield_init_for_process("") == SHIELD_PROC_UNKNOWN);
    CHECK(shield_init_for_process(NULL) == SHIELD_PROC_UNKNOWN);

    shield_mark_patch_active(SHIELD_PATCH_CVE_2025_14174_ANGLE);
    shield_mark_patch_active(SHIELD_PATCH_CVE_2025_43529_FTL_GUARD);
    uint32_t mask = shield_active_patches_mask();
    CHECK((mask & SHIELD_PATCH_CVE_2025_14174_ANGLE) != 0u);
    CHECK((mask & SHIELD_PATCH_CVE_2025_43529_FTL_GUARD) != 0u);
    CHECK(SHIELD_PATCH_CVE_2025_43529_JSC_DSC == (1u << 2));
    CHECK(SHIELD_PATCH_CVE_2025_31277_WEBKIT == (1u << 3));
}

static void test_angle_guard_cve_2025_14174(void) {
    uint64_t hits = shield_angle_hit_count();
    ShieldAngleGuardDecision d;

    /* 2D upload (depth=1) with 0 < GL_UNPACK_IMAGE_HEIGHT < height -> clamp to 0 */
    d = shield_angle_evaluate_upload(256, 256, 1, 1, true, false);
    CHECK(d.action == SHIELD_ANGLE_CLAMP_UNPACK_IMG_HEIGHT);
    CHECK(d.saved_unpack_image_height == 1);
    CHECK(d.clamped_height == 0);
    CHECK(shield_angle_hit_count() == hits + 1u);
    hits++;

    /* 3D RobustANGLE upload (depth=4, is_robust=true) -> clamp to height (128) */
    d = shield_angle_evaluate_upload(128, 128, 4, 2, true, true);
    CHECK(d.action == SHIELD_ANGLE_CLAMP_UNPACK_IMG_HEIGHT);
    CHECK(d.saved_unpack_image_height == 2);
    CHECK(d.clamped_height == 128);
    CHECK(shield_angle_hit_count() == hits + 1u);
    hits++;

    /* 3D non-robust upload (depth=4, is_robust=false) -> reject invalid value */
    d = shield_angle_evaluate_upload(128, 128, 4, 2, true, false);
    CHECK(d.action == SHIELD_ANGLE_REJECT_INVALID_VALUE);
    CHECK(shield_angle_hit_count() == hits + 1u);
    hits++;

    /* Negative dimensions -> reject invalid value */
    d = shield_angle_evaluate_upload(-1, 64, 1, 0, true, false);
    CHECK(d.action == SHIELD_ANGLE_REJECT_INVALID_VALUE);
    CHECK(shield_angle_hit_count() == hits + 1u);
    hits++;

    d = shield_angle_evaluate_upload(64, -8, 1, 0, false, false);
    CHECK(d.action == SHIELD_ANGLE_REJECT_INVALID_VALUE);
    CHECK(shield_angle_hit_count() == hits + 1u);
    hits++;

    d = shield_angle_evaluate_upload(64, 64, -2, 0, true, true);
    CHECK(d.action == SHIELD_ANGLE_REJECT_INVALID_VALUE);
    CHECK(shield_angle_hit_count() == hits + 1u);
    hits++;

    /* Allowed cases (hit counter must not advance) */
    d = shield_angle_evaluate_upload(128, 128, 4, 2, false, false);
    CHECK(d.action == SHIELD_ANGLE_ALLOW);
    CHECK(shield_angle_hit_count() == hits);

    d = shield_angle_evaluate_upload(128, 128, 4, 0, true, false);
    CHECK(d.action == SHIELD_ANGLE_ALLOW);
    CHECK(shield_angle_hit_count() == hits);

    d = shield_angle_evaluate_upload(128, 128, 4, 128, true, false);
    CHECK(d.action == SHIELD_ANGLE_ALLOW);
    CHECK(shield_angle_hit_count() == hits);

    d = shield_angle_evaluate_upload(128, 128, 4, 256, true, false);
    CHECK(d.action == SHIELD_ANGLE_ALLOW);
    CHECK(shield_angle_hit_count() == hits);

    d = shield_angle_evaluate_upload(0, 128, 4, 2, true, false);
    CHECK(d.action == SHIELD_ANGLE_ALLOW);
    CHECK(shield_angle_hit_count() == hits);
}

static void test_arm64_pattern_scanner_with_hint(void) {
    enum { TEXT_WORDS = 64 };
    uint8_t text_buf[TEXT_WORDS * 4];
    for (size_t i = 0; i < TEXT_WORDS; ++i) {
        write_le32(text_buf, i * 4u, 0xD503201Fu); /* NOP */
    }

    const uint32_t pat[4] = {
        0xD503237Fu, /* PACIBSP */
        0x90000088u, /* ADRP X8, ... */
        0x91000108u, /* ADD  X8, X8, #imm12 */
        0x94000010u, /* BL   #imm26 */
    };
    const uint32_t mask[4] = {
        0xFFFFFFFFu,
        0x9F00001Fu,
        0xFFC003FFu,
        0xFC000000u,
    };

    /* Place duplicate copies at RVA 0x20 and RVA 0x80 (with relocated immediates at 0x80). */
    write_le32(text_buf, 0x20u + 0u, 0xD503237Fu);
    write_le32(text_buf, 0x20u + 4u, 0x90000088u);
    write_le32(text_buf, 0x20u + 8u, 0x91048D08u);
    write_le32(text_buf, 0x20u + 12u, 0x94000040u);

    write_le32(text_buf, 0x80u + 0u, 0xD503237Fu);
    write_le32(text_buf, 0x80u + 4u, 0x90001208u);
    write_le32(text_buf, 0x80u + 8u, 0x91002108u);
    write_le32(text_buf, 0x80u + 12u, 0x94000800u);

    /* 1. O(1) expected_rva exact hit returns 0x80 even when another copy exists at 0x20. */
    size_t rva = shield_find_arm64_pattern_with_hint(
        text_buf, sizeof(text_buf), pat, mask, 4u, 0x80u, true
    );
    CHECK(rva == 0x80u);

    /* 2. Duplicate pattern with expected_rva = SIZE_MAX and require_unique = true -> SIZE_MAX. */
    rva = shield_find_arm64_pattern_with_hint(
        text_buf, sizeof(text_buf), pat, mask, 4u, SIZE_MAX, true
    );
    CHECK(rva == SIZE_MAX);

    /* When require_unique = false, full scan returns first match (0x20). */
    rva = shield_find_arm64_pattern_with_hint(
        text_buf, sizeof(text_buf), pat, mask, 4u, SIZE_MAX, false
    );
    CHECK(rva == 0x20u);

    /* 3. Replace duplicate at 0x80 with NOPs, move unique match to 0x40, test wrong hint fallback. */
    for (size_t i = 0; i < TEXT_WORDS; ++i) {
        write_le32(text_buf, i * 4u, 0xD503201Fu);
    }
    write_le32(text_buf, 0x40u + 0u, 0xD503237Fu);
    write_le32(text_buf, 0x40u + 4u, 0x90004408u);
    write_le32(text_buf, 0x40u + 8u, 0x910ABD08u);
    write_le32(text_buf, 0x40u + 12u, 0x97FFFFF0u);

    rva = shield_find_arm64_pattern_with_hint(
        text_buf, sizeof(text_buf), pat, mask, 4u, 0x10u, true
    );
    CHECK(rva == 0x40u);

    /* Unaligned / out-of-bounds hint also falls back cleanly to unique match. */
    rva = shield_find_arm64_pattern_with_hint(
        text_buf, sizeof(text_buf), pat, mask, 4u, 0x12u, true
    );
    CHECK(rva == 0x40u);

    rva = shield_find_arm64_pattern_with_hint(
        text_buf, sizeof(text_buf), pat, mask, 4u, sizeof(text_buf), true
    );
    CHECK(rva == 0x40u);

    /* Verify header signature placeholders are unverified and safely ignored. */
    CHECK(kSigCve202543529StoreBarrier.verified == 0u);
    CHECK(kSigCve202543529StoreBarrier.expected_rva == SIZE_MAX);
    CHECK(kSigCve202543529StoreBarrier.patch_kind == SHIELD_DSC_PATCH_WRAPPER);
    CHECK(strcmp(kSigCve202543529StoreBarrier.cve_id, "CVE-2025-43529") == 0);
    CHECK(kSigCve202543529StoreBarrier.image_suffix != NULL);

    CHECK(kSigCve202531277Jsc.verified == 0u);
    CHECK(kSigCve202531277Jsc.expected_rva == SIZE_MAX);
    CHECK(kSigCve202531277Jsc.patch_kind == SHIELD_DSC_PATCH_WRAPPER);
    CHECK(strcmp(kSigCve202531277Jsc.cve_id, "CVE-2025-31277") == 0);
    CHECK(kSigCve202531277Jsc.image_suffix != NULL);
    CHECK(SHIELD_DSC_PATCH_FORCE_RET_TRUE == 1);

    CHECK(
        shield_find_arm64_pattern_with_hint(
            text_buf,
            sizeof(text_buf),
            kSigCve202543529StoreBarrier.pattern,
            kSigCve202543529StoreBarrier.mask,
            kSigCve202543529StoreBarrier.word_count,
            kSigCve202543529StoreBarrier.expected_rva,
            true
        ) == SIZE_MAX
    );
}

int main(void) {
    test_process_classification_and_patch_mask();
    test_angle_guard_cve_2025_14174();
    test_arm64_pattern_scanner_with_hint();
    printf("WebKitShield FFI C11 integration tests PASSED\n");
    return 0;
}
