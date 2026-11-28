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

static void test_process_and_system_gating(void) {
    CHECK(shield_init_for_process("com.apple.WebKit.WebContent") == SHIELD_PROC_WEBCONTENT);
    CHECK(shield_telemetry_ptr()->process_role == SHIELD_PROC_WEBCONTENT);
    CHECK(shield_init_for_process("com.apple.WebKit.WebContent.CaptivePortal") == SHIELD_PROC_WEBCONTENT);
    CHECK(shield_init_for_process("com.apple.WebKit.WebContent.EnhancedSecurity") == SHIELD_PROC_WEBCONTENT);
    CHECK(shield_init_for_process("com.apple.WebKit.GPU") == SHIELD_PROC_GPU);
    CHECK(shield_init_for_process("com.apple.WebKit.Networking") == SHIELD_PROC_NETWORKING);

    CHECK(shield_init_for_process("com.apple.WebKit.WebContent.other") == SHIELD_PROC_UNKNOWN);
    CHECK(shield_init_for_process("Telegram") == SHIELD_PROC_UNKNOWN);
    CHECK(shield_init_for_process("MobileSafari") == SHIELD_PROC_UNKNOWN);
    CHECK(shield_init_for_process("Sileo") == SHIELD_PROC_UNKNOWN);
    CHECK(shield_init_for_process("") == SHIELD_PROC_UNKNOWN);
    CHECK(shield_init_for_process(NULL) == SHIELD_PROC_UNKNOWN);
    const char invalid_utf8[] = { (char)0xFF, 0 };
    CHECK(shield_init_for_process(invalid_utf8) == SHIELD_PROC_UNKNOWN);

    const uint8_t build[] = "22F76";
    CHECK(shield_is_supported_system(18, 5, 0, build, sizeof(build) - 1u));
    CHECK(!shield_is_supported_system(18, 6, 0, build, sizeof(build) - 1u));
    CHECK(!shield_is_supported_system(18, 5, 1, build, sizeof(build) - 1u));
    CHECK(!shield_is_supported_system(18, 5, 0, build, sizeof(build)));
    CHECK(!shield_is_supported_system(18, 5, 0, (const uint8_t *)"22G86", 5u));
    CHECK(!shield_is_supported_system(18, 5, 0, NULL, 5u));

    shield_mark_patch_active(SHIELD_PATCH_CVE_2025_14174_ANGLE);
    shield_mark_patch_active(SHIELD_PATCH_CVE_2025_43529_FTL_GUARD);
    shield_mark_patch_active(SHIELD_PATCH_CVE_2025_31277_WEBKIT);
    uint32_t mask = shield_active_patches_mask();
    CHECK((mask & SHIELD_PATCH_CVE_2025_14174_ANGLE) != 0u);
    CHECK((mask & SHIELD_PATCH_CVE_2025_43529_FTL_GUARD) != 0u);
    CHECK((mask & SHIELD_PATCH_CVE_2025_31277_WEBKIT) != 0u);
    CHECK(SHIELD_PATCH_CVE_2025_43529_JSC_DSC == (1u << 2));
}

static void test_angle_guard_cve_2025_14174(void) {
    CHECK(shield_angle_supports_unpack_queries("OpenGL ES 3.0 (ANGLE)"));
    CHECK(shield_angle_supports_unpack_queries("OpenGL ES 3.2"));
    CHECK(!shield_angle_supports_unpack_queries("OpenGL ES 2.0 (ANGLE)"));
    CHECK(!shield_angle_supports_unpack_queries("OpenGL ES 3.x"));
    CHECK(!shield_angle_supports_unpack_queries(NULL));

    uint64_t hits = shield_angle_hit_count();
    ShieldAngleGuardDecision d;

    /* 2D upload with 0 < GL_UNPACK_IMAGE_HEIGHT < height -> clamp image_height only */
    d = shield_angle_evaluate_upload(256, 256, 1, 1, 0, true, false);
    CHECK(d.action == SHIELD_ANGLE_CLAMP_UNPACK_IMG_HEIGHT);
    CHECK(d.saved_unpack_image_height == 1);
    CHECK(d.clamped_height == 0);
    CHECK(d.clamp_image_height);
    CHECK(!d.clamp_skip_images);
    CHECK(shield_angle_hit_count() == hits + 1u);
    hits++;

    /* 2D upload with image_height > height (0be1fe5a48) -> clamp image_height to 0 */
    d = shield_angle_evaluate_upload(64, 64, 1, 4096, 0, true, false);
    CHECK(d.action == SHIELD_ANGLE_CLAMP_UNPACK_IMG_HEIGHT);
    CHECK(d.saved_unpack_image_height == 4096);
    CHECK(d.clamp_image_height);
    CHECK(!d.clamp_skip_images);
    CHECK(shield_angle_hit_count() == hits + 1u);
    hits++;

    /* 2D upload with GL_UNPACK_SKIP_IMAGES > 0 -> clamp skip_images only */
    d = shield_angle_evaluate_upload(64, 64, 1, 0, 5, true, false);
    CHECK(d.action == SHIELD_ANGLE_CLAMP_UNPACK_IMG_HEIGHT);
    CHECK(d.saved_unpack_skip_images == 5);
    CHECK(!d.clamp_image_height);
    CHECK(d.clamp_skip_images);
    CHECK(shield_angle_hit_count() == hits + 1u);
    hits++;

    /* 2D upload with both image_height > 0 and skip_images > 0 -> clamp both */
    d = shield_angle_evaluate_upload(64, 64, 1, 128, 7, true, false);
    CHECK(d.action == SHIELD_ANGLE_CLAMP_UNPACK_IMG_HEIGHT);
    CHECK(d.clamp_image_height && d.clamp_skip_images);
    CHECK(d.saved_unpack_image_height == 128);
    CHECK(d.saved_unpack_skip_images == 7);
    CHECK(shield_angle_hit_count() == hits + 1u);
    hits++;

    /* 3D upload even with depth=1 and 0 < image_height < height -> reject */
    d = shield_angle_evaluate_upload(128, 128, 1, 2, 0, true, true);
    CHECK(d.action == SHIELD_ANGLE_REJECT_INVALID_VALUE);
    CHECK(shield_angle_hit_count() == hits + 1u);
    hits++;

    d = shield_angle_evaluate_upload(128, 128, 4, 2, 0, true, true);
    CHECK(d.action == SHIELD_ANGLE_REJECT_INVALID_VALUE);
    CHECK(shield_angle_hit_count() == hits + 1u);
    hits++;

    /* Unavailable ES3 unpack state (< 0) -> fail-closed reject */
    d = shield_angle_evaluate_upload(64, 64, 1, -1, 0, true, false);
    CHECK(d.action == SHIELD_ANGLE_REJECT_INVALID_VALUE);
    CHECK(shield_angle_hit_count() == hits + 1u);
    hits++;

    d = shield_angle_evaluate_upload(64, 64, 1, 0, -1, true, false);
    CHECK(d.action == SHIELD_ANGLE_REJECT_INVALID_VALUE);
    CHECK(shield_angle_hit_count() == hits + 1u);
    hits++;

    /* Negative / zero dimensions & pixel-less uploads -> forwarded so ANGLE preserves GL errors */
    d = shield_angle_evaluate_upload(-1, 64, 1, 1, 1, true, false);
    CHECK(d.action == SHIELD_ANGLE_ALLOW);
    CHECK(shield_angle_hit_count() == hits);

    d = shield_angle_evaluate_upload(64, -8, 1, -1, -1, true, false);
    CHECK(d.action == SHIELD_ANGLE_ALLOW);
    CHECK(shield_angle_hit_count() == hits);

    d = shield_angle_evaluate_upload(64, 64, -2, 1, 1, true, true);
    CHECK(d.action == SHIELD_ANGLE_ALLOW);
    CHECK(shield_angle_hit_count() == hits);

    d = shield_angle_evaluate_upload(128, 128, 4, 2, 2, false, true);
    CHECK(d.action == SHIELD_ANGLE_ALLOW);
    CHECK(shield_angle_hit_count() == hits);

    d = shield_angle_evaluate_upload(0, 128, 4, 2, 0, true, true);
    CHECK(d.action == SHIELD_ANGLE_ALLOW);
    CHECK(shield_angle_hit_count() == hits);

    /* Safe GL_UNPACK_IMAGE_HEIGHT values */
    d = shield_angle_evaluate_upload(64, 64, 1, 0, 0, true, false);
    CHECK(d.action == SHIELD_ANGLE_ALLOW);
    CHECK(shield_angle_hit_count() == hits);

    d = shield_angle_evaluate_upload(128, 128, 4, 0, 2, true, true);
    CHECK(d.action == SHIELD_ANGLE_ALLOW);
    CHECK(shield_angle_hit_count() == hits);

    d = shield_angle_evaluate_upload(128, 128, 4, 128, 0, true, true);
    CHECK(d.action == SHIELD_ANGLE_ALLOW);
    CHECK(shield_angle_hit_count() == hits);
}

static void test_cve_2025_31277_yarr_policy(void) {
    CHECK(shield_should_clear_yarr_global_atom(0x0002u, 0u, 1u, true, 1u, 1u));
    CHECK(!shield_should_clear_yarr_global_atom(0x0000u, 0u, 1u, true, 1u, 1u));
    CHECK(!shield_should_clear_yarr_global_atom(0x0002u, 1u, 1u, true, 1u, 1u));
    CHECK(!shield_should_clear_yarr_global_atom(0x0102u, 0u, 1u, true, 1u, 1u));
    CHECK(!shield_should_clear_yarr_global_atom(0x0002u, 0u, 0u, true, 1u, 1u));
    CHECK(!shield_should_clear_yarr_global_atom(0x0002u, 0u, 1u, false, 1u, 1u));
    CHECK(!shield_should_clear_yarr_global_atom(0x0002u, 0u, 1u, true, 0u, 1u));
    CHECK(!shield_should_clear_yarr_global_atom(0x0002u, 0u, 1u, true, 4u, 3u));

    const uint64_t before = shield_regexp_atom_cleared_count();
    shield_record_regexp_atom_clear();
    CHECK(shield_regexp_atom_cleared_count() == before + 1u);

    const ShieldTelemetry *tel = shield_telemetry_ptr();
    CHECK(tel != NULL);
    CHECK(tel->magic == SHIELD_TELEMETRY_MAGIC);
    CHECK(tel->regexp_atom_clears == before + 1u);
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

    /* 1. Hint cannot override required uniqueness when duplicates exist. */
    size_t rva = shield_find_arm64_pattern_with_hint(
        text_buf, sizeof(text_buf), pat, mask, 4u, 0x80u, true
    );
    CHECK(rva == SIZE_MAX);

    rva = shield_find_arm64_pattern_with_hint(
        text_buf, sizeof(text_buf), pat, mask, 4u, SIZE_MAX, true
    );
    CHECK(rva == SIZE_MAX);

    /* When require_unique = false, valid hint returns 0x80 in O(1); without hint returns 0x20. */
    rva = shield_find_arm64_pattern_with_hint(
        text_buf, sizeof(text_buf), pat, mask, 4u, 0x80u, false
    );
    CHECK(rva == 0x80u);

    rva = shield_find_arm64_pattern_with_hint(
        text_buf, sizeof(text_buf), pat, mask, 4u, SIZE_MAX, false
    );
    CHECK(rva == 0x20u);

    /* 2. Replace duplicate at 0x80 with NOPs, move unique match to 0x40, test fallback. */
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
    CHECK(kSigCve202531277Jsc.verified == 0u);
    CHECK(kSigCve202531277Jsc.expected_rva == SIZE_MAX);
    CHECK(SHIELD_DSC_PATCH_FORCE_RET_TRUE == 1);
}

int main(void) {
    test_process_and_system_gating();
    test_angle_guard_cve_2025_14174();
    test_cve_2025_31277_yarr_policy();
    test_arm64_pattern_scanner_with_hint();
    printf("WebKitShield FFI C11 integration tests PASSED\n");
    return 0;
}
