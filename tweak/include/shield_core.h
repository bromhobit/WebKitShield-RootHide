#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum ShieldProcessRole {
    SHIELD_PROC_UNKNOWN    = 0,
    SHIELD_PROC_WEBCONTENT = 1,
    SHIELD_PROC_GPU        = 2,
    SHIELD_PROC_NETWORKING = 3,
};

enum ShieldPatchBit {
    SHIELD_PATCH_CVE_2025_14174_ANGLE     = (1u << 0),
    SHIELD_PATCH_CVE_2025_43529_FTL_GUARD = (1u << 1),
    SHIELD_PATCH_CVE_2025_43529_JSC_DSC   = (1u << 2),
    SHIELD_PATCH_CVE_2025_31277_WEBKIT    = (1u << 3),
};

enum ShieldAngleAction {
    SHIELD_ANGLE_ALLOW                   = 0,
    SHIELD_ANGLE_CLAMP_UNPACK_IMG_HEIGHT = 1,
    SHIELD_ANGLE_REJECT_INVALID_VALUE    = 2,
};

typedef struct {
    uint32_t action;
    int32_t  saved_unpack_image_height;
    int32_t  clamped_height;
    int32_t  saved_unpack_skip_images;
    bool     clamp_image_height;
    bool     clamp_skip_images;
} ShieldAngleGuardDecision;

#define SHIELD_TELEMETRY_MAGIC 0x574B534800030000ULL

typedef struct {
    uint64_t magic;
    uint32_t active_patches;
    uint32_t process_role;
    uint64_t angle_hits;
    uint64_t regexp_atom_clears;
} ShieldTelemetry;

extern const ShieldTelemetry SHIELD_TELEMETRY;

uint32_t shield_init_for_process(const char *proc_name);
bool     shield_is_supported_system(
    int64_t major,
    int64_t minor,
    int64_t patch,
    const uint8_t *build,
    size_t build_len
);
void     shield_mark_patch_active(uint32_t patch_bit);
uint32_t shield_active_patches_mask(void);

bool     shield_angle_supports_unpack_queries(const char *version);
ShieldAngleGuardDecision shield_angle_evaluate_upload(
    int32_t width,
    int32_t height,
    int32_t depth,
    int32_t actual_unpack_image_height,
    int32_t actual_unpack_skip_images,
    bool    has_pixels,
    bool    is_3d_cmd
);
uint64_t shield_angle_hit_count(void);

bool     shield_should_clear_yarr_global_atom(
    uint16_t flags,
    uint8_t  error_code,
    uint8_t  specific_pattern,
    bool     has_atom_ptr,
    uint32_t atom_len,
    uint32_t pattern_len
);
void     shield_record_regexp_atom_clear(void);
uint64_t shield_regexp_atom_cleared_count(void);
const ShieldTelemetry *shield_telemetry_ptr(void);

size_t shield_find_arm64_pattern_with_hint(
    const uint8_t  *base,
    size_t          len,
    const uint32_t *pattern,
    const uint32_t *mask,
    size_t          word_count,
    size_t          expected_rva,
    bool            require_unique
);

#ifdef __cplusplus
}
#endif
