//! CVE-2025-14174 (ANGLE Metal backend OOB heap write) guard.
//!
//! Root causes:
//! 1. ANGLE commit 95a32cb: `TextureMtl::setPerSliceSubImage` sized the Metal
//!    staging buffer from `pixelsDepthPitch` (`GL_UNPACK_IMAGE_HEIGHT`) instead
//!    of `pixelsRowPitch * mtlArea.size.height`. Setting `0 < UNPACK_IMAGE_HEIGHT < height`
//!    allocates an undersized staging buffer -> heap out-of-bounds write.
//! 2. ANGLE commit 0be1fe5a48: `GL_UNPACK_IMAGE_HEIGHT` and `GL_UNPACK_SKIP_IMAGES`
//!    were applied to 2D texture uploads (`TexImage2D` / `TexSubImage2D`),
//!    violating ES 3.0 rules where 2D commands must ignore both unpack states.
//!
//! Stateless v0.3.1 mitigation:
//! - Before querying ES 3.x unpack state, the C hook checks `GL_VERSION` starts
//!   with `"OpenGL ES 3."` (WebGL 2 / ES 3.x) so ES 2.0 / WebGL 1 contexts never
//!   receive `GL_INVALID_ENUM` from querying `0x806E` / `0x806D`.
//! - Negative or zero dimensions and pixel-less uploads are forwarded untouched so
//!   ANGLE preserves standard OpenGL validation and `glGetError()` semantics.
//! - Unavailable ES 3.x unpack state (`< 0`) fails closed.
//! - For 2D commands (`!is_3d_cmd`): clamp any non-zero `GL_UNPACK_IMAGE_HEIGHT`
//!   or `GL_UNPACK_SKIP_IMAGES` to `0`, run the original call, then restore both.
//! - For 3D commands (`is_3d_cmd`, regardless of `depth`): reject cleanly when
//!   `0 < GL_UNPACK_IMAGE_HEIGHT < height` without mutating GL state.

use core::sync::atomic::Ordering;

use crate::jsc_guard::SHIELD_TELEMETRY;

/// Action returned to the C hook before calling original ANGLE upload entry points.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AngleUploadAction {
    /// Safe to proceed directly to original ANGLE call.
    Allow = 0,
    /// Non-zero 2D `UNPACK_IMAGE_HEIGHT` / `UNPACK_SKIP_IMAGES` detected:
    /// C hook must temporarily set flagged states to `0`, invoke original,
    /// then restore saved values.
    ClampUnpackImageHeight = 1,
    /// Unavailable unpack state or unsafe 3D overlapping-slice upload:
    /// reject without invoking original ANGLE call.
    RejectInvalidValue = 2,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AngleGuardDecision {
    pub action: u32,
    pub saved_unpack_image_height: i32,
    pub clamped_height: i32,
    pub saved_unpack_skip_images: i32,
    pub clamp_image_height: bool,
    pub clamp_skip_images: bool,
}

#[inline]
const fn allow_decision() -> AngleGuardDecision {
    AngleGuardDecision {
        action: AngleUploadAction::Allow as u32,
        saved_unpack_image_height: 0,
        clamped_height: 0,
        saved_unpack_skip_images: 0,
        clamp_image_height: false,
        clamp_skip_images: false,
    }
}

#[inline]
const fn reject_decision() -> AngleGuardDecision {
    AngleGuardDecision {
        action: AngleUploadAction::RejectInvalidValue as u32,
        saved_unpack_image_height: 0,
        clamped_height: 0,
        saved_unpack_skip_images: 0,
        clamp_image_height: false,
        clamp_skip_images: false,
    }
}

/// Accept only OpenGL ES 3.x contexts where `GL_UNPACK_IMAGE_HEIGHT` is valid.
pub fn supports_unpack_queries(version: &[u8]) -> bool {
    version.starts_with(b"OpenGL ES 3.")
        && version
            .get(b"OpenGL ES 3.".len())
            .is_some_and(u8::is_ascii_digit)
}

/// Evaluate a 2D/3D/`*RobustANGLE` texture upload against CVE-2025-14174 (`95a32cb` + `0be1fe5a48`).
pub fn evaluate_angle_upload(
    width: i32,
    height: i32,
    depth: i32,
    actual_unpack_image_height: i32,
    actual_unpack_skip_images: i32,
    has_pixels: bool,
    is_3d_cmd: bool,
) -> AngleGuardDecision {
    // Preserve standard ANGLE/GLES GL_INVALID_VALUE validation and no-op handling.
    if width <= 0 || height <= 0 || depth <= 0 || !has_pixels {
        return allow_decision();
    }

    // Fail closed if ES 3.x pixel store state could not be read.
    if actual_unpack_image_height < 0 || (!is_3d_cmd && actual_unpack_skip_images < 0) {
        SHIELD_TELEMETRY.angle_hits.fetch_add(1, Ordering::Relaxed);
        return reject_decision();
    }

    if !is_3d_cmd {
        let clamp_h = actual_unpack_image_height != 0;
        let clamp_s = actual_unpack_skip_images != 0;
        if clamp_h || clamp_s {
            SHIELD_TELEMETRY.angle_hits.fetch_add(1, Ordering::Relaxed);
            return AngleGuardDecision {
                action: AngleUploadAction::ClampUnpackImageHeight as u32,
                saved_unpack_image_height: actual_unpack_image_height,
                clamped_height: 0,
                saved_unpack_skip_images: actual_unpack_skip_images,
                clamp_image_height: clamp_h,
                clamp_skip_images: clamp_s,
            };
        }
        return allow_decision();
    }

    if actual_unpack_image_height > 0 && actual_unpack_image_height < height {
        SHIELD_TELEMETRY.angle_hits.fetch_add(1, Ordering::Relaxed);
        return reject_decision();
    }

    allow_decision()
}

/// Total number of uploads clamped or rejected by the ANGLE guard.
pub fn mitigation_hit_count() -> u64 {
    SHIELD_TELEMETRY.angle_hits.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_only_es3_prefix() {
        assert!(supports_unpack_queries(b"OpenGL ES 3.0 (ANGLE)"));
        assert!(supports_unpack_queries(b"OpenGL ES 3.2"));
        assert!(!supports_unpack_queries(b"OpenGL ES 2.0"));
        assert!(!supports_unpack_queries(b"OpenGL ES 3.x"));
        assert!(!supports_unpack_queries(b"OpenGL ES 30"));
        assert!(!supports_unpack_queries(b""));
    }

    #[test]
    fn preserves_normal_gl_validation_and_empty_uploads() {
        let before = mitigation_hit_count();
        for (w, h, d, pixels, is_3d) in [
            (-1, 32, 1, true, false),
            (64, -1, 2, true, true),
            (64, 64, -1, false, true),
            (0, 32, 1, true, false),
            (32, 0, 1, true, false),
            (32, 32, 0, true, true),
            (32, 32, 4, false, true),
        ] {
            assert_eq!(
                evaluate_angle_upload(w, h, d, 1, 1, pixels, is_3d).action,
                AngleUploadAction::Allow as u32
            );
            assert_eq!(
                evaluate_angle_upload(w, h, d, -1, -1, pixels, is_3d).action,
                AngleUploadAction::Allow as u32
            );
        }
        assert_eq!(mitigation_hit_count(), before);
    }

    #[test]
    fn allows_zero_2d_and_safe_3d_unpack_states() {
        let before = mitigation_hit_count();
        assert_eq!(
            evaluate_angle_upload(64, 64, 1, 0, 0, true, false).action,
            AngleUploadAction::Allow as u32
        );
        assert_eq!(
            evaluate_angle_upload(64, 64, 4, 0, 2, true, true).action,
            AngleUploadAction::Allow as u32
        );
        assert_eq!(
            evaluate_angle_upload(64, 64, 4, 64, 0, true, true).action,
            AngleUploadAction::Allow as u32
        );
        assert_eq!(
            evaluate_angle_upload(64, 64, 4, 128, 3, true, true).action,
            AngleUploadAction::Allow as u32
        );
        assert_eq!(mitigation_hit_count(), before);
    }

    #[test]
    fn clamps_any_nonzero_2d_unpack_height_and_skip_images() {
        let before = mitigation_hit_count();

        // 2D image_height < height -> clamp image_height only
        assert_eq!(
            evaluate_angle_upload(256, 256, 1, 1, 0, true, false),
            AngleGuardDecision {
                action: AngleUploadAction::ClampUnpackImageHeight as u32,
                saved_unpack_image_height: 1,
                clamped_height: 0,
                saved_unpack_skip_images: 0,
                clamp_image_height: true,
                clamp_skip_images: false,
            }
        );

        // 2D image_height > height (0be1fe5a48) -> clamp image_height to 0
        assert_eq!(
            evaluate_angle_upload(64, 64, 1, 4096, 0, true, false),
            AngleGuardDecision {
                action: AngleUploadAction::ClampUnpackImageHeight as u32,
                saved_unpack_image_height: 4096,
                clamped_height: 0,
                saved_unpack_skip_images: 0,
                clamp_image_height: true,
                clamp_skip_images: false,
            }
        );

        // 2D skip_images > 0 (0be1fe5a48) -> clamp skip_images only
        assert_eq!(
            evaluate_angle_upload(64, 64, 1, 0, 5, true, false),
            AngleGuardDecision {
                action: AngleUploadAction::ClampUnpackImageHeight as u32,
                saved_unpack_image_height: 0,
                clamped_height: 0,
                saved_unpack_skip_images: 5,
                clamp_image_height: false,
                clamp_skip_images: true,
            }
        );

        // 2D both image_height > 0 and skip_images > 0 -> clamp both
        assert_eq!(
            evaluate_angle_upload(64, 64, 1, 128, 7, true, false),
            AngleGuardDecision {
                action: AngleUploadAction::ClampUnpackImageHeight as u32,
                saved_unpack_image_height: 128,
                clamped_height: 0,
                saved_unpack_skip_images: 7,
                clamp_image_height: true,
                clamp_skip_images: true,
            }
        );

        assert_eq!(mitigation_hit_count(), before + 4);
    }

    #[test]
    fn rejects_3d_short_height_even_at_depth_one_and_unavailable_state() {
        let before = mitigation_hit_count();
        // 3D command with depth == 1 must use 3D rules and reject (NOT clamp as 2D)
        assert_eq!(
            evaluate_angle_upload(128, 128, 1, 2, 0, true, true).action,
            AngleUploadAction::RejectInvalidValue as u32
        );
        // 3D command with depth > 1 -> reject
        assert_eq!(
            evaluate_angle_upload(128, 128, 4, 2, 0, true, true).action,
            AngleUploadAction::RejectInvalidValue as u32
        );
        // Unavailable image_height (< 0) -> fail closed
        assert_eq!(
            evaluate_angle_upload(64, 64, 1, -1, 0, true, false).action,
            AngleUploadAction::RejectInvalidValue as u32
        );
        // Unavailable skip_images (< 0) on 2D -> fail closed
        assert_eq!(
            evaluate_angle_upload(64, 64, 1, 0, -1, true, false).action,
            AngleUploadAction::RejectInvalidValue as u32
        );
        assert_eq!(mitigation_hit_count(), before + 4);
    }
}
