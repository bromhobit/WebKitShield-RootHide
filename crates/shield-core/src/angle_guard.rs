//! CVE-2025-14174 (ANGLE Metal backend OOB heap write) guard.
//!
//! Root cause (ANGLE commit 95a32cb):
//! When uploading textures via Metal (`TextureMtl::setPerSliceSubImage`), ANGLE
//! sized the staging buffer from `pixelsDepthPitch` (derived from
//! `GL_UNPACK_IMAGE_HEIGHT`) instead of `pixelsRowPitch * mtlArea.size.height`.
//! Setting `0 < GL_UNPACK_IMAGE_HEIGHT < height` causes an undersized staging
//! buffer and a heap out-of-bounds write during upload.
//!
//! Stateless v0.3 mitigation:
//! - Before querying `GL_UNPACK_IMAGE_HEIGHT`, the C hook checks `GL_VERSION` starts
//!   with `"OpenGL ES 3."` (WebGL 2 / ES 3.x) so ES 2.0 / WebGL 1 contexts never
//!   receive `GL_INVALID_ENUM` from querying `0x806E`.
//! - Negative or zero dimensions and pixel-less uploads are forwarded untouched so
//!   ANGLE preserves standard OpenGL validation and `glGetError()` semantics.
//! - Unavailable ES 3.x unpack state (`actual_unpack_image_height < 0`) fails closed.
//! - When `0 < actual_unpack_image_height < height`:
//!   * `depth == 1` (2D uploads): GLES 3.0 ignores `UNPACK_IMAGE_HEIGHT`; temporarily
//!     clamp to `0`, invoke original, and restore saved value.
//!   * `depth > 1` (3D uploads): reject cleanly without mutating GL state, blocking
//!     both Metal staging heap OOB write and unvalidated client OOB read.

use core::sync::atomic::Ordering;

use crate::jsc_guard::SHIELD_TELEMETRY;

/// Action returned to the C hook before calling original ANGLE upload entry points.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AngleUploadAction {
    /// Safe to proceed directly to original ANGLE call.
    Allow = 0,
    /// Vulnerable `0 < actual_unpack_image_height < height` on a 2D upload:
    /// C hook must set `GL_UNPACK_IMAGE_HEIGHT = clamped_height`, invoke original,
    /// then restore `GL_UNPACK_IMAGE_HEIGHT = saved_unpack_image_height`.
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
}

#[inline]
const fn allow_decision() -> AngleGuardDecision {
    AngleGuardDecision {
        action: AngleUploadAction::Allow as u32,
        saved_unpack_image_height: 0,
        clamped_height: 0,
    }
}

#[inline]
const fn reject_decision() -> AngleGuardDecision {
    AngleGuardDecision {
        action: AngleUploadAction::RejectInvalidValue as u32,
        saved_unpack_image_height: 0,
        clamped_height: 0,
    }
}

/// Accept only OpenGL ES 3.x contexts where `GL_UNPACK_IMAGE_HEIGHT` is valid.
pub fn supports_unpack_queries(version: &[u8]) -> bool {
    version.starts_with(b"OpenGL ES 3.")
        && version
            .get(b"OpenGL ES 3.".len())
            .is_some_and(u8::is_ascii_digit)
}

/// Evaluate a 2D/3D/`*RobustANGLE` texture upload against CVE-2025-14174.
pub fn evaluate_angle_upload(
    width: i32,
    height: i32,
    depth: i32,
    actual_unpack_image_height: i32,
    has_pixels: bool,
    _is_robust: bool,
) -> AngleGuardDecision {
    // Preserve standard ANGLE/GLES GL_INVALID_VALUE validation and no-op handling.
    if width <= 0 || height <= 0 || depth <= 0 || !has_pixels {
        return allow_decision();
    }

    // Fail closed if ES 3.x GL_UNPACK_IMAGE_HEIGHT state could not be read.
    if actual_unpack_image_height < 0 {
        SHIELD_TELEMETRY.angle_hits.fetch_add(1, Ordering::Relaxed);
        return reject_decision();
    }

    if actual_unpack_image_height > 0 && actual_unpack_image_height < height {
        SHIELD_TELEMETRY.angle_hits.fetch_add(1, Ordering::Relaxed);
        if depth == 1 {
            return AngleGuardDecision {
                action: AngleUploadAction::ClampUnpackImageHeight as u32,
                saved_unpack_image_height: actual_unpack_image_height,
                clamped_height: 0,
            };
        }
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
        for (w, h, d, pixels) in [
            (-1, 32, 1, true),
            (64, -1, 2, true),
            (64, 64, -1, false),
            (0, 32, 1, true),
            (32, 0, 1, true),
            (32, 32, 0, true),
            (32, 32, 4, false),
        ] {
            assert_eq!(
                evaluate_angle_upload(w, h, d, 1, pixels, false).action,
                AngleUploadAction::Allow as u32
            );
            assert_eq!(
                evaluate_angle_upload(w, h, d, -1, pixels, true).action,
                AngleUploadAction::Allow as u32
            );
        }
        assert_eq!(mitigation_hit_count(), before);
    }

    #[test]
    fn allows_safe_unpack_heights() {
        let before = mitigation_hit_count();
        assert_eq!(
            evaluate_angle_upload(64, 64, 1, 0, true, false).action,
            AngleUploadAction::Allow as u32
        );
        assert_eq!(
            evaluate_angle_upload(64, 64, 4, 64, true, false).action,
            AngleUploadAction::Allow as u32
        );
        assert_eq!(
            evaluate_angle_upload(64, 64, 4, 128, true, true).action,
            AngleUploadAction::Allow as u32
        );
        assert_eq!(mitigation_hit_count(), before);
    }

    #[test]
    fn clamps_2d_upload_to_zero_when_vulnerable() {
        let before = mitigation_hit_count();
        let decision = evaluate_angle_upload(256, 256, 1, 1, true, false);
        assert_eq!(
            decision,
            AngleGuardDecision {
                action: AngleUploadAction::ClampUnpackImageHeight as u32,
                saved_unpack_image_height: 1,
                clamped_height: 0,
            }
        );
        assert_eq!(mitigation_hit_count(), before + 1);

        let decision_robust = evaluate_angle_upload(128, 128, 1, 16, true, true);
        assert_eq!(
            decision_robust,
            AngleGuardDecision {
                action: AngleUploadAction::ClampUnpackImageHeight as u32,
                saved_unpack_image_height: 16,
                clamped_height: 0,
            }
        );
        assert_eq!(mitigation_hit_count(), before + 2);
    }

    #[test]
    fn rejects_3d_short_unpack_height_and_unavailable_state() {
        let before = mitigation_hit_count();
        assert_eq!(
            evaluate_angle_upload(128, 128, 4, 2, true, false).action,
            AngleUploadAction::RejectInvalidValue as u32
        );
        assert_eq!(
            evaluate_angle_upload(128, 128, 4, 2, true, true).action,
            AngleUploadAction::RejectInvalidValue as u32
        );
        assert_eq!(
            evaluate_angle_upload(64, 64, 1, -1, true, false).action,
            AngleUploadAction::RejectInvalidValue as u32
        );
        assert_eq!(mitigation_hit_count(), before + 3);
    }
}
