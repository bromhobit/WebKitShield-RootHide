//! CVE-2025-14174 (ANGLE Metal backend OOB heap write) guard.
//!
//! Root cause (ANGLE commit 95a32cb):
//! When uploading textures via Metal (`TextureMtl::setPerSliceSubImage`), ANGLE
//! sized the staging buffer from `pixelsDepthPitch` (derived from
//! `GL_UNPACK_IMAGE_HEIGHT`) instead of `pixelsRowPitch * mtlArea.size.height`.
//! Setting `0 < GL_UNPACK_IMAGE_HEIGHT < height` causes an undersized staging
//! buffer and a heap out-of-bounds write during upload.
//!
//! Stateless v0.2 mitigation:
//! Instead of maintaining a mutable per-thread shadow state table for
//! `glPixelStorei` (which could be desynced via `GL_UNPACK_IMAGE_HEIGHT = -1` or
//! `eglMakeCurrent` context switches), the C/Obj-C++ hook queries the real
//! active context's `GL_UNPACK_IMAGE_HEIGHT` via `orig_glGetIntegerv` and passes
//! it to `evaluate_angle_upload`.

use core::sync::atomic::{AtomicU64, Ordering};

/// Action returned to the C hook before calling original ANGLE upload entry points.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AngleUploadAction {
    /// Safe to proceed directly to original ANGLE call.
    Allow = 0,
    /// Vulnerable `0 < actual_unpack_image_height < height` detected:
    /// C hook must set `GL_UNPACK_IMAGE_HEIGHT = clamped_height`, invoke original,
    /// then restore `GL_UNPACK_IMAGE_HEIGHT = saved_unpack_image_height`.
    ClampUnpackImageHeight = 1,
    /// Malformed dimensions or unvalidated 3D OOB read/write hazard:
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

static BLOCKED_OR_CLAMPED_COUNT: AtomicU64 = AtomicU64::new(0);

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

/// Evaluate a 2D/3D/RobustANGLE texture upload against CVE-2025-14174.
///
/// - Negative dimensions are rejected immediately with `RejectInvalidValue`.
/// - Uploads without pixel source (`!has_pixels`) or zero dimensions are allowed.
/// - When `0 < actual_unpack_image_height < height`:
///   * `depth == 1`: clamp `GL_UNPACK_IMAGE_HEIGHT` to `0` (tells GLES/ANGLE to use `height`).
///   * `depth > 1 && is_robust`: clamp `GL_UNPACK_IMAGE_HEIGHT` to `height` (`RobustANGLE`
///     validates `bufSize >= depth * height * rowPitch`, while Metal allocates `height * rowPitch`).
///   * `depth > 1 && !is_robust`: reject with `RejectInvalidValue` to prevent both the
///     Metal heap OOB write and an unvalidated client OOB read.
pub fn evaluate_angle_upload(
    width: i32,
    height: i32,
    depth: i32,
    actual_unpack_image_height: i32,
    has_pixels: bool,
    is_robust: bool,
) -> AngleGuardDecision {
    if width < 0 || height < 0 || depth < 0 {
        BLOCKED_OR_CLAMPED_COUNT.fetch_add(1, Ordering::Relaxed);
        return reject_decision();
    }

    if !has_pixels || width == 0 || height == 0 || depth == 0 {
        return allow_decision();
    }

    if actual_unpack_image_height > 0 && actual_unpack_image_height < height {
        BLOCKED_OR_CLAMPED_COUNT.fetch_add(1, Ordering::Relaxed);
        if depth == 1 {
            return AngleGuardDecision {
                action: AngleUploadAction::ClampUnpackImageHeight as u32,
                saved_unpack_image_height: actual_unpack_image_height,
                clamped_height: 0,
            };
        }
        if is_robust {
            return AngleGuardDecision {
                action: AngleUploadAction::ClampUnpackImageHeight as u32,
                saved_unpack_image_height: actual_unpack_image_height,
                clamped_height: height,
            };
        }
        return reject_decision();
    }

    allow_decision()
}

/// Total number of uploads clamped or rejected by the ANGLE guard.
pub fn mitigation_hit_count() -> u64 {
    BLOCKED_OR_CLAMPED_COUNT.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_default_unpack_image_height_2d_and_3d() {
        assert_eq!(
            evaluate_angle_upload(64, 64, 1, 0, true, false).action,
            AngleUploadAction::Allow as u32
        );
        assert_eq!(
            evaluate_angle_upload(64, 64, 4, 0, true, false).action,
            AngleUploadAction::Allow as u32
        );
        assert_eq!(
            evaluate_angle_upload(64, 64, 4, 0, true, true).action,
            AngleUploadAction::Allow as u32
        );
    }

    #[test]
    fn allows_unpack_image_height_ge_height() {
        assert_eq!(
            evaluate_angle_upload(64, 64, 4, 64, true, false).action,
            AngleUploadAction::Allow as u32
        );
        assert_eq!(
            evaluate_angle_upload(64, 64, 4, 128, true, false).action,
            AngleUploadAction::Allow as u32
        );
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
        assert!(mitigation_hit_count() > before);
    }

    #[test]
    fn clamps_1_slice_robust_upload_to_zero() {
        let decision = evaluate_angle_upload(128, 128, 1, 16, true, true);
        assert_eq!(
            decision,
            AngleGuardDecision {
                action: AngleUploadAction::ClampUnpackImageHeight as u32,
                saved_unpack_image_height: 16,
                clamped_height: 0,
            }
        );
    }

    #[test]
    fn clamps_3d_robust_upload_to_height() {
        let before = mitigation_hit_count();
        let decision = evaluate_angle_upload(128, 128, 4, 2, true, true);
        assert_eq!(
            decision,
            AngleGuardDecision {
                action: AngleUploadAction::ClampUnpackImageHeight as u32,
                saved_unpack_image_height: 2,
                clamped_height: 128,
            }
        );
        assert!(mitigation_hit_count() > before);
    }

    #[test]
    fn rejects_3d_non_robust_upload_when_vulnerable() {
        let before = mitigation_hit_count();
        let decision = evaluate_angle_upload(128, 128, 4, 2, true, false);
        assert_eq!(
            decision.action,
            AngleUploadAction::RejectInvalidValue as u32
        );
        assert!(mitigation_hit_count() > before);
    }

    #[test]
    fn rejects_negative_dimensions() {
        let before = mitigation_hit_count();
        assert_eq!(
            evaluate_angle_upload(-1, 64, 1, 0, false, false).action,
            AngleUploadAction::RejectInvalidValue as u32
        );
        assert_eq!(
            evaluate_angle_upload(64, -1, 2, 0, true, true).action,
            AngleUploadAction::RejectInvalidValue as u32
        );
        assert_eq!(
            evaluate_angle_upload(64, 64, -1, 0, true, false).action,
            AngleUploadAction::RejectInvalidValue as u32
        );
        assert!(mitigation_hit_count() > before);
    }

    #[test]
    fn allows_zero_dimensions_or_no_pixels() {
        assert_eq!(
            evaluate_angle_upload(64, 256, 4, 1, false, false).action,
            AngleUploadAction::Allow as u32
        );
        assert_eq!(
            evaluate_angle_upload(0, 256, 4, 1, true, false).action,
            AngleUploadAction::Allow as u32
        );
        assert_eq!(
            evaluate_angle_upload(64, 0, 4, 1, true, false).action,
            AngleUploadAction::Allow as u32
        );
        assert_eq!(
            evaluate_angle_upload(64, 256, 0, 1, true, false).action,
            AngleUploadAction::Allow as u32
        );
    }
}
