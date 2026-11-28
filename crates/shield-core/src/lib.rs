//! C FFI surface for `libshield_core.a` linked into the RootHide Obj-C++ tweak.

#![cfg_attr(not(test), no_std)]

pub mod angle_guard;
pub mod jsc_guard;
pub mod pattern;

use core::ffi::{c_char, CStr};
use core::slice;

use angle_guard::AngleGuardDecision;
use jsc_guard::{ProcessRole, ShieldTelemetry, SHIELD_TELEMETRY};

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("brk #0x1", options(noreturn, nomem, nostack));
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("ud2", options(noreturn, nomem, nostack));
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    loop {
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

/// Initialize the shield core for the current process name (C string).
/// Returns the classified `ProcessRole` (`0 = Unknown` means do not install hooks).
///
/// # Safety
/// A non-null pointer must refer to a readable, NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn shield_init_for_process(proc_name: *const c_char) -> u32 {
    if proc_name.is_null() {
        jsc_guard::set_process_role(ProcessRole::Unknown);
        return ProcessRole::Unknown as u32;
    }
    let name = unsafe { CStr::from_ptr(proc_name) };
    let role = name.to_str().map_or(ProcessRole::Unknown, jsc_guard::classify_process);
    jsc_guard::set_process_role(role);
    role as u32
}

/// Gate target-specific hooks strictly to unpatched iOS 18.5 build `22F76`.
///
/// # Safety
/// Non-null `build` must be readable for `build_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn shield_is_supported_system(
    major: i64,
    minor: i64,
    patch: i64,
    build: *const u8,
    build_len: usize,
) -> bool {
    if build.is_null() || build_len != b"22F76".len() {
        return false;
    }
    let build_slice = unsafe { slice::from_raw_parts(build, build_len) };
    jsc_guard::is_supported_system((major, minor, patch), build_slice)
}

#[no_mangle]
pub extern "C" fn shield_mark_patch_active(patch_bit: u32) {
    jsc_guard::mark_patch_active(patch_bit);
}

#[no_mangle]
pub extern "C" fn shield_active_patches_mask() -> u32 {
    jsc_guard::active_patches_mask()
}

/// Accept only OpenGL ES 3.x contexts where `GL_UNPACK_IMAGE_HEIGHT` is valid.
///
/// # Safety
/// A non-null pointer must refer to a readable, NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn shield_angle_supports_unpack_queries(version: *const c_char) -> bool {
    !version.is_null()
        && angle_guard::supports_unpack_queries(unsafe { CStr::from_ptr(version) }.to_bytes())
}

/// CVE-2025-14174: statelessly evaluate 2D/3D/`*RobustANGLE` texture upload using
/// actual GL context `GL_UNPACK_IMAGE_HEIGHT` and `GL_UNPACK_SKIP_IMAGES` state.
#[no_mangle]
pub extern "C" fn shield_angle_evaluate_upload(
    width: i32,
    height: i32,
    depth: i32,
    actual_unpack_image_height: i32,
    actual_unpack_skip_images: i32,
    has_pixels: bool,
    is_3d_cmd: bool,
) -> AngleGuardDecision {
    angle_guard::evaluate_angle_upload(
        width,
        height,
        depth,
        actual_unpack_image_height,
        actual_unpack_skip_images,
        has_pixels,
        is_3d_cmd,
    )
}

#[no_mangle]
pub extern "C" fn shield_angle_hit_count() -> u64 {
    angle_guard::mitigation_hit_count()
}

#[no_mangle]
pub extern "C" fn shield_should_clear_yarr_global_atom(
    flags: u16,
    error_code: u8,
    specific_pattern: u8,
    has_atom_ptr: bool,
    atom_len: u32,
    pattern_len: u32,
) -> bool {
    jsc_guard::should_clear_yarr_global_atom(
        flags,
        error_code,
        specific_pattern,
        has_atom_ptr,
        atom_len,
        pattern_len,
    )
}

#[no_mangle]
pub extern "C" fn shield_record_regexp_atom_clear() {
    jsc_guard::record_regexp_atom_clear();
}

#[no_mangle]
pub extern "C" fn shield_regexp_atom_cleared_count() -> u64 {
    jsc_guard::regexp_atom_cleared_count()
}

#[no_mangle]
pub extern "C" fn shield_telemetry_ptr() -> *const ShieldTelemetry {
    &SHIELD_TELEMETRY
}

/// Masked ARM64 instruction pattern search inside a Mach-O `__TEXT,__text` range.
/// Checks `expected_rva` first when `!require_unique`.
/// Returns byte offset from `base`, or `usize::MAX` if not found / ambiguous.
///
/// # Safety
/// Non-null input pointers must be readable for the corresponding byte or word counts.
#[no_mangle]
pub unsafe extern "C" fn shield_find_arm64_pattern_with_hint(
    base: *const u8,
    len: usize,
    pattern: *const u32,
    mask: *const u32,
    word_count: usize,
    expected_rva: usize,
    require_unique: bool,
) -> usize {
    if base.is_null()
        || pattern.is_null()
        || mask.is_null()
        || len == 0
        || word_count == 0
        || len > isize::MAX as usize
    {
        return usize::MAX;
    }
    let Some(pat_bytes) = word_count.checked_mul(4) else {
        return usize::MAX;
    };
    if len < pat_bytes || pat_bytes > isize::MAX as usize {
        return usize::MAX;
    }
    if (pattern as usize) % core::mem::align_of::<u32>() != 0
        || (mask as usize) % core::mem::align_of::<u32>() != 0
    {
        return usize::MAX;
    }

    let haystack = unsafe { slice::from_raw_parts(base, len) };
    let pat = unsafe { slice::from_raw_parts(pattern, word_count) };
    let msk = unsafe { slice::from_raw_parts(mask, word_count) };
    pattern::find_arm64_pattern_with_hint(haystack, pat, msk, expected_rva, require_unique)
        .unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_surface_end_to_end() {
        unsafe {
            assert_eq!(shield_init_for_process(core::ptr::null()), 0);
            assert_eq!(
                shield_init_for_process(c"com.apple.WebKit.WebContent".as_ptr()),
                ProcessRole::WebContent as u32
            );
            assert_eq!(
                shield_telemetry_ptr()
                    .as_ref()
                    .unwrap()
                    .process_role
                    .load(core::sync::atomic::Ordering::Acquire),
                ProcessRole::WebContent as u32
            );
            assert_eq!(
                shield_init_for_process(c"Telegram".as_ptr()),
                ProcessRole::Unknown as u32
            );

            assert!(shield_is_supported_system(18, 5, 0, b"22F76".as_ptr(), 5));
            assert!(!shield_is_supported_system(18, 6, 0, b"22F76".as_ptr(), 5));
            assert!(!shield_is_supported_system(18, 5, 0, core::ptr::null(), 5));

            assert!(shield_angle_supports_unpack_queries(
                c"OpenGL ES 3.0 (ANGLE)".as_ptr()
            ));
            assert!(!shield_angle_supports_unpack_queries(
                c"OpenGL ES 2.0 (ANGLE)".as_ptr()
            ));
            assert!(!shield_angle_supports_unpack_queries(core::ptr::null()));
        }

        shield_mark_patch_active(jsc_guard::PATCH_CVE_2025_43529_FTL_GUARD);
        shield_mark_patch_active(jsc_guard::PATCH_CVE_2025_31277_WEBKIT);
        assert_ne!(
            shield_active_patches_mask() & jsc_guard::PATCH_CVE_2025_43529_FTL_GUARD,
            0
        );
        assert_ne!(
            shield_active_patches_mask() & jsc_guard::PATCH_CVE_2025_31277_WEBKIT,
            0
        );

        let before = shield_angle_hit_count();
        let d2d = shield_angle_evaluate_upload(128, 128, 1, 2, 3, true, false);
        assert_eq!(d2d.action, 1);
        assert_eq!(d2d.saved_unpack_image_height, 2);
        assert_eq!(d2d.clamped_height, 0);
        assert_eq!(d2d.saved_unpack_skip_images, 3);
        assert!(d2d.clamp_image_height);
        assert!(d2d.clamp_skip_images);
        let d3d = shield_angle_evaluate_upload(128, 128, 1, 2, 0, true, true);
        assert_eq!(d3d.action, 2);
        assert_eq!(shield_angle_hit_count(), before + 2);

        assert!(shield_should_clear_yarr_global_atom(0x2, 0, 1, true, 1, 1));
        assert!(!shield_should_clear_yarr_global_atom(0x102, 0, 1, true, 1, 1));
        assert!(!shield_should_clear_yarr_global_atom(0x2, 0, 1, true, 0, 1));
        assert!(!shield_should_clear_yarr_global_atom(0x2, 0, 1, true, 4, 3));
        let prev_re = shield_regexp_atom_cleared_count();
        shield_record_regexp_atom_clear();
        assert_eq!(shield_regexp_atom_cleared_count(), prev_re + 1);
        unsafe {
            assert_eq!(
                (*shield_telemetry_ptr()).magic,
                jsc_guard::TELEMETRY_MAGIC
            );
        }

        let code: [u32; 4] = [0xD503_201F, 0xD503_237F, 0xD101_03FF, 0xA903_7BFD];
        let mut bytes = [0u8; 16];
        for (i, w) in code.iter().enumerate() {
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        let pat = [0xD503_237F, 0xD100_03FF, 0xA903_7BFD];
        let mask = [0xFFFF_FFFF, 0xFFC0_03FF, 0xFFFF_FFFF];

        unsafe {
            assert_eq!(
                shield_find_arm64_pattern_with_hint(
                    bytes.as_ptr(),
                    bytes.len(),
                    pat.as_ptr(),
                    mask.as_ptr(),
                    pat.len(),
                    4,
                    true,
                ),
                4
            );
            assert_eq!(
                shield_find_arm64_pattern_with_hint(
                    core::ptr::null(),
                    bytes.len(),
                    pat.as_ptr(),
                    mask.as_ptr(),
                    pat.len(),
                    usize::MAX,
                    true,
                ),
                usize::MAX
            );
        }
    }
}
