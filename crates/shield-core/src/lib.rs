//! C FFI surface for `libshield_core.a` linked into the RootHide Obj-C++ tweak.

#![cfg_attr(not(test), no_std)]

pub mod angle_guard;
pub mod jsc_guard;
pub mod pattern;

use core::ffi::c_char;
use core::slice;

use angle_guard::AngleGuardDecision;
use jsc_guard::ProcessRole;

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
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[no_mangle]
pub extern "C" fn shield_init_for_process(proc_name: *const c_char) -> u32 {
    if proc_name.is_null() {
        jsc_guard::set_process_role(ProcessRole::Unknown);
        return ProcessRole::Unknown as u32;
    }
    let role = unsafe {
        let mut len = 0usize;
        while len < 1024 && *proc_name.add(len) != 0 {
            len += 1;
        }
        let bytes = slice::from_raw_parts(proc_name as *const u8, len);
        match core::str::from_utf8(bytes) {
            Ok(s) => jsc_guard::classify_process(s),
            Err(_) => ProcessRole::Unknown,
        }
    };
    jsc_guard::set_process_role(role);
    role as u32
}

#[no_mangle]
pub extern "C" fn shield_mark_patch_active(patch_bit: u32) {
    jsc_guard::mark_patch_active(patch_bit);
}

#[no_mangle]
pub extern "C" fn shield_active_patches_mask() -> u32 {
    jsc_guard::active_patches_mask()
}

/// CVE-2025-14174: statelessly evaluate 2D/3D/RobustANGLE texture upload using
/// actual GL context `GL_UNPACK_IMAGE_HEIGHT` state.
#[no_mangle]
pub extern "C" fn shield_angle_evaluate_upload(
    width: i32,
    height: i32,
    depth: i32,
    actual_unpack_image_height: i32,
    has_pixels: bool,
    is_robust: bool,
) -> AngleGuardDecision {
    angle_guard::evaluate_angle_upload(
        width,
        height,
        depth,
        actual_unpack_image_height,
        has_pixels,
        is_robust,
    )
}

#[no_mangle]
pub extern "C" fn shield_angle_hit_count() -> u64 {
    angle_guard::mitigation_hit_count()
}

/// Masked ARM64 instruction pattern search inside a Mach-O `__TEXT,__text` range.
/// Checks `expected_rva` first in O(1) when `expected_rva != usize::MAX`.
/// Returns byte offset from `base`, or `usize::MAX` if not found / ambiguous.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[no_mangle]
pub extern "C" fn shield_find_arm64_pattern_with_hint(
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
        assert_eq!(shield_init_for_process(core::ptr::null()), 0);
        assert_eq!(
            shield_init_for_process(c"com.apple.WebKit.WebContent".as_ptr()),
            ProcessRole::WebContent as u32
        );
        assert_eq!(
            shield_init_for_process(c"Telegram".as_ptr()),
            ProcessRole::Unknown as u32
        );

        shield_mark_patch_active(jsc_guard::PATCH_CVE_2025_43529_FTL_GUARD);
        assert_ne!(
            shield_active_patches_mask() & jsc_guard::PATCH_CVE_2025_43529_FTL_GUARD,
            0
        );

        let before = shield_angle_hit_count();
        let d = shield_angle_evaluate_upload(128, 128, 4, 2, true, true);
        assert_eq!(d.action, 1);
        assert_eq!(d.saved_unpack_image_height, 2);
        assert_eq!(d.clamped_height, 128);
        assert!(shield_angle_hit_count() > before);

        let code: [u32; 4] = [0xD503_201F, 0xD503_237F, 0xD101_03FF, 0xA903_7BFD];
        let mut bytes = [0u8; 16];
        for (i, w) in code.iter().enumerate() {
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        let pat = [0xD503_237F, 0xD100_03FF, 0xA903_7BFD];
        let mask = [0xFFFF_FFFF, 0xFFC0_03FF, 0xFFFF_FFFF];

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
