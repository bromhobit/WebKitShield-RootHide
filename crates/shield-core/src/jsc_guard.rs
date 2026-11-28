//! JSC / WebKit CVE backport status & runtime policy registry.
//!
//! Tracks which targeted DarkSword WebKit/JSC/ANGLE mitigations are active in
//! the current process without disabling Baseline/DFG/Wasm JIT globally.

use core::sync::atomic::{AtomicU32, Ordering};

/// Process role detected at constructor time.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessRole {
    Unknown = 0,
    WebContent = 1,
    Gpu = 2,
    Networking = 3,
}

/// Bitmask of active backport patches (mirrors `enum ShieldPatchBit` in `shield_core.h`).
pub const PATCH_CVE_2025_14174_ANGLE: u32 = 1 << 0;
pub const PATCH_CVE_2025_43529_FTL_GUARD: u32 = 1 << 1;
pub const PATCH_CVE_2025_43529_JSC_DSC: u32 = 1 << 2;
pub const PATCH_CVE_2025_31277_WEBKIT: u32 = 1 << 3;

static ACTIVE_PATCHES: AtomicU32 = AtomicU32::new(0);
static PROCESS_ROLE: AtomicU32 = AtomicU32::new(ProcessRole::Unknown as u32);

pub fn set_process_role(role: ProcessRole) {
    PROCESS_ROLE.store(role as u32, Ordering::Release);
}

pub fn get_process_role() -> u32 {
    PROCESS_ROLE.load(Ordering::Acquire)
}

pub fn mark_patch_active(bit: u32) {
    ACTIVE_PATCHES.fetch_or(bit, Ordering::AcqRel);
}

pub fn active_patches_mask() -> u32 {
    ACTIVE_PATCHES.load(Ordering::Acquire)
}

#[inline]
fn matches_xpc_prefix(base: &str, exact: &str) -> bool {
    base == exact
        || base
            .strip_prefix(exact)
            .is_some_and(|rest| rest.starts_with('.'))
}

/// Classify a process executable basename/bundle identifier into a `ProcessRole`.
///
/// Crucially, returns `ProcessRole::Unknown` for normal user apps (e.g. `Telegram`,
/// `MobileSafari`, banking apps, `Sileo`) so the tweak refuses to hook them even
/// if injected outside the WebKit XPC filter.
pub fn classify_process(name: &str) -> ProcessRole {
    let base = name.rsplit('/').next().unwrap_or(name);
    if matches_xpc_prefix(base, "com.apple.WebKit.WebContent") {
        ProcessRole::WebContent
    } else if matches_xpc_prefix(base, "com.apple.WebKit.GPU") {
        ProcessRole::Gpu
    } else if matches_xpc_prefix(base, "com.apple.WebKit.Networking") {
        ProcessRole::Networking
    } else {
        ProcessRole::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_only_webkit_xpc_processes() {
        assert_eq!(
            classify_process("com.apple.WebKit.WebContent"),
            ProcessRole::WebContent
        );
        assert_eq!(
            classify_process("com.apple.WebKit.WebContent.CaptivePortal"),
            ProcessRole::WebContent
        );
        assert_eq!(
            classify_process("com.apple.WebKit.WebContent.EnhancedSecurity"),
            ProcessRole::WebContent
        );
        assert_eq!(
            classify_process(
                "/System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.WebContent.xpc/com.apple.WebKit.WebContent"
            ),
            ProcessRole::WebContent
        );
        assert_eq!(classify_process("com.apple.WebKit.GPU"), ProcessRole::Gpu);
        assert_eq!(
            classify_process("com.apple.WebKit.Networking"),
            ProcessRole::Networking
        );

        // Never hook user apps or lookalike identifiers (preserves RootHide blacklist isolation)
        assert_eq!(classify_process("Telegram"), ProcessRole::Unknown);
        assert_eq!(classify_process("MobileSafari"), ProcessRole::Unknown);
        assert_eq!(classify_process("Sileo"), ProcessRole::Unknown);
        assert_eq!(classify_process("com.bank.Mobile"), ProcessRole::Unknown);
        assert_eq!(
            classify_process("com.evil.com.apple.WebKit.WebContent"),
            ProcessRole::Unknown
        );
        assert_eq!(
            classify_process("com.apple.WebKit.WebContentFake"),
            ProcessRole::Unknown
        );
        assert_eq!(classify_process(""), ProcessRole::Unknown);
    }

    #[test]
    fn tracks_active_patch_bits() {
        let expected = PATCH_CVE_2025_14174_ANGLE
            | PATCH_CVE_2025_43529_FTL_GUARD
            | PATCH_CVE_2025_43529_JSC_DSC
            | PATCH_CVE_2025_31277_WEBKIT;
        mark_patch_active(PATCH_CVE_2025_14174_ANGLE);
        mark_patch_active(PATCH_CVE_2025_43529_FTL_GUARD);
        mark_patch_active(PATCH_CVE_2025_43529_JSC_DSC);
        mark_patch_active(PATCH_CVE_2025_31277_WEBKIT);
        assert_eq!(active_patches_mask() & expected, expected);
    }
}
