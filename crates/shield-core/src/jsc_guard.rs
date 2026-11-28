//! JSC / WebKit CVE backport policy registry & live telemetry.
//!
//! Tracks active targeted mitigations, enforces exact WebKit XPC process and
//! iOS build gating, and validates CVE-2025-31277 `YarrPattern` invariants.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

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

/// Magic header for `SHIELD_TELEMETRY` ("WKSH" v0.3).
pub const TELEMETRY_MAGIC: u64 = 0x574B_5348_0003_0000;

/// Exported atomic telemetry block inspectable out-of-process via `vm_read_overwrite`.
#[repr(C)]
pub struct ShieldTelemetry {
    pub magic: u64,
    pub active_patches: AtomicU32,
    pub process_role: AtomicU32,
    pub angle_hits: AtomicU64,
    pub regexp_atom_clears: AtomicU64,
}

#[no_mangle]
pub static SHIELD_TELEMETRY: ShieldTelemetry = ShieldTelemetry {
    magic: TELEMETRY_MAGIC,
    active_patches: AtomicU32::new(0),
    process_role: AtomicU32::new(ProcessRole::Unknown as u32),
    angle_hits: AtomicU64::new(0),
    regexp_atom_clears: AtomicU64::new(0),
};

/// `JSC::Yarr::Flags::Global` bit (`1 << 1` from `YarrFlags.h`).
pub const YARR_FLAG_GLOBAL: u16 = 1 << 1;

/// Defined flag bits (`0..7`) in `JSC::Yarr::Flags`.
pub const YARR_VALID_FLAGS_MASK: u16 = 0x00FF;

/// `JSC::Yarr::SpecificPattern::Atom` (`1` from `Yarr.h`).
pub const YARR_SPECIFIC_PATTERN_ATOM: u8 = 1;

pub fn set_process_role(role: ProcessRole) {
    SHIELD_TELEMETRY
        .process_role
        .store(role as u32, Ordering::Release);
}

pub fn get_process_role() -> u32 {
    SHIELD_TELEMETRY.process_role.load(Ordering::Acquire)
}

pub fn mark_patch_active(bit: u32) {
    SHIELD_TELEMETRY
        .active_patches
        .fetch_or(bit, Ordering::AcqRel);
}

pub fn active_patches_mask() -> u32 {
    SHIELD_TELEMETRY.active_patches.load(Ordering::Acquire)
}

/// Exact basename classification for iOS WebKit XPC/ExtensionKit services.
///
/// Returns `ProcessRole::Unknown` for all user apps (`Telegram`, `MobileSafari`,
/// banking apps, `Sileo`) and unrecognized variants so RootHide isolation holds.
pub fn classify_process(name: &str) -> ProcessRole {
    match name.rsplit('/').next().unwrap_or(name) {
        "com.apple.WebKit.WebContent"
        | "com.apple.WebKit.WebContent.CaptivePortal"
        | "com.apple.WebKit.WebContent.EnhancedSecurity" => ProcessRole::WebContent,
        "com.apple.WebKit.GPU" => ProcessRole::Gpu,
        "com.apple.WebKit.Networking" => ProcessRole::Networking,
        _ => ProcessRole::Unknown,
    }
}

/// Gate target-specific hooks strictly to unpatched iOS 18.5 (`22F76`).
pub fn is_supported_system(version: (i64, i64, i64), build: &[u8]) -> bool {
    version == (18, 5, 0) && build == b"22F76"
}

/// Returns `true` when `YarrPattern::compile` produced a valid global
/// literal-atom pattern that would route `matchGlobal` / `SubstringGlobalAtomCache`
/// / DFG fast global match through `tryCreateContiguousArrayWithPattern()` (CVE-2025-31277),
/// AND all struct layout invariants (valid flag bits, non-empty atom <= pattern_len) hold.
#[inline]
pub const fn should_clear_yarr_global_atom(
    flags: u16,
    error_code: u8,
    specific_pattern: u8,
    has_atom_ptr: bool,
    atom_len: u32,
    pattern_len: u32,
) -> bool {
    error_code == 0
        && (flags & !YARR_VALID_FLAGS_MASK) == 0
        && (flags & YARR_FLAG_GLOBAL) != 0
        && specific_pattern == YARR_SPECIFIC_PATTERN_ATOM
        && has_atom_ptr
        && atom_len > 0
        && atom_len <= pattern_len
}

pub fn record_regexp_atom_clear() {
    SHIELD_TELEMETRY
        .regexp_atom_clears
        .fetch_add(1, Ordering::Relaxed);
}

pub fn regexp_atom_cleared_count() -> u64 {
    SHIELD_TELEMETRY.regexp_atom_clears.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_only_exact_webkit_xpc_services() {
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

        for other in [
            "",
            "Telegram",
            "MobileSafari",
            "Sileo",
            "com.bank.Mobile",
            "com.evil.com.apple.WebKit.WebContent",
            "com.apple.WebKit.WebContentFake",
            "com.apple.WebKit.WebContent.other",
            "com.apple.WebKit.GPU.extra",
            "com.apple.WebKit.Networking.",
            "/xpc/com.apple.WebKit.GPU/",
        ] {
            assert_eq!(classify_process(other), ProcessRole::Unknown, "{other}");
        }
    }

    #[test]
    fn gates_only_ios_18_5_build_22f76() {
        assert!(is_supported_system((18, 5, 0), b"22F76"));
        for version in [(18, 4, 1), (18, 5, 1), (18, 6, 0), (26, 2, 0), (-1, 5, 0)] {
            assert!(!is_supported_system(version, b"22F76"), "{version:?}");
        }
        for build in [
            b"".as_slice(),
            b"22F75",
            b"22F76a",
            b"22F760",
            b"22F76\0",
            b"22f76",
            b"22G86",
        ] {
            assert!(!is_supported_system((18, 5, 0), build));
        }
    }

    #[test]
    fn tracks_telemetry_and_patch_bits() {
        assert_eq!(SHIELD_TELEMETRY.magic, TELEMETRY_MAGIC);

        set_process_role(ProcessRole::WebContent);
        assert_eq!(get_process_role(), ProcessRole::WebContent as u32);

        let expected = PATCH_CVE_2025_14174_ANGLE
            | PATCH_CVE_2025_43529_FTL_GUARD
            | PATCH_CVE_2025_43529_JSC_DSC
            | PATCH_CVE_2025_31277_WEBKIT;
        mark_patch_active(PATCH_CVE_2025_14174_ANGLE);
        mark_patch_active(PATCH_CVE_2025_43529_FTL_GUARD);
        mark_patch_active(PATCH_CVE_2025_43529_JSC_DSC);
        mark_patch_active(PATCH_CVE_2025_31277_WEBKIT);
        assert_eq!(active_patches_mask() & expected, expected);

        let before = regexp_atom_cleared_count();
        record_regexp_atom_clear();
        assert_eq!(regexp_atom_cleared_count(), before + 1);
    }

    #[test]
    fn validates_cve_2025_31277_yarr_global_atom_policy() {
        // Matching global literal atom -> clear m_atom
        assert!(should_clear_yarr_global_atom(
            YARR_FLAG_GLOBAL,
            0,
            YARR_SPECIFIC_PATTERN_ATOM,
            true,
            1,
            1
        ));
        assert!(should_clear_yarr_global_atom(
            YARR_FLAG_GLOBAL | 0x08, // global + multiline
            0,
            YARR_SPECIFIC_PATTERN_ATOM,
            true,
            3,
            5
        ));

        // Non-global regex -> preserve m_atom optimization
        assert!(!should_clear_yarr_global_atom(
            0,
            0,
            YARR_SPECIFIC_PATTERN_ATOM,
            true,
            1,
            1
        ));
        // Parse error -> do not touch
        assert!(!should_clear_yarr_global_atom(
            YARR_FLAG_GLOBAL,
            1,
            YARR_SPECIFIC_PATTERN_ATOM,
            true,
            1,
            1
        ));
        // Invalid high flag bits -> fail closed (layout guard)
        assert!(!should_clear_yarr_global_atom(
            YARR_FLAG_GLOBAL | 0x0100,
            0,
            YARR_SPECIFIC_PATTERN_ATOM,
            true,
            1,
            1
        ));
        // Non-atom specific pattern -> skip
        assert!(!should_clear_yarr_global_atom(
            YARR_FLAG_GLOBAL,
            0,
            0,
            true,
            1,
            1
        ));
        // Null m_atom pointer -> nothing to clear
        assert!(!should_clear_yarr_global_atom(
            YARR_FLAG_GLOBAL,
            0,
            YARR_SPECIFIC_PATTERN_ATOM,
            false,
            1,
            1
        ));
        // Zero atom_len or atom_len > pattern_len -> fail closed
        assert!(!should_clear_yarr_global_atom(
            YARR_FLAG_GLOBAL,
            0,
            YARR_SPECIFIC_PATTERN_ATOM,
            true,
            0,
            1
        ));
        assert!(!should_clear_yarr_global_atom(
            YARR_FLAG_GLOBAL,
            0,
            YARR_SPECIFIC_PATTERN_ATOM,
            true,
            4,
            3
        ));
    }
}
