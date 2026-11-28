//! Masked arm64e instruction pattern scanner for `dyld_shared_cache` slices.
//!
//! Used to locate stripped internal C++ functions inside `JavaScriptCore` / `WebCore`
//! using an O(1) RVA hint fast-path with an anchor-word accelerated fallback scan.

const INSN_PACIBSP: u32 = 0xD503_237F;
const INSN_NOP: u32 = 0xD503_201F;

#[inline]
const fn is_common_prologue(pat: u32, msk: u32) -> bool {
    msk == u32::MAX && (pat == INSN_PACIBSP || pat == INSN_NOP)
}

#[inline]
fn read_le_u32(chunk: &[u8]) -> u32 {
    u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
}

#[inline]
fn matches_at(haystack: &[u8], byte_offset: usize, pattern: &[u32], mask: &[u32]) -> bool {
    let Some(pat_bytes) = pattern.len().checked_mul(4) else {
        return false;
    };
    let Some(sub) = byte_offset
        .checked_add(pat_bytes)
        .and_then(|end| haystack.get(byte_offset..end))
    else {
        return false;
    };

    for ((chunk, &pat), &msk) in sub.chunks_exact(4).zip(pattern.iter()).zip(mask.iter()) {
        if (read_le_u32(chunk) & msk) != (pat & msk) {
            return false;
        }
    }
    true
}

/// Pick the best anchor word index in `pattern`/`mask`:
/// highest `mask[i].count_ones()`, preferring words that are non-zero and NOT
/// ubiquitous prologues (`PACIBSP` / `NOP`).
pub fn select_anchor_index(pattern: &[u32], mask: &[u32]) -> usize {
    let mut best_idx = 0usize;
    let mut best_score = (false, false, 0u32);
    for (i, (&pat, &msk)) in pattern.iter().zip(mask.iter()).enumerate() {
        let score = (msk != 0, !is_common_prologue(pat, msk), msk.count_ones());
        if score > best_score {
            best_score = score;
            best_idx = i;
        }
    }
    best_idx
}

/// Scan `haystack` (4-byte aligned ARM64 instruction stream) for `pattern` with `mask`,
/// checking `expected_rva` first in O(1) when provided (`expected_rva != usize::MAX`).
///
/// Each element in `pattern` and `mask` is a 32-bit little-endian ARM64 instruction word.
/// A word matches when `(instruction & mask[i]) == (pattern[i] & mask[i])`.
///
/// Returns `Some(byte_offset)` from the start of `haystack`, or `None` if not found
/// (or if multiple ambiguous matches exist in the fallback scan when `require_unique` is true).
pub fn find_arm64_pattern_with_hint(
    haystack: &[u8],
    pattern: &[u32],
    mask: &[u32],
    expected_rva: usize,
    require_unique: bool,
) -> Option<usize> {
    if pattern.is_empty() || pattern.len() != mask.len() {
        return None;
    }
    let pat_bytes = pattern.len().checked_mul(4)?;
    if haystack.len() < pat_bytes {
        return None;
    }

    // O(1) hint fast-path.
    if expected_rva != usize::MAX
        && expected_rva % 4 == 0
        && expected_rva
            .checked_add(pat_bytes)
            .is_some_and(|end| end <= haystack.len())
        && matches_at(haystack, expected_rva, pattern, mask)
    {
        return Some(expected_rva);
    }

    // Fallback scan accelerated via the highest-selectivity anchor word.
    let anchor_idx = select_anchor_index(pattern, mask);
    let anchor_mask = mask[anchor_idx];
    let anchor_pat = pattern[anchor_idx] & anchor_mask;

    let word_count = haystack.len() / 4;
    let limit = word_count - pattern.len();
    let anchor_slice_start = anchor_idx * 4;
    let anchor_slice_end = (limit + anchor_idx + 1) * 4;

    let mut found: Option<usize> = None;

    for (w, chunk) in haystack[anchor_slice_start..anchor_slice_end]
        .chunks_exact(4)
        .enumerate()
    {
        if (read_le_u32(chunk) & anchor_mask) != anchor_pat {
            continue;
        }
        let byte_off = w * 4;
        if !matches_at(haystack, byte_off, pattern, mask) {
            continue;
        }
        if !require_unique {
            return Some(byte_off);
        }
        if found.is_some() {
            // Ambiguous match — refuse to hook the wrong function.
            return None;
        }
        found = Some(byte_off);
    }

    found
}

/// Convenience wrapper without an RVA hint (`expected_rva = usize::MAX`).
pub fn find_arm64_pattern(
    haystack: &[u8],
    pattern: &[u32],
    mask: &[u32],
    require_unique: bool,
) -> Option<usize> {
    find_arm64_pattern_with_hint(haystack, pattern, mask, usize::MAX, require_unique)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words_to_bytes<const N: usize>(words: &[u32]) -> [u8; N] {
        let mut bytes = [0u8; N];
        for (i, w) in words.iter().enumerate() {
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn finds_unique_arm64_prologue() {
        let code: [u32; 5] = [
            0xD503_201F, // NOP
            0xD503_237F, // PACIBSP
            0xD101_03FF, // SUB SP, SP, #0x40
            0xA903_7BFD, // STP X29, X30, [SP, #0x30]
            0xD65F_0FFF, // RETAA
        ];
        let bytes = words_to_bytes::<20>(&code);
        let pat = [0xD503_237F, 0xD100_03FF, 0xA903_7BFD];
        let mask = [0xFFFF_FFFF, 0xFFC0_03FF, 0xFFFF_FFFF];

        assert_eq!(find_arm64_pattern(&bytes, &pat, &mask, true), Some(4));
    }

    #[test]
    fn fast_path_hits_expected_rva_even_when_duplicate_exists() {
        let code: [u32; 6] = [
            0xD503_237F, // offset 0
            0xD65F_0FFF, // offset 4
            0xD503_201F, // offset 8
            0xD503_201F, // offset 12
            0xD503_237F, // offset 16 (expected_rva)
            0xD65F_0FFF, // offset 20
        ];
        let bytes = words_to_bytes::<24>(&code);
        let pat = [0xD503_237F, 0xD65F_0FFF];
        let mask = [0xFFFF_FFFF, 0xFFFF_FFFF];

        // Even with require_unique=true and another copy at offset 0, expected_rva=16 returns immediately in O(1).
        assert_eq!(
            find_arm64_pattern_with_hint(&bytes, &pat, &mask, 16, true),
            Some(16)
        );
    }

    #[test]
    fn wrong_expected_rva_falls_back_to_full_scan() {
        let code: [u32; 5] = [
            0xD503_201F, // 0
            0xD503_237F, // 4
            0xD101_03FF, // 8
            0xA903_7BFD, // 12
            0xD65F_0FFF, // 16
        ];
        let bytes = words_to_bytes::<20>(&code);
        let pat = [0xD503_237F, 0xD100_03FF, 0xA903_7BFD];
        let mask = [0xFFFF_FFFF, 0xFFC0_03FF, 0xFFFF_FFFF];

        // Wrong aligned hint
        assert_eq!(
            find_arm64_pattern_with_hint(&bytes, &pat, &mask, 0, true),
            Some(4)
        );
        // Unaligned hint
        assert_eq!(
            find_arm64_pattern_with_hint(&bytes, &pat, &mask, 5, true),
            Some(4)
        );
        // Out-of-bounds hint
        assert_eq!(
            find_arm64_pattern_with_hint(&bytes, &pat, &mask, 1024, true),
            Some(4)
        );
    }

    #[test]
    fn selects_non_prologue_highest_mask_anchor() {
        // Skips PACIBSP (32-bit prologue) and picks STP (32-bit non-prologue) over SUB SP (22-bit)
        let pat = [INSN_PACIBSP, 0xD100_03FF, 0xA903_7BFD];
        let mask = [0xFFFF_FFFF, 0xFFC0_03FF, 0xFFFF_FFFF];
        assert_eq!(select_anchor_index(&pat, &mask), 2);

        // Skips NOP/PACIBSP in favor of non-prologue even with fewer masked bits
        let pat2 = [INSN_NOP, INSN_PACIBSP, 0xD100_03FF];
        let mask2 = [0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFC0_03FF];
        assert_eq!(select_anchor_index(&pat2, &mask2), 2);

        // Never selects a zero-mask wildcard over a prologue
        let pat3 = [INSN_PACIBSP, 0x0000_0000];
        let mask3 = [0xFFFF_FFFF, 0x0000_0000];
        assert_eq!(select_anchor_index(&pat3, &mask3), 0);
    }

    #[test]
    fn rejects_ambiguous_match_when_unique_required() {
        let code: [u32; 4] = [0xD503_237F, 0xD65F_0FFF, 0xD503_237F, 0xD65F_0FFF];
        let bytes = words_to_bytes::<16>(&code);
        let pat = [0xD503_237F, 0xD65F_0FFF];
        let mask = [0xFFFF_FFFF, 0xFFFF_FFFF];

        assert_eq!(
            find_arm64_pattern_with_hint(&bytes, &pat, &mask, usize::MAX, true),
            None
        );
        assert_eq!(
            find_arm64_pattern_with_hint(&bytes, &pat, &mask, usize::MAX, false),
            Some(0)
        );
    }

    #[test]
    fn validates_edge_case_inputs() {
        let bytes = [0u8; 11];
        assert_eq!(
            find_arm64_pattern_with_hint(&bytes, &[], &[], usize::MAX, true),
            None
        );
        assert_eq!(
            find_arm64_pattern_with_hint(&bytes, &[1, 2], &[1], usize::MAX, true),
            None
        );
        // 3 words = 12 bytes > 11 bytes available
        assert_eq!(
            find_arm64_pattern_with_hint(&bytes, &[0, 0, 0], &[0, 0, 0], usize::MAX, true),
            None
        );
    }
}
