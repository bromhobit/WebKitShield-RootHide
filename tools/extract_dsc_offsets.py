#!/usr/bin/env python3
"""
Extract and verify unique ARM64 instruction signatures from an iOS 18.5 (A13)
Mach-O slice (__TEXT,__text) extracted from dyld_shared_cache.

Examples:
  python3 tools/extract_dsc_offsets.py --selftest

  python3 tools/extract_dsc_offsets.py \
    --binary /path/to/JavaScriptCore_ios18_5_arm64e \
    --offset 0x123456 \
    --words 8 \
    --cve CVE-2025-43529 \
    --patch-kind wrapper

  python3 tools/extract_dsc_offsets.py \
    --binary /path/to/JavaScriptCore_ios18_5_arm64e \
    --rva 0x123456 \
    --words 8 \
    --cve CVE-2025-31277 \
    --patch-kind force_ret_true
"""

import argparse
import array
import re
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64E = 2
LC_SEGMENT_64 = 0x19

PACIBSP_WORD = 0xD503237F
NOP_WORD = 0xD503201F

PATCH_KIND_MAP = {
    "wrapper": "SHIELD_DSC_PATCH_WRAPPER",
    "force_ret_true": "SHIELD_DSC_PATCH_FORCE_RET_TRUE",
}


@dataclass(frozen=True)
class TextSection:
    seg_vmaddr: int
    seg_vmsize: int
    seg_fileoff: int
    seg_filesize: int
    sect_addr: int
    sect_size: int
    sect_offset: int


def slice_arm64_macho(data: bytes) -> bytes:
    """Return a single arm64/arm64e MH_MAGIC_64 slice from raw or FAT Mach-O bytes."""
    if len(data) < 32:
        raise ValueError("Input buffer is smaller than a 64-bit Mach-O header (32 bytes).")

    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_be == FAT_MAGIC:
        nfat_arch = struct.unpack_from(">I", data, 4)[0]
        if 8 + nfat_arch * 20 > len(data):
            raise ValueError("Truncated FAT Mach-O header.")
        chosen: Optional[Tuple[int, int, int]] = None
        for i in range(nfat_arch):
            cputype, cpusubtype, offset, size, _align = struct.unpack_from(
                ">IIIII", data, 8 + i * 20
            )
            if cputype == CPU_TYPE_ARM64:
                is_arm64e = (cpusubtype & 0xFF) == CPU_SUBTYPE_ARM64E
                if is_arm64e:
                    chosen = (offset, size, cpusubtype)
                    break
                if chosen is None:
                    chosen = (offset, size, cpusubtype)
        if chosen is None:
            raise ValueError("FAT Mach-O does not contain an arm64/arm64e slice.")
        offset, size, _ = chosen
        if offset + size > len(data):
            raise ValueError("FAT Mach-O slice extends past end of file.")
        data = data[offset : offset + size]
        if len(data) < 32:
            raise ValueError("Selected Mach-O slice is truncated.")

    magic_le = struct.unpack_from("<I", data, 0)[0]
    if magic_le != MH_MAGIC_64:
        raise ValueError(
            f"Unsupported Mach-O magic 0x{magic_le:08x}; expected MH_MAGIC_64 (0x{MH_MAGIC_64:08x})."
        )
    return data


def parse_macho64_text_section(data: bytes) -> TextSection:
    """Parse 64-bit Mach-O headers and locate __TEXT,__text."""
    (
        magic,
        cputype,
        _cpusubtype,
        _filetype,
        ncmds,
        sizeofcmds,
        _flags,
        _reserved,
    ) = struct.unpack_from("<IIIIIIII", data, 0)

    if magic != MH_MAGIC_64:
        raise ValueError(f"Expected MH_MAGIC_64 (0x{MH_MAGIC_64:08x}), got 0x{magic:08x}.")
    if cputype != CPU_TYPE_ARM64:
        raise ValueError(
            f"Expected CPU_TYPE_ARM64 (0x{CPU_TYPE_ARM64:08x}), got 0x{cputype:08x}."
        )
    if 32 + sizeofcmds > len(data):
        raise ValueError("Mach-O load commands extend past end of file.")

    pos = 32
    end_cmds = 32 + sizeofcmds
    for _ in range(ncmds):
        if pos + 8 > end_cmds:
            raise ValueError("Truncated Mach-O load command.")
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmdsize < 8 or pos + cmdsize > end_cmds:
            raise ValueError(f"Invalid Mach-O load command size {cmdsize} at offset 0x{pos:x}.")

        if cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                raise ValueError(f"Truncated LC_SEGMENT_64 command at offset 0x{pos:x}.")
            (
                _cmd,
                _cmdsize,
                raw_segname,
                vmaddr,
                vmsize,
                fileoff,
                filesize,
                _maxprot,
                _initprot,
                nsects,
                _flags_seg,
            ) = struct.unpack_from("<II16sQQQQIIII", data, pos)
            segname = raw_segname.split(b"\x00", 1)[0].decode("ascii", errors="replace")
            if 72 + nsects * 80 > cmdsize:
                raise ValueError(f"Segment {segname} section list overflows LC_SEGMENT_64.")
            if segname == "__TEXT":
                for i in range(nsects):
                    sec_off = pos + 72 + i * 80
                    (
                        raw_sectname,
                        raw_sec_segname,
                        addr,
                        size,
                        offset,
                        _align,
                        _reloff,
                        _nreloc,
                        _sec_flags,
                        _r1,
                        _r2,
                        _r3,
                    ) = struct.unpack_from("<16s16sQQIIIIIIII", data, sec_off)
                    sectname = raw_sectname.split(b"\x00", 1)[0].decode(
                        "ascii", errors="replace"
                    )
                    sec_segname = raw_sec_segname.split(b"\x00", 1)[0].decode(
                        "ascii", errors="replace"
                    )
                    if sectname == "__text" and sec_segname == "__TEXT":
                        if offset + size > len(data):
                            raise ValueError(
                                "__TEXT,__text extends past end of Mach-O buffer."
                            )
                        return TextSection(
                            seg_vmaddr=vmaddr,
                            seg_vmsize=vmsize,
                            seg_fileoff=fileoff,
                            seg_filesize=filesize,
                            sect_addr=addr,
                            sect_size=size,
                            sect_offset=offset,
                        )
        pos += cmdsize

    raise ValueError("Mach-O binary does not contain a __TEXT,__text section.")


def mask_arm64_insn(insn: int) -> int:
    """
    Return a bitmask stripping PC-relative and relocatable immediate fields.

    Covered instruction encodings:
      - ADR / ADRP (immhi, immlo)
      - B / BL (imm26)
      - B.cond (imm19)
      - CBZ / CBNZ (imm19)
      - TBZ / TBNZ (imm14)
      - LDR / LDRSW / PRFM literal (imm19)
      - ADD / SUB immediate (12-bit imm12)
    """
    # ADR (op=0) / ADRP (op=1): bits [28:24] == 10000
    if (insn & 0x1F000000) == 0x10000000:
        return 0x9F00001F
    # B / BL: bits [30:26] == 00101
    if (insn & 0x7C000000) == 0x14000000:
        return 0xFC000000
    # B.cond: bits [31:24] == 01010100, bit [4] == 0
    if (insn & 0xFF000010) == 0x54000000:
        return 0xFF00001F
    # CBZ / CBNZ: bits [30:25] == 011010
    if (insn & 0x7E000000) == 0x34000000:
        return 0xFF00001F
    # TBZ / TBNZ: bits [30:25] == 011011 (preserve tested bit b5/b40, mask imm14 [18:5])
    if (insn & 0x7E000000) == 0x36000000:
        return 0xFFF8001F
    # Literal LDR / LDRSW / PRFM (both V=0 integer and V=1 SIMD/FP; exclude 0xDCxxxxxx unalloc)
    if (insn & 0x3B000000) == 0x18000000 and (insn & 0xFF000000) != 0xDC000000:
        return 0xFF00001F
    # ADD / SUB immediate (S=0): bits [29:23] == 0100010, mask imm12 [21:10]
    if (insn & 0x3F800000) == 0x11000000:
        return 0xFFC003FF
    return 0xFFFFFFFF


def _select_anchor_index(pattern: List[int], masks: List[int]) -> int:
    best_idx = 0
    best_score = (-1, -1)
    for i, (word, mask) in enumerate(zip(pattern, masks)):
        non_prologue = 1 if word not in (PACIBSP_WORD, NOP_WORD) else 0
        popcount = bin(mask).count("1")
        score = (non_prologue, popcount)
        if score > best_score:
            best_score = score
            best_idx = i
    return best_idx


def find_matches_in_text(
    text_data: bytes, pattern: List[int], masks: List[int], max_hits: int = 2
) -> List[int]:
    """Scan __TEXT,__text at 4-byte steps and return matching section-relative RVAs."""
    n = len(pattern)
    if n == 0 or len(masks) != n or len(text_data) < n * 4:
        return []

    usable_bytes = (len(text_data) // 4) * 4
    words = array.array("I")
    words.frombytes(text_data[:usable_bytes])
    if sys.byteorder != "little":
        words.byteswap()

    masked_pat = [p & m for p, m in zip(pattern, masks)]
    anchor_idx = _select_anchor_index(pattern, masks)
    anchor_mask = masks[anchor_idx]
    anchor_exp = masked_pat[anchor_idx]

    hits: List[int] = []
    limit = len(words) - n + 1
    for idx in range(limit):
        if (words[idx + anchor_idx] & anchor_mask) != anchor_exp:
            continue
        ok = True
        for j in range(n):
            if j == anchor_idx:
                continue
            if (words[idx + j] & masks[j]) != masked_pat[j]:
                ok = False
                break
        if ok:
            hits.append(idx * 4)
            if len(hits) >= max_hits:
                break
    return hits


def resolve_target_offsets(
    text: TextSection,
    *,
    offset: Optional[int] = None,
    rva: Optional[int] = None,
    va: Optional[int] = None,
    text_rva: Optional[int] = None,
) -> Tuple[int, int]:
    """
    Resolve (file_offset, expected_rva) inside __TEXT,__text.

    - offset: Mach-O file offset -> expected_rva = file_offset - __text.offset
    - rva: Mach-O image-relative RVA from __TEXT.vmaddr -> file_offset & expected_rva
    - va: Full virtual address -> file_offset & expected_rva
    - text_rva: Direct section-relative offset inside __TEXT,__text -> file_offset
    """
    provided = [
        name
        for name, val in (
            ("offset", offset),
            ("rva", rva),
            ("va", va),
            ("text_rva", text_rva),
        )
        if val is not None
    ]
    if len(provided) != 1:
        raise ValueError("Specify exactly one of --offset, --rva, --va, or --text-rva.")

    if offset is not None:
        file_offset = offset
        expected_rva = file_offset - text.sect_offset
    elif rva is not None:
        target_va = text.seg_vmaddr + rva
        expected_rva = target_va - text.sect_addr
        file_offset = text.sect_offset + expected_rva
    elif va is not None:
        expected_rva = va - text.sect_addr
        file_offset = text.sect_offset + expected_rva
    else:
        assert text_rva is not None
        expected_rva = text_rva
        file_offset = text.sect_offset + expected_rva

    if expected_rva < 0 or expected_rva >= text.sect_size:
        raise ValueError(
            f"Resolved offset (file_offset=0x{file_offset:x}, expected_rva=0x{expected_rva:x}) "
            f"lies outside __TEXT,__text [offset=0x{text.sect_offset:x}, size=0x{text.sect_size:x}]."
        )
    if expected_rva % 4 != 0 or file_offset % 4 != 0:
        raise ValueError(
            f"Target must be 4-byte aligned (file_offset=0x{file_offset:x}, expected_rva=0x{expected_rva:x})."
        )
    return file_offset, expected_rva


def c_ident_from_cve(cve: str) -> str:
    m = re.fullmatch(r"(?i)cve-(\d+)-(\d+)", cve.strip())
    if m:
        return f"Cve{m.group(1)}{m.group(2)}"
    cleaned = re.sub(r"[^0-9A-Za-z_]", "", cve.strip())
    if not cleaned or cleaned[0].isdigit():
        cleaned = "Sig" + cleaned
    return cleaned


def format_c_signature(
    *,
    cve: str,
    image_suffix: str,
    source_label: str,
    file_offset: int,
    expected_rva: int,
    pattern: List[int],
    masks: List[int],
    patch_kind: str,
    hits: List[int],
    sig_name: Optional[str] = None,
) -> str:
    ident = c_ident_from_cve(cve)
    pat_name = f"k{ident}Pattern"
    mask_name = f"k{ident}Mask"
    var_name = sig_name or f"kSig{ident}"
    patch_enum = PATCH_KIND_MAP[patch_kind]
    rva_suffix = "ull" if expected_rva > 0xFFFFFFFF else "u"
    verified_flag = 1 if hits == [expected_rva] else 0

    lines = [
        f"// Generated for {cve} from {source_label} "
        f"(__TEXT,__text file_off=0x{file_offset:x}, expected_rva=0x{expected_rva:x}, "
        f"unique_matches={len(hits)})",
        f"static const uint32_t {pat_name}[{len(pattern)}] = {{",
        "    " + ", ".join(f"0x{w:08X}u" for w in pattern),
        "};",
        f"static const uint32_t {mask_name}[{len(masks)}] = {{",
        "    " + ", ".join(f"0x{m:08X}u" for m in masks),
        "};",
        f"static const ShieldDscSignature {var_name} = {{",
        f'    .cve_id       = "{cve}",',
        f'    .image_suffix = "{image_suffix}",',
        f"    .pattern      = {pat_name},",
        f"    .mask         = {mask_name},",
        f"    .word_count   = {len(pattern)},",
        f"    .expected_rva = 0x{expected_rva:x}{rva_suffix},",
        f"    .patch_kind   = {patch_enum},",
        f"    .verified     = {verified_flag},",
        "};",
    ]
    return "\n".join(lines)


def extract_signature(
    raw_bytes: bytes,
    *,
    cve: str,
    image_suffix: str,
    words: int,
    patch_kind: str,
    source_label: str,
    offset: Optional[int] = None,
    rva: Optional[int] = None,
    va: Optional[int] = None,
    text_rva: Optional[int] = None,
    sig_name: Optional[str] = None,
) -> Tuple[str, int, int, List[int], List[int], List[int]]:
    if words <= 0:
        raise ValueError("--words must be a positive integer.")

    macho = slice_arm64_macho(raw_bytes)
    text = parse_macho64_text_section(macho)
    file_offset, expected_rva = resolve_target_offsets(
        text, offset=offset, rva=rva, va=va, text_rva=text_rva
    )

    if expected_rva + words * 4 > text.sect_size:
        raise ValueError(
            f"Signature ({words * 4} bytes) at expected_rva=0x{expected_rva:x} "
            f"exceeds __TEXT,__text size (0x{text.sect_size:x})."
        )

    pattern = [
        struct.unpack_from("<I", macho, file_offset + i * 4)[0] for i in range(words)
    ]
    masks = [mask_arm64_insn(insn) for insn in pattern]
    text_slice = macho[text.sect_offset : text.sect_offset + text.sect_size]
    hits = find_matches_in_text(text_slice, pattern, masks, max_hits=2)

    c_code = format_c_signature(
        cve=cve,
        image_suffix=image_suffix,
        source_label=source_label,
        file_offset=file_offset,
        expected_rva=expected_rva,
        pattern=pattern,
        masks=masks,
        patch_kind=patch_kind,
        hits=hits,
        sig_name=sig_name,
    )
    return c_code, file_offset, expected_rva, pattern, masks, hits


def _build_synthetic_macho64_arm64e(
    *,
    text_offset: int,
    text_words: List[int],
    decoy_before_text_words: Optional[List[int]] = None,
    seg_vmaddr: int = 0x180000000,
) -> bytes:
    """Build a minimal valid 64-bit arm64e Mach-O image for --selftest."""
    text_size = len(text_words) * 4
    total_size = text_offset + text_size
    buf = bytearray(total_size)

    # Place load commands immediately after mach_header_64 (32 bytes):
    # 1 LC_SEGMENT_64 (72 bytes) + 1 section_64 (80 bytes) = 152 bytes.
    sizeofcmds = 72 + 80
    assert 32 + sizeofcmds <= text_offset

    # mach_header_64
    struct.pack_into(
        "<IIIIIIII",
        buf,
        0,
        MH_MAGIC_64,
        CPU_TYPE_ARM64,
        0x80000000 | CPU_SUBTYPE_ARM64E,
        6,  # MH_DYLIB
        1,  # ncmds
        sizeofcmds,
        0x00000080,  # MH_TWOLEVEL
        0,
    )

    # LC_SEGMENT_64 __TEXT
    struct.pack_into(
        "<II16sQQQQIIII",
        buf,
        32,
        LC_SEGMENT_64,
        sizeofcmds,
        b"__TEXT",
        seg_vmaddr,
        total_size,
        0,  # fileoff
        total_size,
        5,  # VM_PROT_READ | VM_PROT_EXECUTE
        5,
        1,  # nsects
        0,
    )

    # section_64 __text in __TEXT
    struct.pack_into(
        "<16s16sQQIIIIIIII",
        buf,
        32 + 72,
        b"__text",
        b"__TEXT",
        seg_vmaddr + text_offset,
        text_size,
        text_offset,
        2,  # 4-byte align
        0,
        0,
        0x80000400,  # S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
        0,
        0,
        0,
    )

    if decoy_before_text_words:
        decoy_start = 32 + sizeofcmds
        assert decoy_start + len(decoy_before_text_words) * 4 <= text_offset
        for i, w in enumerate(decoy_before_text_words):
            struct.pack_into("<I", buf, decoy_start + i * 4, w)

    for i, w in enumerate(text_words):
        struct.pack_into("<I", buf, text_offset + i * 4, w)

    return bytes(buf)


def run_selftest() -> int:
    """Verify Mach-O 64-bit parsing, ARM64 masking, uniqueness checks, and RVA calculation."""
    # Construct an 8-word signature covering EVERY PC-relative/immediate class:
    # 0: ADRP X8, #0x12000           -> 0x90000088 (masked -> 0x9F00001F)
    # 1: ADD  X8, X8, #0x123         -> 0x91048D08 (masked -> 0xFFC003FF)
    # 2: ADR  X9, #0x40              -> 0x10000209 (masked -> 0x9F00001F)
    # 3: LDR  X10, #0x80 (literal)   -> 0x5800040A (masked -> 0xFF00001F)
    # 4: CBZ  X8, #0x20              -> 0xB4000108 (masked -> 0xFF00001F)
    # 5: TBZ  X9, #5, #0x18          -> 0x362800C9 (masked -> 0xFFF8001F)
    # 6: B.EQ #0x14                  -> 0x540000A0 (masked -> 0xFF00001F)
    # 7: BL   #0x100                 -> 0x94000040 (masked -> 0xFC000000)
    target_insns = [
        0x90000088,
        0x91048D08,
        0x10000209,
        0x5800040A,
        0xB4000108,
        0x362800C9,
        0x540000A0,
        0x94000040,
    ]
    expected_masks = [
        0x9F00001F,
        0xFFC003FF,
        0x9F00001F,
        0xFF00001F,
        0xFF00001F,
        0xFFF8001F,
        0xFF00001F,
        0xFC000000,
    ]
    for insn, exp_mask in zip(target_insns, expected_masks):
        got = mask_arm64_insn(insn)
        assert got == exp_mask, f"Mask mismatch for 0x{insn:08x}: got 0x{got:08x}, want 0x{exp_mask:08x}"

    # Verify non-PC-relative instructions (PACIBSP, STP, SUBS/CMP) retain exact 0xFFFFFFFF mask
    for exact_insn in (PACIBSP_WORD, 0xA9BF7BFD, 0xF100401F):
        assert mask_arm64_insn(exact_insn) == 0xFFFFFFFF

    # Verify sibling variants: SUB imm12, CBNZ, TBNZ, B, SIMD literal LDR (V=1)
    assert mask_arm64_insn(0xD1004108) == 0xFFC003FF  # SUB X8, X8, #0x10
    assert mask_arm64_insn(0xB5000108) == 0xFF00001F  # CBNZ X8, #0x20
    assert mask_arm64_insn(0x372800C9) == 0xFFF8001F  # TBNZ X9, #5, #0x18
    assert mask_arm64_insn(0x14000040) == 0xFC000000  # B #0x100
    assert mask_arm64_insn(0x5C000400) == 0xFF00001F  # LDR D0, #0x80 (literal)

    text_offset = 0x400
    target_rva = 0x100  # word index 64 inside __TEXT,__text
    target_file_offset = text_offset + target_rva
    seg_vmaddr = 0x180000000

    # Fill __TEXT,__text with NOPs, place target_insns at target_rva,
    # and place an identical decoy BEFORE __TEXT,__text (between cmds and 0x400)
    # to prove only __TEXT,__text is scanned!
    text_words = [NOP_WORD] * 128
    for i, w in enumerate(target_insns):
        text_words[(target_rva // 4) + i] = w

    macho = _build_synthetic_macho64_arm64e(
        text_offset=text_offset,
        text_words=text_words,
        decoy_before_text_words=target_insns,
        seg_vmaddr=seg_vmaddr,
    )

    # 1. Test --offset resolution & uniqueness
    c_code, foff, erva, pat, masks, hits = extract_signature(
        macho,
        cve="CVE-2025-43529",
        image_suffix="/JavaScriptCore.framework/JavaScriptCore",
        words=8,
        patch_kind="wrapper",
        source_label="synthetic_arm64e",
        offset=target_file_offset,
    )
    assert foff == target_file_offset
    assert erva == target_rva
    assert pat == target_insns
    assert masks == expected_masks
    assert hits == [target_rva], f"Expected unique hit [0x{target_rva:x}], got {hits}"
    assert f".expected_rva = 0x{target_rva:x}u" in c_code
    assert ".patch_kind   = SHIELD_DSC_PATCH_WRAPPER" in c_code
    assert ".verified     = 1" in c_code

    # 2. Test --rva (image-relative) & --va & --text-rva produce the exact same expected_rva
    for mode_kwargs in (
        {"rva": target_file_offset},
        {"va": seg_vmaddr + target_file_offset},
        {"text_rva": target_rva},
    ):
        _, foff2, erva2, _, _, hits2 = extract_signature(
            macho,
            cve="CVE-2025-31277",
            image_suffix="/JavaScriptCore.framework/JavaScriptCore",
            words=8,
            patch_kind="force_ret_true",
            source_label="synthetic_arm64e",
            **mode_kwargs,
        )
        assert foff2 == target_file_offset
        assert erva2 == target_rva
        assert hits2 == [target_rva]

    # 3. Test relocation invariance: mutate PC-relative immediates in another copy inside __text
    #    and verify uniqueness detector catches the duplicate!
    relocated_copy = [
        0x90001088,  # ADRP X8, other page
        0x91002108,  # ADD  X8, X8, #8
        0x10004009,  # ADR  X9, other offset
        0x5800800A,  # LDR  X10, other literal
        0xB4002008,  # CBZ  X8, other target
        0x36281009,  # TBZ  X9, #5, other target
        0x54001000,  # B.EQ other target
        0x94002000,  # BL   other target
    ]
    dup_words = list(text_words)
    for i, w in enumerate(relocated_copy):
        dup_words[16 + i] = w  # place at RVA 0x40 inside __TEXT,__text
    dup_macho = _build_synthetic_macho64_arm64e(
        text_offset=text_offset,
        text_words=dup_words,
        seg_vmaddr=seg_vmaddr,
    )
    c_dup, _, _, _, _, dup_hits = extract_signature(
        dup_macho,
        cve="CVE-2025-43529",
        image_suffix="/JavaScriptCore.framework/JavaScriptCore",
        words=8,
        patch_kind="wrapper",
        source_label="synthetic_dup",
        offset=target_file_offset,
    )
    assert len(dup_hits) == 2 and dup_hits == [0x40, target_rva]
    assert ".verified     = 0" in c_dup

    print(
        f"extract_dsc_offsets.py --selftest PASSED "
        f"(MH_MAGIC_64=0x{MH_MAGIC_64:08x}, __TEXT,__text=0x{text_offset:x}, "
        f"expected_rva=0x{target_rva:x}, masked_classes=7, duplicate_rejection=ok)"
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Generate unique ARM64 __TEXT,__text signature for WebKitShield"
    )
    ap.add_argument(
        "--selftest",
        action="store_true",
        help="Run built-in synthetic MH_MAGIC_64 arm64e Mach-O self-test",
    )
    ap.add_argument(
        "--binary",
        help="Path to extracted JavaScriptCore/WebCore 64-bit Mach-O binary",
    )
    loc_group = ap.add_mutually_exclusive_group()
    loc_group.add_argument(
        "--offset",
        help="File offset (hex/dec, e.g. 0x1a2b3c) inside Mach-O binary",
    )
    loc_group.add_argument(
        "--rva",
        help="Image-relative RVA (hex/dec) from __TEXT vmaddr",
    )
    loc_group.add_argument(
        "--va",
        help="Full 64-bit virtual address (hex/dec) inside __TEXT,__text",
    )
    loc_group.add_argument(
        "--text-rva",
        help="Section-relative offset (hex/dec) directly inside __TEXT,__text",
    )
    ap.add_argument(
        "--words",
        type=int,
        default=8,
        help="Number of 32-bit ARM64 instructions (default: 8)",
    )
    ap.add_argument("--cve", help="CVE label (e.g. CVE-2025-43529)")
    ap.add_argument(
        "--image-suffix",
        default="/JavaScriptCore.framework/JavaScriptCore",
        help="dyld image path suffix for ShieldDscSignature (default: /JavaScriptCore.framework/JavaScriptCore)",
    )
    ap.add_argument(
        "--patch-kind",
        choices=sorted(PATCH_KIND_MAP.keys()),
        default="wrapper",
        help="Patch behavior kind (default: wrapper)",
    )
    ap.add_argument(
        "--sig-name",
        default=None,
        help="Optional C symbol name for emitted ShieldDscSignature",
    )
    args = ap.parse_args()

    if args.selftest:
        return run_selftest()

    if not args.binary or not args.cve:
        ap.error("--binary and --cve are required unless --selftest is specified.")
    if not any(v is not None for v in (args.offset, args.rva, args.va, args.text_rva)):
        ap.error("One of --offset, --rva, --va, or --text-rva is required.")

    raw_bytes = Path(args.binary).read_bytes()
    try:
        c_code, _foff, _erva, _pat, _masks, hits = extract_signature(
            raw_bytes,
            cve=args.cve,
            image_suffix=args.image_suffix,
            words=args.words,
            patch_kind=args.patch_kind,
            source_label=args.binary,
            offset=int(args.offset, 0) if args.offset is not None else None,
            rva=int(args.rva, 0) if args.rva is not None else None,
            va=int(args.va, 0) if args.va is not None else None,
            text_rva=int(args.text_rva, 0) if args.text_rva is not None else None,
            sig_name=args.sig_name,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(c_code)
    if len(hits) != 1:
        print(
            f"WARNING: pattern matched {len(hits)} locations in __TEXT,__text! "
            "Increase --words until unique_matches==1.",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
