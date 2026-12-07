"""Minimal valid 64-bit ARM64 Mach-O binary builder parsed natively by LIEF."""

from pathlib import Path
import struct
from typing import Iterable, Optional


def build_real_macho_arm64(
    has_pie: bool = True,
    crypt_id: int = 1,
    wx_segment: bool = False,
    imported_symbols: Optional[Iterable[str]] = None,
    cstrings: Optional[Iterable[str]] = None,
    rpath: Optional[str] = None,
) -> bytes:
    """
    Constructs a valid 64-bit ARM64 Mach-O executable with non-overlapping __TEXT
    (__cstring section) and __LINKEDIT (LC_SYMTAB) segments plus LC_ENCRYPTION_INFO_64.
    """
    syms = list(imported_symbols if imported_symbols is not None else ["___stack_chk_fail", "_objc_release"])
    strs = list(cstrings if cstrings is not None else ["https://api.example.com/v1"])

    cstr_blob = b"\x00".join(s.encode("utf-8") for s in strs) + b"\x00"
    cstr_off = 512
    cstr_slot = max(512, ((len(cstr_blob) + 7) // 8) * 8)
    linkedit_off = cstr_off + cstr_slot

    strtab = bytearray(b"\x00")
    sym_records = bytearray()
    for name in syms:
        name_off = len(strtab)
        strtab.extend(name.encode("utf-8") + b"\x00")
        # n_strx (I), n_type=0x01 (N_EXT|N_UNDF) (B), n_sect (B), n_desc=0x100 (H), n_value (Q)
        sym_records.extend(struct.pack("<IBBHQ", name_off, 0x01, 0, 0x100, 0))

    syms_padded = ((len(sym_records) + 7) // 8) * 8
    strtab_off = linkedit_off + syms_padded
    strtab_padded = ((len(strtab) + 7) // 8) * 8
    total_size = strtab_off + strtab_padded

    init_prot = 7 if wx_segment else 5
    max_prot = 7 if wx_segment else 5

    lc_text = struct.pack(
        "<II16sQQQQIIII",
        0x19,               # LC_SEGMENT_64
        152,                # cmdsize (72 + 80)
        b"__TEXT",
        0x100000000,
        0x4000,
        0,
        linkedit_off,
        init_prot,
        max_prot,
        1,
        0,
    ) + struct.pack(
        "<16s16sQQIIIIIIII",
        b"__cstring",
        b"__TEXT",
        0x100000000 + cstr_off,
        len(cstr_blob),
        cstr_off,
        0,
        0,
        0,
        2,                  # S_CSTRING_LITERALS
        0,
        0,
        0,
    )

    lc_linkedit = struct.pack(
        "<II16sQQQQIIII",
        0x19,               # LC_SEGMENT_64
        72,
        b"__LINKEDIT",
        0x100004000,
        0x4000,
        linkedit_off,
        total_size - linkedit_off,
        1,
        1,
        0,
        0,
    )

    lc_enc = struct.pack("<IIIII", 0x2C, 20, 0, 0, crypt_id)  # LC_ENCRYPTION_INFO_64
    lc_sym = struct.pack(
        "<IIIIII",
        0x02,               # LC_SYMTAB
        24,
        linkedit_off,
        len(syms),
        strtab_off,
        len(strtab),
    )

    load_cmds = bytearray(lc_text + lc_linkedit + lc_enc + lc_sym)
    ncmds = 4

    if rpath:
        rp_bytes = rpath.encode("utf-8") + b"\x00"
        cmd_len = ((12 + len(rp_bytes) + 7) // 8) * 8
        rp_cmd = struct.pack("<III", 0x8000001C, cmd_len, 12) + rp_bytes
        rp_cmd += b"\x00" * (cmd_len - len(rp_cmd))
        load_cmds.extend(rp_cmd)
        ncmds += 1

    flags = 0x200000 if has_pie else 0
    hdr = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,         # MH_MAGIC_64
        0x0100000C,         # CPU_TYPE_ARM64
        0,                  # CPU_SUBTYPE_ARM64_ALL
        2,                  # MH_EXECUTE
        ncmds,
        len(load_cmds),
        flags,
        0,
    )

    buf = bytearray(total_size)
    buf[0 : len(hdr)] = hdr
    buf[len(hdr) : len(hdr) + len(load_cmds)] = load_cmds
    buf[cstr_off : cstr_off + len(cstr_blob)] = cstr_blob
    buf[linkedit_off : linkedit_off + len(sym_records)] = sym_records
    buf[strtab_off : strtab_off + len(strtab)] = strtab
    return bytes(buf)


def write_real_macho_arm64(dest: Path, **kwargs) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(build_real_macho_arm64(**kwargs))
    return dest
