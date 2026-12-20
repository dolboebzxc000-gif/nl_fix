# -*- coding: utf-8 -*-
r"""Lazy static-TLS support for images mapped by nl_map.py.

Windows sizes a thread's out-of-line TLS array when the thread starts and only
fills slots for modules registered with the loader.  A manually mapped image
owns a TlsAlloc index but is invisible to the loader, so every thread created
after the map sees a NULL slot and the first thread_local access faults.
Every accessor in the image is redirected to a getter that creates the block on
first use in the calling thread -- race-free, and per-thread isolation stays
intact.
"""
from __future__ import annotations

import struct

PAGE_EXECUTE_READWRITE = 0x40

# static TLS accessors emitted by MSVC/clang: mov <reg>, gs:[0x58]
TLS_GS_PATTERNS = {
    name: b"\x65\x48\x8B" + bytes([0x04 | (code << 3)]) + b"\x25\x58\x00\x00\x00"
    for code, name in enumerate(("rax", "rcx", "rdx", "rbx", "(rsp)", "rbp", "rsi", "rdi"))
    if name != "(rsp)"
}
TLS_REG_CODES = {"rax": 0, "rcx": 1, "rdx": 2, "rbx": 3, "rbp": 5, "rsi": 6, "rdi": 7}
TLS_RET_MOVE = {
    "rax": b"",
    "rcx": b"\x48\x89\xC1",
    "rdx": b"\x48\x89\xC2",
    "rbx": b"\x48\x89\xC3",
    "rbp": b"\x48\x89\xC5",
    "rsi": b"\x48\x89\xC6",
    "rdi": b"\x48\x89\xC7",
}


def used_tls_regs(image: bytes, pe) -> list[str]:
    """Registers used by static TLS accessors inside executable sections."""
    found = []
    for reg, pattern in TLS_GS_PATTERNS.items():
        off = image.find(pattern)
        while off >= 0:
            if any(
                s.VirtualAddress <= off < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)
                and (s.Characteristics & 0x20000000)
                for s in pe.sections
            ):
                found.append(reg)
                break
            off = image.find(pattern, off + 1)
    return found


TLS_ARENA_SIZE = 0x400000
TLS_ARENA_HEADER = 0x1000
TLS_MIN_BLOCK_SHIFT = 6
TLS_MAX_BLOCKS = (TLS_ARENA_SIZE - TLS_ARENA_HEADER) >> TLS_MIN_BLOCK_SHIFT


def tls_block_shift( total: int ) -> int:
    shift = TLS_MIN_BLOCK_SHIFT
    while (1 << shift) < total:
        shift += 1
    return shift


def tls_block_count( shift: int ) -> int:
    return (TLS_ARENA_SIZE - TLS_ARENA_HEADER) >> shift


def build_tls_getter( index: int, template_va: int, total: int, ret_reg: str = "rax",
                     arena: int = 0, block_shift: int = TLS_MIN_BLOCK_SHIFT,
                     probe_va: int = 0 ) -> bytes:
    """Build a call-free x64 getter for one static TLS accessor.

    Returns this thread's out-of-line TLS array in ret_reg and, when the slot is
    still empty, bumps a counter in the private arena (arena points at the first
    block), copies the template into the new block, then stores the block
    pointer into the array slot.  No imports are called and the stack is never
    realigned, so the ad-hoc code cannot disturb the caller's frame.
    """
    counter = arena - TLS_ARENA_HEADER
    blocks = tls_block_count( block_shift )
    c = bytearray()
    c += b"\x9C"                                     # pushfq
    for push in (b"\x50", b"\x51", b"\x52", b"\x56", b"\x57", b"\x53",
                 b"\x41\x50", b"\x41\x51", b"\x41\x52", b"\x41\x53"):
        c += push
    c += TLS_GS_PATTERNS["rax"]                      # mov rax, gs:[0x58]
    c += b"\xB9" + struct.pack("<I", index)          # mov ecx, index
    c += b"\x48\x8B\x14\xC8"                         # mov rdx, [rax+rcx*8]
    c += b"\x48\x85\xD2"                             # test rdx, rdx
    jnz = len(c)
    c += b"\x75\x00"                                 # jne done
    if probe_va:
        c += b"\x49\xBB" + struct.pack("<Q", probe_va)  # mov r11, probe
        c += b"\x49\xFF\x03"                         # inc qword [r11]  (hits)
        c += b"\x49\x89\x43\x08"                     # mov [r11+8], rax  (array)
        c += b"\x49\x89\x4B\x10"                     # mov [r11+0x10], rcx (index)
    c += b"\x49\xB8" + struct.pack("<Q", counter)    # mov r8, counter
    c += b"\xB8\x01\x00\x00\x00"                     # mov eax, 1
    c += b"\xF0\x41\x0F\xC1\x00"                     # lock xadd [r8], eax
    c += b"\xFF\xC0"                                 # inc eax
    c += b"\x3D" + struct.pack("<I", blocks)         # cmp eax, blocks
    ja = len(c)
    c += b"\x77\x00"                                 # ja fail
    c += b"\xFF\xC8"                                 # dec eax
    if block_shift:
        c += b"\xC1\xE0" + bytes([block_shift])      # shl eax, shift
    c += b"\x89\xC1"                                 # mov ecx, eax
    c += b"\x48\xBA" + struct.pack("<Q", arena)      # mov rdx, arena
    c += b"\x48\x01\xCA"                             # add rdx, rcx
    if probe_va:
        c += b"\x49\x89\x53\x18"                     # mov [r11+0x18], rdx (block)
    c += b"\x48\x89\xD7"                             # mov rdi, rdx
    c += b"\x48\xBE" + struct.pack("<Q", template_va)  # mov rsi, template
    c += b"\xB9" + struct.pack("<I", total)          # mov ecx, total
    c += b"\xFC"                                     # cld
    c += b"\xF3\xA4"                                 # rep movsb
    c += TLS_GS_PATTERNS["rax"]                      # mov rax, gs:[0x58]
    c += b"\xB9" + struct.pack("<I", index)          # mov ecx, index
    c += b"\x48\x89\x14\xC8"                         # mov [rax+rcx*8], rdx
    done_rel = len(c)
    c += b"\xEB\x00"                                 # jmp done
    fail = len(c)
    c += b"\x33\xD2"                                 # xor edx, edx
    done = len(c)
    c += TLS_GS_PATTERNS["rax"]                      # mov rax, gs:[0x58]
    for pop in (b"\x41\x5B", b"\x41\x5A", b"\x41\x59", b"\x41\x58",
                b"\x5B", b"\x5F", b"\x5E", b"\x5A", b"\x59"):
        c += pop
    if ret_reg == "rax":
        c += b"\x48\x83\xC4\x08"                     # add rsp, 8 (drop saved rax)
    else:
        c += b"\x48\x87\x04\x24"                     # xchg rax, [rsp]
        c += b"\x48\x8B" + bytes([0x04 | (TLS_REG_CODES[ret_reg] << 3), 0x24])
        c += b"\x48\x83\xC4\x08"                     # add rsp, 8
    c += b"\x9D"                                     # popfq
    c += b"\xC3"                                     # ret
    c[jnz + 1] = (done - (jnz + 2)) & 0xFF
    c[ja + 1] = (fail - (ja + 2)) & 0xFF
    c[done_rel + 1] = (done - (done_rel + 2)) & 0xFF
    return bytes(c)


def seed_block( arena: int, block_shift: int, slot: int ) -> int:
    """Address of a block reserved for a thread the getter has not run in yet.

    Seeding walks down from the end of the arena while the getter bumps the
    counter up from the start, so the two never hand out the same block.
    """
    return arena + ((tls_block_count( block_shift ) - 1 - slot) << block_shift)


def alloc_near(rp, base: int, size: int) -> int:
    """Allocate code close enough to the image for a rel32 call."""
    limit = 0x70000000
    for hint in ((base + 0x1000000) & ~0xFFFF, (base - 0x1000000) & ~0xFFFF,
                 (base + 0x40000000) & ~0xFFFF, (base - 0x40000000) & ~0xFFFF):
        if hint <= 0 or hint >= (1 << 47):
            continue
        addr = rp.alloc_try(size, PAGE_EXECUTE_READWRITE, hint)
        if addr:
            if abs(addr - base) <= limit:
                return int(addr)
            rp.free(addr)
    addr = rp.alloc(size, PAGE_EXECUTE_READWRITE)
    if abs(addr - base) > limit:
        raise OSError(f"TLS getter allocation {addr:#x} is too far from image {base:#x}")
    return int(addr)


def patch_tls_accessors(image: bytearray, pe, base: int, getters: dict[str, int]) -> int:
    """Redirect every static TLS accessor in the image to its lazy getter."""
    patched = 0
    for reg, getter in getters.items():
        off = image.find(TLS_GS_PATTERNS[reg])
        while off >= 0:
            executable = any(
                s.VirtualAddress <= off < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)
                and (s.Characteristics & 0x20000000)
                for s in pe.sections
            )
            if executable:
                rel = getter - (base + off + 5)
                if not -0x80000000 <= rel <= 0x7FFFFFFF:
                    raise OSError("TLS getter is out of rel32 range")
                image[off:off + 5] = b"\xE8" + struct.pack("<i", rel)
                image[off + 5:off + 9] = b"\x90" * 4
                patched += 1
            off = image.find(TLS_GS_PATTERNS[reg], off + 9)
    if not patched:
        raise OSError("no static TLS accessor sites found in image")
    return patched