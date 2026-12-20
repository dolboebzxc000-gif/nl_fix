#!/usr/bin/env python3
"""Add an x64 TLS directory to a test DLL that lld-link refused to emit.

Layout inside the existing .tls raw data (which lld-link already filled with
the thread-local template):
  +0x00  template (g_tls, 4 bytes)  -- already present
  +0x10  IMAGE_TLS_DIRECTORY64 (40 bytes)
  +0x40  callbacks array: [ &TestTlsCb, 0 ]
The index slot is the exported _tls_index (the mapper TlsAlloc's an index and
patches it at load time).
"""
import struct
import sys

import pefile

PREF_DEFAULT = None


def patch(path: str) -> None:
    pe = pefile.PE(path)
    oh = pe.OPTIONAL_HEADER
    pref = oh.ImageBase
    exps = {s.name.decode(): s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
    if "TestTlsCb" not in exps or "_tls_index" not in exps:
        sys.exit("exports TestTlsCb/_tls_index missing")
    cb_rva = exps["TestTlsCb"]
    idx_rva = exps["_tls_index"]
    tls_sec = next((s for s in pe.sections if bytes(s.Name).startswith(b".tls")), None)
    if tls_sec is None:
        sys.exit("no .tls section")
    tls_rva = tls_sec.VirtualAddress
    tmpl_rva = tls_rva
    dir_rva = tls_rva + 0x10
    cbs_rva = tls_rva + 0x40

    data = bytearray(pe.__data__)
    pe.close()
    hdr_off = pe.get_offset_from_rva(dir_rva)
    cbs_off = pe.get_offset_from_rva(cbs_rva)
    struct.pack_into("<QQQQII", data, hdr_off,
                     pref + tmpl_rva, pref + tmpl_rva + 4,
                     pref + idx_rva, pref + cbs_rva, 0, 0)
    struct.pack_into("<QQ", data, cbs_off, pref + cb_rva, 0)

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    sopt = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    sec_table = e_lfanew + 24 + sopt
    for i in range(nsec):
        sh = sec_table + 40 * i
        vsize, va = struct.unpack_from("<II", data, sh + 8)
        if va == tls_rva:
            struct.pack_into("<I", data, sh + 8, 0x200)  # cover dir/template/callbacks
            break
    opt = e_lfanew + 0x18
    magic = struct.unpack_from("<H", data, opt)[0]
    assert magic == 0x20B, hex(magic)
    dd = opt + 0x70
    struct.pack_into("<II", data, dd + 9 * 8, dir_rva, 40)
    open(path, "wb").write(data)

    pe2 = pefile.PE(path)
    d = pe2.OPTIONAL_HEADER.DATA_DIRECTORY[9]
    print(f"TLS dir rva {d.VirtualAddress:#x} size {d.Size} | template {tmpl_rva:#x} "
          f"| index {idx_rva:#x} | callback TestTlsCb {cb_rva:#x}")


if __name__ == "__main__":
    patch(sys.argv[1] if len(sys.argv) > 1 else r"nl_fix\test\mapme.dll")
