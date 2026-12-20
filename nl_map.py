#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""nl_map.py -- manual mapper for x64 DLLs into a live x64 process.

Maps a PE image the way a loader would (sections, relocations, imports, TLS
callbacks, exception table, section protections) but without ever creating an
image section, so the target process image-loading policy (CS2 Trusted Mode)
never sees the module. DllMain runs on a thread created with CreateRemoteThread.

Only x64 modules into x64 processes. A 32-bit module cannot run inside cs2.exe.

Usage:
  python nl_map.py --process cs2.exe --dll path\to\module.dll
  python nl_map.py --pid 1234 --dll module.dll --dry-run
  python nl_map.py --dll module.dll --analyze
"""
from __future__ import annotations

import argparse
import ctypes as C
import json
import os
import shutil
import struct
import sys
import time
from ctypes import wintypes as W

try:
    import pefile
except ImportError:
    sys.exit("pefile is required: pip install pefile")

from tls_lazy import (TLS_ARENA_HEADER, TLS_ARENA_SIZE, alloc_near, build_tls_getter,
                      patch_tls_accessors, seed_block, tls_block_count, tls_block_shift,
                      used_tls_regs)


# --------------------------------------------------------------------------
# Win32
# --------------------------------------------------------------------------

k32 = C.WinDLL("kernel32", use_last_error=True)
ntdll = C.WinDLL("ntdll", use_last_error=True)

PROCESS_ALL_ACCESS = 0x1F0FFF
PROCESS_QUERY_INFORMATION = 0x0400
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_READ = 0x20
PAGE_READWRITE = 0x04
PAGE_READONLY = 0x02
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000
INFINITE = 0xFFFFFFFF
WAIT_OBJECT_0 = 0x0
TH32CS_SNAPPROCESS = 0x2
CREATE_THREAD_FLAGS = 0

k32.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
k32.OpenProcess.restype = W.HANDLE
k32.CloseHandle.argtypes = [W.HANDLE]
k32.CloseHandle.restype = W.BOOL
k32.ReadProcessMemory.argtypes = [W.HANDLE, C.c_void_p, C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)]
k32.ReadProcessMemory.restype = W.BOOL
k32.WriteProcessMemory.argtypes = [W.HANDLE, C.c_void_p, C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)]
k32.WriteProcessMemory.restype = W.BOOL
k32.VirtualAllocEx.argtypes = [W.HANDLE, C.c_void_p, C.c_size_t, W.DWORD, W.DWORD]
k32.VirtualAllocEx.restype = C.c_void_p
k32.VirtualFreeEx.argtypes = [W.HANDLE, C.c_void_p, C.c_size_t, W.DWORD]
k32.VirtualFreeEx.restype = W.BOOL
k32.VirtualProtectEx.argtypes = [W.HANDLE, C.c_void_p, C.c_size_t, W.DWORD, C.POINTER(W.DWORD)]
k32.VirtualProtectEx.restype = W.BOOL
k32.CreateRemoteThread.argtypes = [W.HANDLE, C.c_void_p, C.c_size_t, C.c_void_p, C.c_void_p, W.DWORD, C.POINTER(W.DWORD)]
k32.CreateRemoteThread.restype = W.HANDLE
k32.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
k32.WaitForSingleObject.restype = W.DWORD
k32.GetExitCodeThread.argtypes = [W.HANDLE, C.POINTER(W.DWORD)]
k32.GetExitCodeThread.restype = W.BOOL
k32.CreateToolhelp32Snapshot.argtypes = [W.DWORD, W.DWORD]
k32.CreateToolhelp32Snapshot.restype = W.HANDLE
k32.Process32FirstW.argtypes = [W.HANDLE, C.c_void_p]
k32.Process32NextW.argtypes = [W.HANDLE, C.c_void_p]
k32.Process32FirstW.restype = W.BOOL
k32.Process32NextW.restype = W.BOOL
k32.IsWow64Process.argtypes = [W.HANDLE, C.POINTER(W.BOOL)]
k32.IsWow64Process.restype = W.BOOL
ntdll.NtQueryInformationProcess.argtypes = [W.HANDLE, C.c_int, C.c_void_p, W.ULONG, C.POINTER(W.ULONG)]
ntdll.NtQueryInformationProcess.restype = C.c_long
ntdll.NtQueryInformationThread.argtypes = [W.HANDLE, C.c_int, C.c_void_p, W.ULONG, C.POINTER(W.ULONG)]
ntdll.NtQueryInformationThread.restype = C.c_long
k32.OpenThread.argtypes = [W.DWORD, W.BOOL, W.DWORD]
k32.OpenThread.restype = W.HANDLE


class PROCESSENTRY32W(C.Structure):
    _fields_ = [
        ("dwSize", W.DWORD),
        ("cntUsage", W.DWORD),
        ("th32ProcessID", W.DWORD),
        ("th32DefaultHeapID", C.c_size_t),
        ("th32ModuleID", W.DWORD),
        ("cntThreads", W.DWORD),
        ("th32ParentProcessID", W.DWORD),
        ("pcPriClassBase", C.c_long),
        ("dwFlags", W.DWORD),
        ("szExeFile", C.c_wchar * 260),
    ]


class MEMORY_BASIC_INFORMATION64(C.Structure):
    _fields_ = [
        ("BaseAddress", C.c_ulonglong),
        ("AllocationBase", C.c_ulonglong),
        ("AllocationProtect", C.c_uint32),
        ("__alignment1", C.c_uint32),
        ("RegionSize", C.c_ulonglong),
        ("State", C.c_uint32),
        ("Protect", C.c_uint32),
        ("Type", C.c_uint32),
        ("__alignment2", C.c_uint32),
    ]


class LUID( C.Structure ):
    _fields_ = [
        ( "LowPart", W.DWORD ),
        ( "HighPart", C.c_long ),
    ]


class LUID_AND_ATTRIBUTES( C.Structure ):
    _fields_ = [
        ( "Luid", LUID ),
        ( "Attributes", W.DWORD ),
    ]


class TOKEN_PRIVILEGES( C.Structure ):
    _fields_ = [
        ( "PrivilegeCount", W.DWORD ),
        ( "Privileges", LUID_AND_ATTRIBUTES * 1 ),
    ]


class THREADENTRY32W( C.Structure ):
    _fields_ = [
        ( "dwSize", W.DWORD ),
        ( "cntUsage", W.DWORD ),
        ( "th32ThreadID", W.DWORD ),
        ( "th32OwnerProcessID", W.DWORD ),
        ( "tpBasePri", C.c_long ),
        ( "tpDeltaPri", C.c_long ),
        ( "dwFlags", W.DWORD ),
    ]


advapi32 = C.WinDLL( "advapi32", use_last_error=True )
TOKEN_ADJUST_PRIVILEGES = 0x20
TOKEN_QUERY = 0x8
SE_PRIVILEGE_ENABLED = 0x2
SYNCHRONIZE = 0x00100000
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TH32CS_SNAPTHREAD = 0x4

k32.GetCurrentProcess.restype = W.HANDLE
k32.Thread32First.argtypes = [ W.HANDLE, C.c_void_p ]
k32.Thread32Next.argtypes = [ W.HANDLE, C.c_void_p ]
k32.Thread32First.restype = W.BOOL
k32.Thread32Next.restype = W.BOOL
advapi32.OpenProcessToken.argtypes = [ W.HANDLE, W.DWORD, C.POINTER( W.HANDLE ) ]
advapi32.OpenProcessToken.restype = W.BOOL
advapi32.LookupPrivilegeValueW.argtypes = [ W.LPCWSTR, W.LPCWSTR, C.POINTER( LUID ) ]
advapi32.LookupPrivilegeValueW.restype = W.BOOL
advapi32.AdjustTokenPrivileges.argtypes = [ W.HANDLE, W.BOOL, C.POINTER( TOKEN_PRIVILEGES ),
                                           W.DWORD, C.c_void_p, C.c_void_p ]
advapi32.AdjustTokenPrivileges.restype = W.BOOL


def enable_debug_privilege() -> bool:
    token = W.HANDLE()
    if not advapi32.OpenProcessToken( k32.GetCurrentProcess(),
                                      TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                                      C.byref( token ) ):
        return False
    try:
        luid = LUID()
        if not advapi32.LookupPrivilegeValueW( None, "SeDebugPrivilege", C.byref( luid ) ):
            return False
        state = TOKEN_PRIVILEGES()
        state.PrivilegeCount = 1
        state.Privileges[ 0 ].Luid = luid
        state.Privileges[ 0 ].Attributes = SE_PRIVILEGE_ENABLED
        if not advapi32.AdjustTokenPrivileges( token, False, C.byref( state ), 0, None, None ):
            return False
        return C.get_last_error() == 0
    finally:
        k32.CloseHandle( token )


def process_alive( pid: int ) -> bool:
    handle = k32.OpenProcess( SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, False, pid )
    if not handle:
        return False
    try:
        return k32.WaitForSingleObject( handle, 0 ) == 0x102  # WAIT_TIMEOUT
    finally:
        k32.CloseHandle( handle )


def count_threads( pid: int ) -> int:
    snapshot = k32.CreateToolhelp32Snapshot( TH32CS_SNAPTHREAD, 0 )
    if not snapshot or int( snapshot ) == -1:
        return -1
    try:
        entry = THREADENTRY32W()
        entry.dwSize = C.sizeof( entry )
        total = 0
        ok = k32.Thread32First( snapshot, C.byref( entry ) )
        while ok:
            if entry.th32OwnerProcessID == pid:
                total += 1
            ok = k32.Thread32Next( snapshot, C.byref( entry ) )
        return total
    finally:
        k32.CloseHandle( snapshot )


TEB_TLS_POINTER = 0x58
TEB_TLS_SLOTS = 0x1480


def thread_ids( pid: int ) -> list[int]:
    snapshot = k32.CreateToolhelp32Snapshot( TH32CS_SNAPTHREAD, 0 )
    if not snapshot or int( snapshot ) == -1:
        return []
    try:
        ids: list[int] = []
        entry = THREADENTRY32W()
        entry.dwSize = C.sizeof( entry )
        ok = k32.Thread32First( snapshot, C.byref( entry ) )
        while ok:
            if entry.th32OwnerProcessID == pid:
                ids.append( int( entry.th32ThreadID ) )
            ok = k32.Thread32Next( snapshot, C.byref( entry ) )
        return ids
    finally:
        k32.CloseHandle( snapshot )


def thread_teb( tid: int ) -> int:
    handle = k32.OpenThread( 0x0040, False, tid )  # THREAD_QUERY_INFORMATION
    if not handle:
        return 0
    try:
        info = (C.c_byte * 0x30)()
        if ntdll.NtQueryInformationThread( handle, 0, info, 0x30, None ) != 0:
            return 0
        return u64( info, 16 )
    finally:
        k32.CloseHandle( handle )


def seed_threads_tls( rp, tls_index: int, template: bytes, arena: int, shift: int, log ) -> int:
    """Fill this module's TLS slot for threads that exist at map time.

    New threads allocate lazily inside the getter. Seeding walks down from the
    top of the arena while the getter bumps its counter up from the bottom, so
    the two never hand out the same block, and it never calls into the heap.
    """
    if not arena or not template:
        return 0
    blocks = tls_block_count( shift )
    seeded = 0
    arrays = set()
    for tid in thread_ids( rp.pid ):
        teb = thread_teb( tid )
        if not teb:
            continue
        try:
            array = u64( rp.read( teb + TEB_TLS_POINTER, 8 ) )
            if not array or array in arrays:
                continue
            arrays.add( array )
            if u64( rp.read( array + tls_index * 8, 8 ) ):
                continue                      # already filled by a getter
            if seeded >= blocks:
                break
            block = seed_block( arena, shift, seeded )
            rp.write( block, template )
            rp.write( array + tls_index * 8, p64( block ) )
            seeded += 1
        except OSError:
            continue
    if seeded:
        log( f"  TLS: seeded slot {tls_index} in {seeded} thread(s)" )
    return seeded


def vesta_file( name: str ) -> str | None:
    temporary = os.environ.get( "TEMP" ) or os.environ.get( "TMP" )
    if not temporary:
        return None
    folder = os.path.join( temporary, "vesta" )
    os.makedirs( folder, exist_ok=True )
    return os.path.join( folder, name )


def map_lock_path() -> str | None:
    return vesta_file( "map.lock" )


def read_map_lock() -> dict:
    path = map_lock_path()
    if not path:
        return {}
    try:
        with open( path, "r", encoding="utf-8" ) as stream:
            data = json.load( stream )
        return data if isinstance( data, dict ) else {}
    except ( OSError, ValueError ):
        return {}


def write_map_lock( pid: int, base: int, dll: str ) -> None:
    path = map_lock_path()
    if not path:
        return
    with open( path, "w", encoding="utf-8" ) as stream:
        json.dump( { "pid": pid, "base": base, "dll": os.path.abspath( dll ),
                     "time": time.strftime( "%Y-%m-%d %H:%M:%S" ) }, stream )


def existing_map( pid: int ) -> dict:
    data = read_map_lock()
    if int( data.get( "pid", 0 ) ) != pid:
        return {}
    if not process_alive( pid ):
        return {}
    return data


def module_file_description( rp, name: str, log ) -> None:
    path = rp.module_file_path( name )
    if not path:
        log( f"  {name}: file path unavailable" )
        return
    try:
        status = os.stat( path )
        stamp = time.strftime( "%Y-%m-%d %H:%M:%S", time.localtime( status.st_mtime ) )
        log( f"  {name}: {path} ({status.st_size:,} bytes, {stamp})" )
    except OSError as error:
        log( f"  {name}: {path} ({error})" )


class PROCESS_BASIC_INFORMATION(C.Structure):
    _fields_ = [
        ("ExitStatus", C.c_void_p),
        ("PebBaseAddress", C.c_void_p),
        ("AffinityMask", C.c_size_t),
        ("BasePriority", C.c_long),
        ("UniqueProcessId", C.c_size_t),
        ("InheritedFromUniqueProcessId", C.c_size_t),
    ]


def find_pid(name: str) -> int | None:
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap in (None, W.HANDLE(-1).value):
        return None
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = C.sizeof(PROCESSENTRY32W)
        ok = k32.Process32FirstW(snap, C.byref(entry))
        while ok:
            if entry.szExeFile.lower() == name.lower():
                return int(entry.th32ProcessID)
            ok = k32.Process32NextW(snap, C.byref(entry))
    finally:
        k32.CloseHandle(snap)
    return None


def verify_map( pid: int, base: int, threads_before: int, seconds: int, started: float, log ) -> None:
    log( f"verify: watching for {seconds} s ..." )
    time.sleep( seconds )
    if not process_alive( pid ):
        log( "verify: target is GONE after mapping -- it crashed" )
        return
    after = count_threads( pid )
    delta = f" (+{after - threads_before})" if threads_before >= 0 and after >= 0 else ""
    log( f"verify: target alive, threads {threads_before} -> {after}{delta}, image {base:#x}" )
    path = vesta_file( "crash.log" )
    if not path or not os.path.isfile( path ):
        return
    try:
        if os.stat( path ).st_mtime < started:
            return
        with open( path, "r", encoding="utf-8", errors="replace" ) as stream:
            lines = [ line.rstrip() for line in stream if line.strip() ]
    except OSError:
        return
    if lines:
        log( f"verify: crash.log ({len( lines )} lines): " + " | ".join( lines[ -3: ] ) )


def seed_lua( dll_path: str, log, extra_dirs=None ) -> None:
    dll_dir = os.path.dirname(os.path.abspath(dll_path))
    candidates = [os.path.join(dll_dir, "lua")]
    for folder in extra_dirs or []:
        candidates.append(os.path.join(folder, "lua"))
    source = next((path for path in candidates if os.path.isdir(path)), None)
    if not source:
        return
    temporary = os.environ.get("TEMP") or os.environ.get("TMP")
    if not temporary:
        log("seed lua: no TEMP")
        return
    destination = os.path.join(temporary, "vesta", "lua")
    try:
        shutil.copytree(source, destination, dirs_exist_ok=True)
    except OSError as error:
        log(f"seed lua: {error}")
        return
    log(f"seeded lua: {source} -> {destination}")


def wait_for_modules(rp, names: list[str], seconds: int, log) -> bool:
    pending = {name.lower() for name in names}
    if not pending:
        return True
    log("waiting for module(s): " + ", ".join(sorted(pending)))
    deadline = time.monotonic() + seconds
    while True:
        have = {name.lower() for name in rp.modules(refresh=True)}
        missing = pending - have
        if not missing:
            log("modules ready: " + ", ".join(sorted(pending)))
            return True
        if time.monotonic() >= deadline:
            log("timed out waiting for: " + ", ".join(sorted(missing)))
            return False
        time.sleep(0.5)


def u16(b: bytes, o: int = 0) -> int:
    return struct.unpack_from("<H", b, o)[0]


def u32(b: bytes, o: int = 0) -> int:
    return struct.unpack_from("<I", b, o)[0]


def u64(b: bytes, o: int = 0) -> int:
    return struct.unpack_from("<Q", b, o)[0]


def p64(v: int) -> bytes:
    return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)


# x64 encodings used by the remote stubs
M_RCX = b"\x48\xB9"
M_RDX = b"\x48\xBA"
M_R8 = b"\x49\xB8"
M_R9 = b"\x49\xB9"
M_RAX = b"\x48\xB8"
CALL_RAX = b"\xFF\xD0"
SUB_RSP = b"\x48\x83\xEC\x28"
ADD_RSP = b"\x48\x83\xC4\x28"
RET = b"\xC3"


class RemoteProc:
    """Thin wrapper over a target process with remote-call helpers."""

    def __init__(self, pid: int, log):
        self.pid = pid
        self.log = log
        self.debug_privilege = enable_debug_privilege()
        self.handle = k32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
        if not self.handle:
            err = C.get_last_error()
            raise OSError(f"OpenProcess({pid}) failed, error {err}")
        self._mods = None
        self._exports = {}
        self.scratch = self.alloc(0x3000)
        self.result_addr = self.scratch + 0x1000
        self.str_addr = self.scratch + 0x1800
        self.str_cap = 0x1000
        # resolve the few functions we call inside the target from its own
        # kernel32/ntdll export tables (no assumption about shared bases)
        mods = self.modules()
        kbase = mods["kernel32.dll"][0]
        nbase = mods["ntdll.dll"][0]
        self.load_library = self.export(kbase, "LoadLibraryA")
        self.tls_alloc = self.export(kbase, "TlsAlloc")
        self.tls_set = self.export(kbase, "TlsSetValue")
        self.tls_free = self.export(kbase, "TlsFree")
        self.nt_query = self.export(nbase, "NtQueryInformationProcess")
        try:
            self.rtl_add_table = self.export(nbase, "RtlAddFunctionTable")
        except KeyError:
            self.rtl_add_table = 0
        self.get_heap = self.export(kbase, "GetProcessHeap")
        self.rtl_alloc = self.export(nbase, "RtlAllocateHeap")

    # -- memory ---------------------------------------------------------
    def close(self):
        if self.handle:
            k32.CloseHandle(self.handle)
            self.handle = None

    def read(self, addr: int, size: int) -> bytes:
        buf = (C.c_char * size)()
        got = C.c_size_t(0)
        if not k32.ReadProcessMemory(self.handle, C.c_void_p(addr), buf, size, C.byref(got)) or got.value != size:
            raise OSError(f"ReadProcessMemory({addr:#x}, {size}) failed, error {C.get_last_error()}")
        return buf.raw

    def write(self, addr: int, data: bytes) -> None:
        buf = C.create_string_buffer(data, len(data))
        put = C.c_size_t(0)
        if not k32.WriteProcessMemory(self.handle, C.c_void_p(addr), buf, len(data), C.byref(put)) or put.value != len(data):
            raise OSError(f"WriteProcessMemory({addr:#x}, {len(data)}) failed, error {C.get_last_error()}")

    def alloc(self, size: int, prot: int = PAGE_EXECUTE_READWRITE, at: int = 0) -> int:
        addr = k32.VirtualAllocEx(self.handle, C.c_void_p(at), size, MEM_COMMIT | MEM_RESERVE, prot)
        if not addr:
            raise OSError(f"VirtualAllocEx({size}, at={at:#x}) failed, error {C.get_last_error()}")
        return int(addr)

    def alloc_try(self, size: int, prot: int, at: int) -> int | None:
        addr = k32.VirtualAllocEx(self.handle, C.c_void_p(at), size, MEM_COMMIT | MEM_RESERVE, prot)
        return int(addr) if addr else None

    def free(self, addr: int) -> None:
        if addr:
            k32.VirtualFreeEx(self.handle, C.c_void_p(addr), 0, MEM_RELEASE)

    def query(self, addr: int) -> tuple[int, int, int, int]:
        mbi = MEMORY_BASIC_INFORMATION64()
        if not k32.VirtualQueryEx(self.handle, C.c_void_p(addr), C.byref(mbi), C.sizeof(mbi)):
            raise OSError(f"VirtualQueryEx({addr:#x}) failed, error {C.get_last_error()}")
        return int(mbi.State), int(mbi.Protect), int(mbi.AllocationBase), int(mbi.RegionSize)

    def protect(self, addr: int, size: int, prot: int) -> None:
        old = W.DWORD(0)
        if not k32.VirtualProtectEx(self.handle, C.c_void_p(addr), size, prot, C.byref(old)):
            raise OSError(f"VirtualProtectEx({addr:#x}, {size}) failed, error {C.get_last_error()}")

    # -- modules --------------------------------------------------------
    def query_peb(self) -> int:
        pbi = PROCESS_BASIC_INFORMATION()
        ret = W.ULONG(0)
        st = ntdll.NtQueryInformationProcess(self.handle, 0, C.byref(pbi), C.sizeof(pbi), C.byref(ret))
        if st != 0:
            raise OSError(f"NtQueryInformationProcess failed, status {st & 0xFFFFFFFF:#x}")
        return int(pbi.PebBaseAddress or 0)

    def modules(self, refresh: bool = False) -> dict[str, tuple[int, int]]:
        if self._mods is not None and not refresh:
            return self._mods
        peb = self.query_peb()
        ldr = u64(self.read(peb + 0x18, 8))
        head = ldr + 0x10
        cur = u64(self.read(head, 8))
        out: dict[str, tuple[int, int]] = {}
        guard = 0
        while cur != head and guard < 1024:
            guard += 1
            dll_base = u64(self.read(cur + 0x30, 8))
            dll_size = u32(self.read(cur + 0x40, 4))
            name_len = u16(self.read(cur + 0x58, 2))
            name_ptr = u64(self.read(cur + 0x60, 8))
            if 0 < name_len < 1024 and name_ptr:
                name = self.read(name_ptr, name_len).decode("utf-16le", "ignore")
                out[name.lower()] = (dll_base, dll_size)
            cur = u64(self.read(cur, 8))
        self._mods = out
        return out

    def module_base(self, name: str) -> int | None:
        hit = self.modules().get(name.lower())
        return hit[0] if hit else None

    def module_file_path(self, name: str) -> str | None:
        peb = self.query_peb()
        ldr = u64(self.read(peb + 0x18, 8))
        head = ldr + 0x10
        cur = u64(self.read(head, 8))
        guard = 0
        wanted = name.lower()
        while cur != head and guard < 1024:
            guard += 1
            entry = self.read(cur + 0x48, 16)
            length = u16(entry, 0)
            buffer = u64(entry, 8)
            if 1 < length < 0x1000 and buffer:
                try:
                    text = self.read(buffer, length).decode("utf-16-le")
                except OSError:
                    text = ""
                if text and text.split("\\")[-1].lower() == wanted:
                    return text
            cur = u64(self.read(cur, 8))
        return None


    # -- remote calls ---------------------------------------------------
    def remote_call(self, func: int, *args: int, timeout_ms: int = 20000) -> int | None:
        if len(args) > 4:
            raise ValueError("at most 4 arguments")
        regs = [M_RCX, M_RDX, M_R8, M_R9]
        code = bytearray(SUB_RSP)
        for i, a in enumerate(args):
            code += regs[i] + p64(a)
        code += M_RAX + p64(func) + CALL_RAX
        code += b"\x48\xA3" + p64(self.result_addr)
        code += ADD_RSP + RET
        self.write(self.scratch, bytes(code))
        tid = W.DWORD(0)
        th = k32.CreateRemoteThread(self.handle, None, 0, C.c_void_p(self.scratch), None, 0, C.byref(tid))
        if not th:
            raise OSError(f"CreateRemoteThread failed, error {C.get_last_error()}")
        try:
            wait = k32.WaitForSingleObject(th, timeout_ms)
            if wait != WAIT_OBJECT_0:
                self.log(f"  remote call {func:#x} timed out after {timeout_ms} ms")
                return None
            return u64(self.read(self.result_addr, 8))
        finally:
            k32.CloseHandle(th)

    def ensure_module(self, name: str) -> int:
        base = self.module_base(name)
        if base:
            return base
        name_bytes = name.encode("ascii", "ignore") + b"\0"
        if len(name_bytes) > self.str_cap:
            raise ValueError("module name too long")
        self.write(self.str_addr, name_bytes)
        base = self.remote_call(self.load_library, self.str_addr)
        if not base:
            raise OSError(f"LoadLibraryA({name!r}) failed in target")
        self.modules(refresh=True)
        self.log(f"  loaded {name} in target at {base:#x}")
        return base

    def export(self, base: int, name: str) -> int:
        table = self._export_table(base)
        rva = table.get(name)
        if rva is None:
            raise KeyError(f"{name} not exported by module at {base:#x}")
        return self._resolve_export(base, rva, depth=0)

    def export_by_ordinal(self, base: int, ordinal: int) -> int:
        hdr = self.read(base, 0x1000)
        e_lfanew = u32(hdr, 0x3C)
        opt = e_lfanew + 0x18
        dd = opt + (0x70 if u16(hdr, opt) == 0x20B else 0x60)
        exp_rva = u32(hdr, dd)
        if not exp_rva:
            raise KeyError(f"module at {base:#x} has no export table")
        ed = self.read(base + exp_rva, 40)
        n_funcs = u32(ed, 20)
        a_funcs = u32(ed, 28)
        ord_base = u32(ed, 16)
        idx = ordinal - ord_base
        if not (0 <= idx < n_funcs):
            raise KeyError(f"ordinal {ordinal} out of range for module at {base:#x}")
        funcs = self.read(base + a_funcs, 4 * n_funcs)
        rva = u32(funcs, 4 * idx)
        if rva == 0:
            raise KeyError(f"ordinal {ordinal} is a hole in module at {base:#x}")
        return self._resolve_export(base, rva, depth=0)

    def _export_table(self, base: int) -> dict[str, int]:
        if base in self._exports:
            return self._exports[base]
        hdr = self.read(base, 0x1000)
        if hdr[:2] != b"MZ":
            raise OSError(f"no MZ at {base:#x}")
        e_lfanew = u32(hdr, 0x3C)
        if hdr[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            raise OSError(f"no PE at {base:#x}")
        opt = e_lfanew + 0x18
        magic = u16(hdr, opt)
        dd = opt + (0x70 if magic == 0x20B else 0x60)
        exp_rva, exp_size = u32(hdr, dd), u32(hdr, dd + 4)
        table: dict[str, int] = {}
        if exp_rva:
            ed = self.read(base + exp_rva, 40)
            n_funcs = u32(ed, 20)
            n_names = u32(ed, 24)
            a_funcs = u32(ed, 28)
            a_names = u32(ed, 32)
            a_ords = u32(ed, 36)
            names = self.read(base + a_names, 4 * n_names) if n_names else b""
            ords = self.read(base + a_ords, 2 * n_names) if n_names else b""
            funcs = self.read(base + a_funcs, 4 * n_funcs) if n_funcs else b""
            for i in range(n_names):
                nrva = u32(names, 4 * i)
                raw = self.read(base + nrva, 96)
                end = raw.find(b"\0")
                fname = raw[:end].decode("ascii", "ignore") if end >= 0 else raw.decode("ascii", "ignore")
                idx = u16(ords, 2 * i)
                if idx < n_funcs:
                    table[fname] = u32(funcs, 4 * idx)
        self._exports[base] = table
        return table

    def _resolve_export(self, base: int, rva: int, depth: int) -> int:
        if depth > 8:
            raise OSError("export forwarder chain too deep")
        spans = self._export_span(base)
        if spans and spans[0] <= rva < spans[1]:
            raw = self.read(base + rva, 256)
            end = raw.find(b"\0")
            fwd = raw[:end].decode("ascii", "ignore")
            if "." in fwd:
                mod, func = fwd.rsplit(".", 1)
                target = self.ensure_module(mod if mod.lower().endswith(".dll") else mod + ".dll")
                rva2 = self._export_table(target).get(func)
                if rva2 is None and func.isdigit():
                    ordv = int(func)
                    return self._resolve_ordinal(target, ordv)
                if rva2 is None:
                    raise KeyError(f"forwarder target {fwd} not found")
                return self._resolve_export(target, rva2, depth + 1)
        return base + rva

    def _resolve_ordinal(self, base: int, ordinal: int) -> int:
        hdr = self.read(base, 0x1000)
        e_lfanew = u32(hdr, 0x3C)
        opt = e_lfanew + 0x18
        magic = u16(hdr, opt)
        dd = opt + (0x70 if magic == 0x20B else 0x60)
        exp_rva = u32(hdr, dd)
        ed = self.read(base + exp_rva, 40)
        n_funcs = u32(ed, 20)
        a_funcs = u32(ed, 28)
        base_ord = u32(ed, 16)
        funcs = self.read(base + a_funcs, 4 * n_funcs)
        idx = ordinal - base_ord
        if not (0 <= idx < n_funcs):
            raise KeyError(f"ordinal {ordinal} out of range")
        return self._resolve_export(base, u32(funcs, 4 * idx), depth=0)

    def _export_span(self, base: int) -> tuple[int, int] | None:
        hdr = self.read(base, 0x1000)
        e_lfanew = u32(hdr, 0x3C)
        opt = e_lfanew + 0x18
        magic = u16(hdr, opt)
        dd = opt + (0x70 if magic == 0x20B else 0x60)
        rva, size = u32(hdr, dd), u32(hdr, dd + 4)
        return (rva, rva + size) if rva else None

    # -- misc -----------------------------------------------------------
    def is_wow64(self) -> bool:
        val = W.BOOL(0)
        if not k32.IsWow64Process(self.handle, C.byref(val)):
            raise OSError("IsWow64Process failed")
        return bool(val.value)

    def inject_thread(self, code: bytes, timeout_ms: int) -> tuple[bool, int | None]:
        self.write(self.scratch, code)
        tid = W.DWORD(0)
        th = k32.CreateRemoteThread(self.handle, None, 0, C.c_void_p(self.scratch), None, 0, C.byref(tid))
        if not th:
            raise OSError(f"CreateRemoteThread failed, error {C.get_last_error()}")
        try:
            wait = k32.WaitForSingleObject(th, timeout_ms)
            if wait != WAIT_OBJECT_0:
                return False, None
            return True, u64(self.read(self.result_addr, 8))
        finally:
            k32.CloseHandle(th)


# --------------------------------------------------------------------------
# Local image
# --------------------------------------------------------------------------

M64 = 0xFFFFFFFFFFFFFFFF


class LocalImage:
    def __init__(self, path: str):
        self.path = path
        self.pe = pefile.PE(path)
        fh = self.pe.FILE_HEADER
        oh = self.pe.OPTIONAL_HEADER
        if fh.Machine != 0x8664 or oh.Magic != 0x20B:
            raise SystemExit(
                f"{os.path.basename(path)} is not an x64 PE (machine {fh.Machine:#x}, magic {oh.Magic:#x}). "
                "cs2.exe is 64-bit; a 32-bit module cannot be mapped into it."
            )
        self.pref = oh.ImageBase
        self.size = oh.SizeOfImage
        self.entry_rva = oh.AddressOfEntryPoint

    def deps(self) -> list[str]:
        return [e.dll.decode("ascii", "ignore") for e in self.pe.DIRECTORY_ENTRY_IMPORT]

    def import_count(self) -> int:
        return sum(len(e.imports) for e in self.pe.DIRECTORY_ENTRY_IMPORT)

    def reloc_dirs(self):
        d = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
        return d.VirtualAddress, d.Size

    def tls(self):
        d = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[9]
        if not d.VirtualAddress:
            return None
        raw = self.pe.get_data(d.VirtualAddress, 40)
        start, end, index, cbs = struct.unpack_from("<QQQQ", raw, 0)
        zero_fill, chars = struct.unpack_from("<II", raw, 32)
        callbacks: list[int] = []
        if cbs:
            for i in range(64):
                rva = (cbs + 8 * i) - self.pref
                if rva < 0 or rva + 8 > self.size:
                    break
                val = u64(self.pe.get_data(rva, 8), 0)
                if not val:
                    break
                callbacks.append(val)
        return {
            "template_rva": (start - self.pref) if start else 0,
            "template_size": (end - start) if end else 0,
            "zero_fill": zero_fill,
            "index_rva": (index - self.pref) if index else 0,
            "callbacks": callbacks,
        }

    def build(self, rp: "RemoteProc", remote_base: int, log) -> tuple[bytes, int, int]:
        pe = self.pe
        size = self.size
        img = bytearray(size)
        raw = pe.__data__
        hdr = min(pe.OPTIONAL_HEADER.SizeOfHeaders, size)
        img[:hdr] = raw[:hdr]
        for s in pe.sections:
            rva = s.VirtualAddress
            if rva >= size:
                continue
            chunk = s.get_data()
            n = min(len(chunk), size - rva)
            img[rva:rva + n] = chunk[:n]

        delta = (remote_base - self.pref) & M64
        reloc_rva, reloc_size = self.reloc_dirs()
        nrel = 0
        if delta:
            nrel = self._relocate(img, reloc_rva, reloc_size, delta)
            if nrel:
                log(f"  relocated {nrel} entries by {delta:+#x}")
        else:
            log("  image loaded at its preferred base, no relocations")

        nimp = 0
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("ascii", "ignore")
            base = rp.ensure_module(dll)
            first = entry.struct.FirstThunk
            for i, imp in enumerate(entry.imports):
                if imp.name is not None:
                    va = rp.export(base, imp.name.decode("ascii", "ignore"))
                else:
                    va = rp.export_by_ordinal(base, imp.ordinal)
                slot = first + 8 * i
                if slot + 8 > size:
                    raise OSError(f"IAT entry rva {slot:#x} outside image")
                struct.pack_into("<Q", img, slot, va)
                nimp += 1
        log(f"  resolved {nimp} imports from {len(pe.DIRECTORY_ENTRY_IMPORT)} modules")
        return bytes(img), nrel, nimp

    @staticmethod
    def _relocate(img: bytearray, rva: int, size: int, delta: int) -> int:
        if not rva or not size:
            return 0
        off = rva
        end = min(rva + size, len(img))
        count = 0
        while off + 8 <= end:
            page = u32(img, off)
            block = u32(img, off + 4)
            if block < 8:
                break
            n = (block - 8) // 2
            for i in range(n):
                ent = u16(img, off + 8 + 2 * i)
                typ = ent >> 12
                ofs = ent & 0xFFF
                if typ == 0:
                    continue
                t = page + ofs
                if typ == 10 and t + 8 <= len(img):
                    v = u64(img, t)
                    struct.pack_into("<Q", img, t, (v + delta) & M64)
                    count += 1
                elif typ == 3 and t + 4 <= len(img):
                    v = u32(img, t)
                    struct.pack_into("<I", img, t, (v + delta) & 0xFFFFFFFF)
                    count += 1
            off += block
        return count

    def protection_for(self, characteristics: int) -> int:
        if characteristics & 0x20000000:
            return PAGE_EXECUTE_READWRITE if characteristics & 0x80000000 else PAGE_EXECUTE_READ
        return PAGE_READWRITE if characteristics & 0x80000000 else PAGE_READONLY


# --------------------------------------------------------------------------
# Mapping
# --------------------------------------------------------------------------

def build_entry_stub(rp: RemoteProc, base: int, entry: int, tls_index, template_va: int, callbacks: list[int]) -> bytes:
    code = bytearray(SUB_RSP)
    if tls_index is not None:
        code += M_RCX + p64(tls_index) + M_RDX + p64(template_va)
        code += M_RAX + p64(rp.tls_set) + CALL_RAX
        # MSVC/clang static TLS reads [gs:0x58]+index*8, while TlsSetValue writes
        # the TEB inline slot array; fill the array the compiled code actually uses.
        code += b"\x65\x48\x8b\x0c\x25\x58\x00\x00\x00"      # mov rcx, gs:[0x58]
        code += b"\x48\xba" + p64(tls_index)                      # mov rdx, index
        code += b"\x48\xb8" + p64(template_va)                    # mov rax, template
        code += b"\x48\x89\x04\xd1"                             # mov [rcx+rdx*8], rax
    for cb in callbacks:
        code += M_RCX + p64(base) + M_RDX + p64(1) + M_R8 + p64(0)
        code += M_RAX + p64(cb) + CALL_RAX
    code += M_RCX + p64(base) + M_RDX + p64(1) + M_R8 + p64(0)
    code += M_RAX + p64(entry) + CALL_RAX
    code += b"\x48\xA3" + p64(rp.result_addr)
    code += ADD_RSP + RET
    return bytes(code)


def map_dll(rp: RemoteProc, li: LocalImage, force_rebase: bool, dry_run: bool, wait_ms: int, log,
            tls_fix: bool = True) -> int:
    # Two spare pages ride along in the image allocation: the TLS getter page and
    # its probe page.  Keeping them next to the image makes every rel32 patch
    # from an accessor site unconditionally reachable, whatever base the mapper
    # gets -- a separate allocation 2 GB away is exactly what broke the map on
    # a high-ASLR base.
    span = (li.size + 0x2FFF) & ~0xFFF
    base = None
    if not force_rebase:
        base = rp.alloc_try(span, PAGE_EXECUTE_READWRITE, li.pref)
        if base:
            log(f"  allocated at preferred base {base:#x}")
    if base is None:
        base = rp.alloc(span, PAGE_EXECUTE_READWRITE)
        log(f"  allocated at {base:#x} (delta from preferred {li.pref:#x}: {base - li.pref:+#x})")

    image, nrel, nimp = li.build(rp, base, log)
    image = bytearray(image)

    tls = li.tls()
    tls_index = None
    template_va = 0
    callbacks: list[int] = []
    extra_alloc: list[int] = []
    if tls:
        if tls["index_rva"] and tls["template_size"]:
            tls_index = rp.remote_call(rp.tls_alloc)
            if not tls_index:
                raise OSError("TlsAlloc failed in target")
            struct.pack_into("<I", image, tls["index_rva"], tls_index & 0xFFFFFFFF)
            template_va = base + tls["template_rva"]
            total = tls["template_size"] + tls["zero_fill"]
            if tls["template_rva"] + total > len(image):
                total = len(image) - tls["template_rva"]
            regs = used_tls_regs(bytes(image), li.pe) if tls_fix else []
            getters: dict[str, int] = {}
            probe_va = 0
            arena = 0
            shift = tls_block_shift(total)
            if regs:
                arena = rp.alloc(TLS_ARENA_SIZE, PAGE_READWRITE)
                extra_alloc.append(arena)
                rp.write(arena, bytes(TLS_ARENA_HEADER))
                page = base + ((li.size + 0xFFF) & ~0xFFF)
                probe_va = page + 0x1000
                pos = 0
                for reg in regs:
                    code = build_tls_getter(tls_index, template_va, total, reg,
                                            arena=arena + TLS_ARENA_HEADER,
                                            block_shift=shift, probe_va=probe_va)
                    rp.write(page + pos, code)
                    getters[reg] = page + pos
                    pos += (len(code) + 0xF) & ~0xF
            sites = patch_tls_accessors(image, li.pe, base, getters) if getters else 0
            log(f"  TLS: index {tls_index}, template {total} bytes at {template_va:#x}, "
                f"lazy getters {getters}, {sites} accessor(s) redirected, "
                f"arena {arena:#x} ({tls_block_count(shift)} blocks of {1 << shift} bytes), "
                f"probe {probe_va:#x}")
        if tls["callbacks"]:
            callbacks = [base + (va - li.pref) for va in tls["callbacks"]]
            log(f"  TLS callbacks: {len(callbacks)}")
    else:
        log("  TLS: none")

    log(f"  writing {len(image):,} bytes")
    CH = 1 << 16
    for off in range(0, len(image), CH):
        chunk = bytes(image[off:off + CH])
        try:
            rp.write(base + off, chunk)
        except OSError:
            # A freshly allocated region can still be covered by a guard page or
            # a section that was already written by the loader; force RWX once.
            rp.protect(base + off, len(chunk), PAGE_EXECUTE_READWRITE)
            rp.write(base + off, chunk)

    if tls_index is not None and arena:
        template_bytes = bytes(image[tls["template_rva"]:tls["template_rva"] + total])
        seed_threads_tls(rp, tls_index, template_bytes, arena, shift, log)

    exc = li.pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    if rp.rtl_add_table and exc.VirtualAddress and exc.Size:
        ok = rp.remote_call(rp.rtl_add_table, base + exc.VirtualAddress, exc.Size // 12, base)
        log(f"  RtlAddFunctionTable: {exc.Size // 12} entries, result {ok}")

    for s in li.pe.sections:
        if s.Misc_VirtualSize:
            rp.protect(base + s.VirtualAddress, s.Misc_VirtualSize, li.protection_for(s.Characteristics))
    log("  section protections applied")

    if template_va:
        st, pr, ab, rs = rp.query(template_va)
        log(f"  template {template_va:#x}: state={st:#x} protect={pr:#x} alloc={ab:#x} size={rs:#x}")
        try:
            log(f"  template bytes: {rp.read(template_va, 16).hex()}")
        except OSError as e:
            log(f"  template read FAILED: {e}")

    if template_va:
        st, pr, ab, rs = rp.query(template_va)
        log(f"  template {template_va:#x}: state={st:#x} protect={pr:#x} alloc={ab:#x} size={rs:#x}")
        try:
            log(f"  template bytes: {rp.read(template_va, 16).hex()}")
        except OSError as e:
            log(f"  template read FAILED: {e}")

    if dry_run:
        for extra in extra_alloc:
            rp.free(extra)
        rp.free(base)
        log("  dry run: image written and freed, DllMain not called")
        return 0

    entry = base + li.entry_rva
    code = build_entry_stub(rp, base, entry, tls_index, template_va, callbacks)
    rp.write(rp.scratch, code)
    tid = W.DWORD(0)
    th = k32.CreateRemoteThread(rp.handle, None, 0, C.c_void_p(rp.scratch), None, 0, C.byref(tid))
    if not th:
        raise OSError(f"CreateRemoteThread failed, error {C.get_last_error()}")
    try:
        log(f"  DllMain thread {tid.value} started, entry {entry:#x}")
        wait = k32.WaitForSingleObject(th, wait_ms)
        if wait != WAIT_OBJECT_0:
            log(f"  DllMain still running after {wait_ms} ms (thread left alive)")
            return base
        result = u64(rp.read(rp.result_addr, 8))
        log(f"  DllMain returned {result}")
    finally:
        k32.CloseHandle(th)
    return base


def analyze(path: str) -> None:
    li = LocalImage(path)
    pe = li.pe
    tls = li.tls()
    print(f"file        {path}")
    print(f"size        {os.path.getsize(path):,} bytes")
    print(f"image       {li.size:#x} bytes, base {li.pref:#x}, entry {li.entry_rva:#x}")
    print(f"deps        {', '.join(li.deps())}")
    print(f"imports     {li.import_count()}")
    rr, rs = li.reloc_dirs()
    print(f"relocs      dir {rr:#x} size {rs:#x}")
    exc = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    print(f"exceptions  dir {exc.VirtualAddress:#x} size {exc.Size:#x} ({exc.Size // 12} entries)")
    if tls:
        print(f"tls         template {tls['template_size']} bytes rva {tls['template_rva']:#x}, "
              f"index rva {tls['index_rva']:#x}, callbacks {len(tls['callbacks'])}")
    else:
        print("tls         none")


def main() -> int:
    ap = argparse.ArgumentParser(description="Manual-map an x64 DLL into a live x64 process.")
    ap.add_argument("--dll", required=True, help="path to the DLL")
    ap.add_argument("--process", help="target process name, e.g. cs2.exe")
    ap.add_argument("--pid", type=int, help="target process id")
    ap.add_argument("--dry-run", action="store_true", help="map and resolve, do not run DllMain")
    ap.add_argument("--force-rebase", action="store_true", help="do not try the preferred base")
    ap.add_argument("--wait-ms", type=int, default=60000, help="DllMain wait budget")
    ap.add_argument("--list-modules", action="store_true", help="print target modules and exit")
    ap.add_argument("--wait-module", action="append", default=[], metavar="NAME",
                    help="wait until NAME is loaded into the target (repeatable)")
    ap.add_argument("--wait-module-seconds", type=int, default=180,
                    help="budget for --wait-module")
    ap.add_argument("--verify-seconds", type=int, default=0,
                    help="after mapping, watch the target for N s (alive, threads, crash.log)")
    ap.add_argument("--remap", action="store_true",
                    help="map even if the lock says this pid is already mapped")
    ap.add_argument("--no-tls-fix", action="store_true",
                    help="leave static TLS accessors alone (reproduces the late-thread crash)")
    ap.add_argument("--no-seed-lua", action="store_true",
                    help=r"do not copy <dll folder>\lua into %%TEMP%%\vesta\lua")
    ap.add_argument("--analyze", action="store_true", help="local PE analysis only")
    args = ap.parse_args()

    if args.analyze:
        analyze(args.dll)
        return 0

    if not args.pid and not args.process:
        print("need --pid or --process")
        return 2
    pid = args.pid or find_pid(args.process)
    if not pid:
        print(f"process {args.process!r} not found")
        return 2

    def log(msg: str) -> None:
        print(msg, flush=True)

    li = LocalImage(args.dll)
    log(f"target pid {pid}, module {os.path.basename(args.dll)} ({li.size:,} bytes image)")

    rp = None
    try:
        rp = RemoteProc(pid, log)
        log(f"SeDebugPrivilege: {'on' if rp.debug_privilege else 'off'}")
        if rp.is_wow64():
            log("target is WOW64 (32-bit); this mapper only handles x64")
            return 2
        if args.list_modules:
            for name, (base, size) in sorted(rp.modules().items()):
                print(f"{base:#018x} {size:#010x} {name}")
            return 0
        if args.wait_module and not wait_for_modules(rp, args.wait_module, args.wait_module_seconds, log):
            return 2
        for name in args.wait_module:
            module_file_description(rp, name, log)
        if not args.dry_run:
            previous = existing_map(pid)
            if previous and not args.remap:
                log(f"already mapped into pid {pid} at {int(previous.get('base', 0)):#x} "
                    f"({previous.get('dll', '?')}, {previous.get('time', '?')}) -- use --remap to map again")
                return 2
            threads_before = count_threads(pid)
            started = time.time()
        if not args.no_seed_lua:
            seed_lua(args.dll, log)
        base = map_dll(rp, li, args.force_rebase, args.dry_run, args.wait_ms, log,
                   tls_fix=not args.no_tls_fix)
        if not args.dry_run:
            write_map_lock(pid, base, args.dll)
            if args.verify_seconds > 0:
                verify_map(pid, base, threads_before, args.verify_seconds, started, log)
        log("dry run complete" if args.dry_run else "done")
        return 0
    except Exception as exc:  # noqa: BLE001
        import traceback
        log(f"failed: {exc!r}")
        traceback.print_exc()
        return 1
    finally:
        if rp is not None:
            rp.free(rp.scratch)
            rp.close()


if __name__ == "__main__":
    sys.exit(main())