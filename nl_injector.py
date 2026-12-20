#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""nl_injector.exe -- one click: run it, it finds CS2, waits for client.dll and maps the cheat.

Bundled payload: the NL DLL (payload folder inside the executable). If a
neverlose*.dll sits next to the exe, that one wins (drop-in update).
"""
from __future__ import annotations

import argparse
import ctypes as C
import os
import shutil
import sys
import time

import nl_map


BUNDLED_DLL_NAME = "neverlose by @televensi.dll"
BUNDLE_SUBDIR = "payload"
CONFIG_SUBDIR = "configs"
BUNDLED_CONFIG = "legit.cfg"


def setup_console() -> None:
    try:
        os.system( "chcp 65001 >nul 2>&1" )
        sys.stdout.reconfigure( encoding="utf-8", errors="replace" )
        sys.stderr.reconfigure( encoding="utf-8", errors="replace" )
    except Exception:  # noqa: BLE001
        pass


def message_box( title: str, text: str, error: bool ) -> None:
    try:
        C.windll.user32.MessageBoxW( None, text, title, 0x10 if error else 0x40 )
    except Exception:  # noqa: BLE001
        pass


def pick_payload( explicit: str | None ) -> str | None:
    if explicit:
        return explicit if os.path.isfile( explicit ) else None
    base = os.path.dirname( os.path.abspath( sys.executable if getattr( sys, "frozen", False ) else __file__ ) )
    try:
        names = sorted( os.listdir( base ) )
    except OSError:
        names = []
    for name in names:
        low = name.lower()
        if low.endswith( ".dll" ) and "neverlose" in low:
            return os.path.join( base, name )
    folder = getattr( sys, "_MEIPASS", None )
    if folder:
        bundled = os.path.join( folder, BUNDLE_SUBDIR, BUNDLED_DLL_NAME )
        if os.path.isfile( bundled ):
            return bundled
    return None


def config_candidates( payload: str ) -> list[str]:
    """Folders a bundled config may live in: exe/payload, then next to the DLL."""
    folders: list[str] = []
    base = os.path.dirname( os.path.abspath( sys.executable if getattr( sys, "frozen", False ) else __file__ ) )
    folder = getattr( sys, "_MEIPASS", None )
    if folder:
        folders.append( os.path.join( folder, BUNDLE_SUBDIR, CONFIG_SUBDIR ) )
    folders.append( os.path.join( base, CONFIG_SUBDIR ) )
    folders.append( os.path.join( os.path.dirname( os.path.abspath( payload ) ), CONFIG_SUBDIR ) )
    return folders


def seed_config( payload: str, name: str, log ) -> str | None:
    """Drop the config into the cheat's cache so read_cache() picks it up at map."""
    filename = name if name.lower().endswith( ".cfg" ) else name + ".cfg"
    source = next(
        ( os.path.join( folder, filename ) for folder in config_candidates( payload )
          if os.path.isfile( os.path.join( folder, filename ) ) ), None )
    if not source:
        log( f"конфиг {filename}: не нашёл рядом с exe" )
        return None
    target = nl_map.vesta_file( os.path.join( "config_cache", "current.cfg" ) )
    if not target:
        return None
    os.makedirs( os.path.dirname( target ), exist_ok=True )
    shutil.copyfile( source, target )
    log( f"конфиг: {source} -> {target}" )
    return target


def wait_process( name: str, seconds: int, log, launch: bool ) -> int:
    pid = nl_map.find_pid( name )
    if pid:
        return pid
    if launch:
        log( f"{name} не запущен, запускаю через Steam..." )
        try:
            os.startfile( "steam://rungameid/730" )  # noqa: S606
        except OSError as error:
            log( f"не смог запустить Steam: {error}" )
    started = time.monotonic()
    last = 0.0
    while True:
        pid = nl_map.find_pid( name )
        if pid:
            return pid
        elapsed = time.monotonic() - started
        if elapsed >= seconds:
            return 0
        if elapsed - last >= 10.0:
            log( f"  жду {name}... {int( elapsed )} с" )
            last = elapsed
        time.sleep( 1.0 )


def wait_module( rp, name: str, seconds: int, log ) -> bool:
    started = time.monotonic()
    last = 0.0
    log( f"жду {name} в игре (до {seconds} с)..." )
    while True:
        if name.lower() in rp.modules( refresh=True ):
            log( f"{name} загружен" )
            return True
        elapsed = time.monotonic() - started
        if elapsed >= seconds:
            log( f"{name} так и не появился за {seconds} с" )
            return False
        if elapsed - last >= 10.0:
            log( f"  жду {name}... {int( elapsed )} с" )
            last = elapsed
        time.sleep( 1.0 )


def main() -> int:
    setup_console()
    parser = argparse.ArgumentParser( description="One click NL injector." )
    parser.add_argument( "--process", default="cs2.exe", help="target process name" )
    parser.add_argument( "--dll", help="override the payload DLL" )
    parser.add_argument( "--module", default="client.dll", help="wait for this module in the target first" )
    parser.add_argument( "--wait-process-seconds", type=int, default=900 )
    parser.add_argument( "--wait-module-seconds", type=int, default=600 )
    parser.add_argument( "--wait-ms", type=int, default=8000 )
    parser.add_argument( "--verify-seconds", type=int, default=15 )
    parser.add_argument( "--no-launch", action="store_true", help="do not start CS2 via Steam" )
    parser.add_argument( "--config", help="seed this bundled config into %%TEMP%%\\vesta\\config_cache\\current.cfg before mapping" )
    parser.add_argument( "--remap", action="store_true", help="map even if the lock says already mapped" )
    parser.add_argument( "--yes", action="store_true", help="never wait for Enter, no dialogs" )
    args = parser.parse_args()

    log_path = nl_map.vesta_file( "injector.log" ) or "injector.log"
    try:
        stream = open( log_path, "a", encoding="utf-8" )
    except OSError:
        stream = None

    def log( text: str ) -> None:
        print( text, flush=True )
        if stream:
            try:
                stream.write( time.strftime( "%H:%M:%S " ) + text + "\n" )
                stream.flush()
            except OSError:
                pass

    log( "=" * 60 )
    log( "NL injector: старт" )

    if not nl_map.enable_debug_privilege():
        log( "SeDebugPrivilege: off (продолжаю, но OpenProcess может отказать)" )
    else:
        log( "SeDebugPrivilege: on" )

    payload = pick_payload( args.dll )
    if not payload:
        log( f"не нашёл DLL: ни {BUNDLED_DLL_NAME} рядом с exe, ни встроенной" )
        if not args.yes:
            message_box( "NL injector", f"Не нашёл DLL.\nПоложи 'neverlose*.dll' рядом с exe.", True )
        return 2
    log( f"DLL: {payload}" )
    if args.config:
        seed_config( payload, args.config, log )

    pid = wait_process( args.process, args.wait_process_seconds, log, not args.no_launch )
    if not pid:
        log( f"{args.process} не нашёлся" )
        if not args.yes:
            message_box( "NL injector", f"{args.process} не запущен и не появился за "
                         f"{args.wait_process_seconds} с.\nЗапусти игру и повтори.", True )
        return 2
    log( f"{args.process}: pid {pid}" )

    rp = None
    try:
        rp = nl_map.RemoteProc( pid, log )
        if rp.is_wow64():
            log( "игра 32-битная, а DLL x64 -- не выйдет" )
            if not args.yes:
                message_box( "NL injector", "CS2 32-битная. Нужна 64-битная.", True )
            return 2
        if not wait_module( rp, args.module, args.wait_module_seconds, log ):
            if not args.yes:
                message_box( "NL injector", "client.dll так и не загрузился.\n"
                             "Дойди до меню игры и запусти инжектор ещё раз.", True )
            return 2

        previous = nl_map.existing_map( pid )
        if previous and not args.remap:
            log( f"в этот pid уже мапили: base {int( previous.get( 'base', 0 ) ):#x}, "
                 f"{previous.get( 'time', '?' )}" )
            log( "чит уже инжектирован -- не навешиваю второй. --remap если надо по-новой." )
            if not args.yes:
                message_box( "NL injector", "Чит уже влит в эту игру.\nПерезапусти игру, если нужен чистый старт.", False )
            return 3

        base_dir = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__))
        nl_map.seed_lua( payload, log, [base_dir] )
        threads_before = nl_map.count_threads( pid )
        started = time.time()
        log( "маплю..." )
        base = nl_map.map_dll( rp, nl_map.LocalImage( payload ), False, False, args.wait_ms, log )
        nl_map.write_map_lock( pid, base, payload )
        log( f"образ лежит по {base:#x}" )
        nl_map.verify_map( pid, base, threads_before, args.verify_seconds, started, log )
        log( "готово. Заходи в игру, меню чита -- по своей клавише." )
        if not args.yes:
            message_box( "NL injector", f"Готово.\nDLL замаплена по {base:#x}.\n"
                         f"В игре открой меню чита своей клавишей.", False )
        return 0
    except Exception as error:  # noqa: BLE001
        log( f"ошибка: {error}" )
        if not args.yes:
            message_box( "NL injector", f"Ошибка:\n{error}", True )
        return 1
    finally:
        if rp is not None:
            try:
                rp.free( rp.scratch )
                rp.close()
            except Exception:  # noqa: BLE001
                pass
        if stream:
            stream.close()
        if not args.yes:
            try:
                input( "Enter чтобы закрыть..." )
            except EOFError:
                pass


if __name__ == "__main__":
    sys.exit( main() )
