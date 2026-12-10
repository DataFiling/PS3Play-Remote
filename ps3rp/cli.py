"""Command line for discovery, pairing, and the window."""

from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path

from ps3rp import __version__
from ps3rp.config import (
    config_dir,
    load_keys,
    load_settings,
    save_keys,
    save_settings,
    secret_mode_ok,
    write_keys_template,
)
from ps3rp.crypto import StaticKeys
from ps3rp.decode import codec_support
from ps3rp.discovery import discover, wake
from ps3rp.errors import PS3RPError
from ps3rp.pairing import active_profile, import_orp, import_pairing_json, load_profiles, upsert_profile
from ps3rp.protocol import BITRATES, FRAMERATES, PLATFORMS, RESOLUTIONS
from ps3rp.register import explain_path
from ps3rp.ui import AppOptions, run_app


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except PS3RPError as exc:
        print(exc, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
        return 130


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ps3rp",
        description="Stream a PlayStation 3 to this PC with the PREMO Remote Play protocol.",
    )
    parser.add_argument("--version", action="version", version=f"ps3rp {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    doctor = sub.add_parser("doctor", help="show config, codecs, and what is still missing")
    doctor.set_defaults(func=cmd_doctor)

    selftest = sub.add_parser("self-test", help="run a local mock session")
    selftest.set_defaults(func=cmd_self_test)

    discover_cmd = sub.add_parser("discover", help="search the LAN for a PS3")
    discover_cmd.add_argument("--timeout", type=float, default=3.0)
    discover_cmd.add_argument("--host", action="append", default=[])
    discover_cmd.set_defaults(func=cmd_discover)

    wol = sub.add_parser("wol", help="send a Remote Play standby wake packet")
    wol.add_argument("--mac", required=True)
    wol.add_argument("--host")
    wol.add_argument("--port", type=int, default=9293)
    wol.set_defaults(func=cmd_wol)

    keys = sub.add_parser("keys", help="static session keys")
    keys_sub = keys.add_subparsers(dest="keys_cmd", required=True)
    keys_template = keys_sub.add_parser("template", help="create an empty keys.json")
    keys_template.set_defaults(func=cmd_keys_template)
    keys_import = keys_sub.add_parser("import-orp", help="copy skey0/1/2 out of a keys.orp or export.orp header")
    keys_import.add_argument("path")
    keys_import.set_defaults(func=cmd_keys_import)

    pair = sub.add_parser("pair", help="pairing profiles")
    pair_sub = pair.add_subparsers(dest="pair_cmd", required=True)
    pair_list = pair_sub.add_parser("list", help="list profiles without secrets")
    pair_list.set_defaults(func=cmd_pair_list)
    pair_orp = pair_sub.add_parser("import-orp", help="import an Open Remote Play export.orp")
    pair_orp.add_argument("path")
    pair_orp.add_argument("--skip-keys", action="store_true")
    pair_orp.set_defaults(func=cmd_pair_orp)
    pair_json = pair_sub.add_parser("import-json", help="import one pairing JSON object")
    pair_json.add_argument("path")
    pair_json.set_defaults(func=cmd_pair_json)
    wizard = pair_sub.add_parser("wizard", help="print the pairing steps that actually work")
    wizard.set_defaults(func=cmd_wizard)

    register = sub.add_parser("register", help="try PC registration while the PS3 shows a PIN")
    register.add_argument("--host", required=True)
    register.add_argument("--port", type=int, default=9293)
    register.add_argument("--guide", action="store_true", help="try the candidate list, three at a time")
    register.add_argument("--pin", default="", help="PIN shown on the PS3")
    register.add_argument("--delay", type=float, default=2.5)
    register.add_argument("--reset", action="store_true", help="start the candidate list over")
    register.add_argument("--device-id", default="")
    register.add_argument("--device-mac", default="")
    register.add_argument("--nickname", default="PC")
    register.set_defaults(func=cmd_register)

    ui = sub.add_parser("ui", help="open the window")
    _play_args(ui)
    ui.set_defaults(func=cmd_ui)

    play = sub.add_parser("play", help="open the window and connect")
    _play_args(play)
    play.set_defaults(func=cmd_play)

    demo = sub.add_parser("demo", help="play against a local mock console")
    demo.add_argument("--screenshot")
    demo.add_argument("--exit-after-frames", type=int, default=0)
    demo.set_defaults(func=cmd_demo)
    return parser


def _play_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    parser.add_argument("--resolution", choices=RESOLUTIONS)
    parser.add_argument("--bitrate", type=int, choices=BITRATES)
    parser.add_argument("--framerate", type=float, choices=FRAMERATES)
    parser.add_argument("--platform", choices=PLATFORMS)
    parser.add_argument("--wan", action="store_true")
    parser.add_argument("--encrypt-pad", action="store_true")
    parser.add_argument("--legacy-headers", action="store_true")
    parser.add_argument("--pad-hz", type=int)
    parser.add_argument("--screenshot")
    parser.add_argument("--exit-after-frames", type=int, default=0)


def _apply_play_args(args: argparse.Namespace):
    settings = load_settings()
    for name in ("resolution", "bitrate", "framerate", "platform", "pad_hz"):
        value = getattr(args, name, None)
        if value is not None:
            setattr(settings, name, value)
    if getattr(args, "wan", False):
        settings.wan = True
        settings.encrypt_pad = True
    if getattr(args, "encrypt_pad", False):
        settings.encrypt_pad = True
    if getattr(args, "legacy_headers", False):
        settings.legacy_headers = True
    settings.validate()
    save_settings(settings)
    profile = active_profile()
    if getattr(args, "host", None):
        if profile is None:
            raise PS3RPError("set a pairing profile before passing --host")
        profile.host = args.host
        if args.port:
            profile.port = args.port
        upsert_profile(profile)
    return settings, profile


def cmd_doctor(_args: argparse.Namespace) -> int:
    directory = config_dir()
    keys = load_keys()
    _active, profiles = load_profiles()
    print(f"config directory: {directory}")
    print(f"static keys: {'ready' if keys.session_ready() else 'missing'}")
    if not keys.skey1:
        print("skey1: absent (not required for the session key)")
    keys_path = directory / "keys.json"
    if keys_path.exists():
        print(f"keys.json permissions: {'0600' if secret_mode_ok(keys_path) else 'too open, fix with chmod 600'}")
    if not profiles:
        print("pairing: none")
    for profile in profiles:
        info = profile.public_dict()
        print(
            f"profile {info['name']}: host={info['host'] or '-'} "
            f"ps3={info['ps3_mac'] or '-'} paired={info['paired']}"
        )
    support = codec_support()
    if not support:
        print("ffmpeg: PyAV is not importable")
    else:
        for name, ok in sorted(support.items()):
            print(f"decoder {name}: {'yes' if ok else 'no'}")
    try:
        import pygame

        print(f"pygame: {pygame.version.ver}")
    except Exception as exc:
        print(f"pygame: unavailable ({exc})")
    if not keys.session_ready() or not any(item.ready() for item in profiles):
        print("next: run `ps3rp pair wizard`")
    else:
        print("next: `ps3rp discover`, then `ps3rp ui`")
    return 0


def cmd_self_test(_args: argparse.Namespace) -> int:
    from ps3rp.selftest import run_self_test

    print(run_self_test())
    return 0


def cmd_discover(args: argparse.Namespace) -> int:
    found = discover(timeout=args.timeout, hosts=args.host or None)
    if not found:
        print("No PS3 answered.")
        return 1
    for console in found:
        print(f"{console.nickname}\t{console.host}\t{console.mac}")
    return 0


def cmd_wol(args: argparse.Namespace) -> int:
    wake(args.mac, args.host, args.port)
    print("Wake packet sent. The PS3 only honors it in Remote Play standby.")
    return 0


def cmd_keys_template(_args: argparse.Namespace) -> int:
    path = write_keys_template()
    print(f"Wrote {path}")
    print("Fill skey0, skey1, and skey2 locally. Do not commit that file.")
    return 0


def cmd_keys_import(args: argparse.Namespace) -> int:
    count, wrote = import_orp(Path(args.path), import_keys=True)
    if not wrote:
        raise PS3RPError("that file's header did not contain static keys")
    print(f"Imported static keys into {config_dir() / 'keys.json'} ({count} pairing record(s) too).")
    return 0


def cmd_pair_list(_args: argparse.Namespace) -> int:
    active, profiles = load_profiles()
    if not profiles:
        print("No pairing profiles.")
        return 0
    for profile in profiles:
        info = profile.public_dict()
        mark = "*" if profile.name == active else " "
        print(f"{mark} {info['name']}\t{info['host'] or '-'}\t{info['ps3_mac'] or '-'}\tpaired={info['paired']}")
    return 0


def cmd_pair_orp(args: argparse.Namespace) -> int:
    count, wrote = import_orp(Path(args.path), import_keys=not args.skip_keys)
    print(f"Imported {count} profile(s).")
    if wrote:
        print("Also stored static keys from the file header.")
    return 0


def cmd_pair_json(args: argparse.Namespace) -> int:
    profile = import_pairing_json(Path(args.path))
    print(f"Saved profile {profile.name}.")
    return 0


def cmd_wizard(_args: argparse.Namespace) -> int:
    print(
        """Pairing that has worked in public clients

1. On the PS3: Settings > Remote Play Settings. Turn Remote Play on.
   Register a PSP with the console over USB (Settings > Remote Play Settings >
   Register Device, then the PSP's USB connection). Firmware 2.80 and later
   rejects clients that were never registered. A PC by itself is not enough.

2. On that PSP, run the Open Remote Play exporter (homebrew, GPL). It writes
   export.orp on the memory stick. Copy it to this computer.

3. Import it:
     ps3rp pair import-orp export.orp

4. Static session keys (skey0, skey1, skey2) are the same on every console
   but they are firmware material, so they are not in this repository.
   If your Open Remote Play install has keys.orp, import that header:
     ps3rp keys import-orp keys.orp
   Otherwise put the 16-byte values in ~/.config/ps3-remote-play/keys.json.
   chmod 600 that file. Never commit it and never paste it into a log.

5. ps3rp discover
   ps3rp ui

Vita: if you already extracted the same three values (device id, device MAC,
shared pkey), save them as pairing JSON and `ps3rp pair import-json`.
This program does not dump a Vita or a PS3.

Without a PSP, while the PS3 is in Register Device for a PC:

  ps3rp register --guide --host <ps3-ip> --pin <digits on screen>

The console allows 3 failures and then leaves registration mode. The
command tries 3 candidates, writes register-attempts.log, and stops.
Open Register Device again, use the new PIN, and run it again. It
continues down the list. The README names each candidate and the
optional HEN registry route.
"""
    )
    print(explain_path())
    return 0


def cmd_register(args: argparse.Namespace) -> int:
    from ps3rp.config import parse_hex
    from ps3rp.register import ATTEMPTS, run_guide

    if not args.guide:
        raise PS3RPError(
            "Pass --guide --pin <digits on the PS3>. "
            f"The list has {len(ATTEMPTS)} candidates and sends 3 per registration session."
        )
    keys = load_keys()
    secrets = keys.registration.get("PC")
    if secrets is None:
        raise PS3RPError(
            "keys.json needs registration.PC.xor_key and registration.PC.iv_base "
            "(16 bytes each). Those firmware constants are not in this program. "
            "Copy DAT_00150ee0 and DAT_00150ef0 from the public PsOldRemotePlay "
            "registration notes into that file, chmod 600, and run this again."
        )
    if not str(args.pin).isdigit():
        raise PS3RPError("Pass --pin with the number on the PS3 screen.")
    mac = parse_hex(args.device_mac.replace(":", ""), 6, "device-mac") if args.device_mac else None
    device_id = parse_hex(args.device_id, 16, "device-id") if args.device_id else None
    result = run_guide(
        args.host,
        args.port,
        int(args.pin),
        secrets,
        nickname=args.nickname,
        device_mac=mac,
        device_id=device_id,
        delay=args.delay,
        reset=args.reset,
    )
    print(result.message)
    if result.tried:
        print("Tried: " + ", ".join(result.tried))
    print(f"Result log: {result.log_path}")
    return 0 if result.saved or result.tried else 1


def cmd_ui(args: argparse.Namespace) -> int:
    _apply_play_args(args)
    return run_app(
        AppOptions(
            autoconnect=False,
            screenshot=args.screenshot or "",
            exit_after_frames=args.exit_after_frames,
            discover_host=args.host or "",
        )
    )


def cmd_play(args: argparse.Namespace) -> int:
    _apply_play_args(args)
    return run_app(
        AppOptions(
            autoconnect=True,
            screenshot=args.screenshot or "",
            exit_after_frames=args.exit_after_frames,
            discover_host=args.host or "",
        )
    )


def cmd_demo(args: argparse.Namespace) -> int:
    from ps3rp.mock import MockPS3
    from ps3rp.patterns import encode_solid
    from ps3rp.protocol import mac_text
    from ps3rp.pairing import Profile

    directory = tempfile_dir()
    os.environ["PS3RP_CONFIG_DIR"] = directory
    device_id = os.urandom(16)
    pkey = os.urandom(16)
    keys = StaticKeys(os.urandom(16), os.urandom(16), os.urandom(16))
    profile = Profile(
        name="demo",
        host="127.0.0.1",
        owner="demo",
        ps3_mac=mac_text(b"\x02\x00\x00\x00\x00\x01"),
        ps3_nickname="Mock PS3",
        device_mac=mac_text(b"\x02\x00\x00\x00\x00\x02"),
        device_id=device_id,
        pkey=pkey,
    )
    frames = [
        encode_solid((200, 40, 40)),
        encode_solid((40, 160, 70)),
        encode_solid((40, 80, 200)),
    ]
    mock = MockPS3(profile=profile, keys=keys, video_payloads=frames, encrypt_pad=False, frame_interval=1 / 30)
    try:
        port = mock.start()
        profile.port = port
        save_keys(keys)
        save_settings(load_settings())
        upsert_profile(profile)
        print("Demo is talking to a local mock console. Ctrl+Q quits.")
        return run_app(
            AppOptions(
                autoconnect=True,
                screenshot=args.screenshot or "",
                exit_after_frames=args.exit_after_frames,
                discover_host="127.0.0.1",
                discover_ports=(port,),
                service_port=port,
            )
        )
    finally:
        mock.stop()
        shutil.rmtree(directory, ignore_errors=True)


def tempfile_dir() -> str:
    import tempfile

    return tempfile.mkdtemp(prefix="ps3rp-demo-")


if __name__ == "__main__":
    raise SystemExit(main())
