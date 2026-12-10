# PS3 Remote Play

A Linux client for the PlayStation 3 Remote Play protocol (PREMO), the same session PSP, PS Vita, and VAIO clients use. It discovers a console on the LAN, opens a session with a paired device identity, decrypts the video and audio streams, and sends a PSP-layout controller report back.

The window and the gamepad path use pygame (SDL2). Video and audio are decoded with PyAV. Static keys and pairing secrets are read at runtime from `~/.config/ps3-remote-play/` and are not part of this repository.

This program was not run against a real PS3. The automated tests use a local mock that speaks the same framing. See [What is verified](#what-is-verified) before you expect a picture from a console.

## What you need

- A PS3 on the same LAN, with Remote Play turned on (Settings → Remote Play Settings). Firmware **1.60** added LAN Remote Play. Firmware **2.80** and later refuses a client the console has never registered, which is every current console.
- A device identity the PS3 already accepted. The path that public clients have actually used is a **PSP registered to that PS3**, then an export of that registration. A Vita export of the same three values (device id, device MAC, shared key) can be imported too. Registering a PC that has never been paired is **not** a solved problem; see below.
- The three static session keys (`skey0`, `skey1`, `skey2`). They are the same for every console and they come from Sony firmware. This repository does not contain them.
- Fedora or another Linux system with Python 3.12. The author's machines are Fedora on Wayland (AMD RX 6800 and NVIDIA RTX 3060). Windows is expected to run the same Python program and has not been tested here.

You do not need a copy of the VAIO "Remote Play with PlayStation 3" installer, and you should not commit one.

## Install

```bash
# Fedora: uv is the easiest way to get a pinned Python environment.
# https://docs.astral.sh/uv/getting-started/installation/
curl -LsSf https://astral.sh/uv/install.sh | sh

git clone https://github.com/DataFiling/PS3Play-Remote
cd PS3Play-Remote
uv sync
uv run ps3rp doctor
uv run ps3rp self-test
```

`self-test` talks only to the built-in mock. It should print `mock session ok`.

PipeWire or PulseAudio is enough for sound. If SDL cannot open an audio device the video window still runs. A gamepad is optional; the keyboard mapping is below. On Fedora the user often needs to be in the `input` group before SDL can see `/dev/input` devices.

Wayland is the default SDL video driver when the desktop is Wayland. If the window is blank on the NVIDIA laptop, try `SDL_VIDEODRIVER=x11`. On the AMD desktop, if SDL picks XWayland and you would rather not, set `SDL_VIDEODRIVER=wayland`.

## Keys

Create the file (mode `0600`, directory mode `0700`):

```bash
uv run ps3rp keys template
# writes ~/.config/ps3-remote-play/keys.json
```

```json
{
  "skey0": "<32 hex chars>",
  "skey1": "<32 hex chars>",
  "skey2": "<32 hex chars>",
  "nonce_xor": "",
  "registration": {}
}
```

How to fill it without this repository shipping the values:

1. If you have [Open Remote Play](https://github.com/shoobyban/open-rp) (GPL-2.0), its `keys.orp` header holds `skey0`, `skey1`, and `skey2`. Import that file once:

   ```bash
   uv run ps3rp keys import-orp /path/to/keys.orp
   ```

2. Otherwise copy the three 16-byte values from your own firmware notes into `keys.json`. A public write-up that lists them is the research status file in [PsOldRemotePlay](https://github.com/dsdmsa/PsOldRemotePlay/blob/main/RESEARCH_STATUS.md). Transcribe them locally. Do not commit `keys.json`, do not paste it into a bug report, and do not put it in a log. This program's logs print lengths and the word `redacted`, not the bytes.

`skey0` is mixed with the per-console pairing key to make the AES-128 key. `skey2` is mixed with the session nonce to make the IV. The historical client always uses `skey2` for that mask. If you need a different mask, set `nonce_xor` to 16 bytes; leave it empty to use `skey2`.

`skey1` is stored because the ORP header has three keys. The session this client opens does not read `skey1`.

Optional `registration` entries are only for the experimental register command:

```json
"registration": {
  "PC": { "xor_key": "<32 hex chars>", "iv_base": "<32 hex chars>" }
}
```

Those constants are firmware material too. They are not in this repository. Omitting them only disables `ps3rp register`.

## Pairing

### The path that has worked

Public clients that actually streamed from a PS3 did not invent a PC identity. They reused a PSP the console had already registered.

1. On the PS3, turn Remote Play on. Register the PSP over USB (Remote Play Settings → Register Device, then connect the PSP by USB and register from the PSP).
2. Put Open Remote Play's PSP exporter on the memory stick (`/PSP/GAME`) and run it. It writes `export.orp`.
3. Copy `export.orp` to the PC and import it:

   ```bash
   uv run ps3rp pair import-orp export.orp
   uv run ps3rp pair list
   ```

   `pair list` shows the name, address, and PS3 MAC. It does not print the shared key or the full device id.

4. The export often has the PS3 address as `0.0.0.0`. Discover the console, or pass `--host`:

   ```bash
   uv run ps3rp discover
   uv run ps3rp ui
   ```

The ORP file is a little-endian container: a 64-byte `ORP` header (optional static keys) and fixed-size records (device id, both MACs, shared key, owner name, PSN sign-in id). Version 1 and version 2 records are accepted, including the 2 bytes of struct padding a C compiler adds.

### Vita, or values you already extracted

If you already have the device id (16 bytes), device MAC (6 bytes), and shared key (16 bytes), save one JSON object and import it. This program does not read Vita storage or the PS3 registry.

```json
{
  "name": "living-room",
  "host": "192.168.1.32",
  "port": 9293,
  "platform": "VITA",
  "owner": "Your Name",
  "psn_login": "",
  "ps3_mac": "00:11:22:33:44:55",
  "ps3_nickname": "PS3",
  "device_mac": "66:77:88:99:aa:bb",
  "device_id": "<32 hex chars>",
  "pkey": "<32 hex chars>"
}
```

```bash
uv run ps3rp pair import-json pairing.json
```

`platform` is `PSP`, `Phone`, `PC`, or `VITA`. The controller report this client sends is the PSP 128-byte report either way, because that is the report the working PC client sent.

### Registering a PC with no PSP or Vita

Public notes through March 2026 (the decompiled `sysconf_plugin` handler in [PsOldRemotePlay](https://github.com/dsdmsa/PsOldRemotePlay/blob/main/research/pupps3/ghidra_findings/20_DECOMPILED_REGISTRATION_HANDLER.md), the [research compilation](https://github.com/dsdmsa/PsOldRemotePlay/blob/main/research/pupps3/ghidra_findings/21_RESEARCH_COMPILATION.md), and Chiaki's solved PS4 registration) agree on the body and disagree on one 8-byte value.

For the PS3 menu entry **PC**:

- The body is 480 bytes (`0x1E0`) of padding, then AES-128-CBC ciphertext. PS4 Remote Play uses that same prefix.
- The plaintext is text: `Client-Type`, `Client-Id`, `Client-Mac`, `Client-Nickname`. The PC menu expects Client-Type `VITA`.
- The 16-byte key material is derived from the PIN on the console (it is not the 16 random bytes a PSP/Phone client appends).
- The IV base is XORed with an 8-byte context. The decompile reads that as the PIN at the start of the registration struct. Twenty-two PIN encodings were tried against real consoles and returned `80029820`, but those requests did not use this body, so they do not retire the PIN reading.
- The response is encrypted with the IV left after the request decrypt (the last ciphertext block).
- Three failures end registration. The error is `80029820`.

`ps3rp register --guide` tries nine candidates, three per session, and resumes on the next run. Confidence is modest: the body layout is the part the firmware notes actually specify; the PIN-to-IV step is the best public hypothesis and is still unproven on hardware. A VAIO client also feeds a hardware machine id (`SuGetMachineIDEx`) into its context. This program cannot reproduce that id. One candidate uses this PC's MAC instead.

Before the first run, put the PC registration constants in `keys.json`. They are firmware bytes (`DAT_00150ee0` and `DAT_00150ef0` in the write-up above) and are not shipped here:

```json
"registration": {
  "PC": {
    "xor_key": "<32 hex chars, DAT_00150ee0>",
    "iv_base": "<32 hex chars, DAT_00150ef0>"
  }
}
```

Then, with the PS3 and the PC on the same wired LAN:

1. On the PS3: Settings → Remote Play Settings → Register Device, and choose **PC** (or Computer), not PSP.
2. Leave the PIN on the screen. Registration opens TCP 9293 on the wired port. Ethernet is the path this command uses. The ad-hoc SSID is `PS3REGIST_` plus four digits; its passphrase is a static string in the same write-up and is not included here.
3. On the PC:

```bash
uv run ps3rp register --guide --host 192.168.1.32 --pin 12345678
```

Use the PIN you see, not this example. The command waits 2.5 seconds between attempts, logs each HTTP status and error code, and stops after three replies. It does not log the PIN, the keys, or the shared secret.

4. If all three fail, the PS3 has left registration. Open Register Device again, read the **new** PIN, and run the same command with that PIN. Progress is in `~/.config/ps3-remote-play/register-progress.json`, so the next three candidates run. Nine candidates means three sessions.
5. On success the profile `registered-pc` is saved and the shared key is not printed. If a later session is refused, try `--platform VITA` and then `PSP`.

Send back `~/.config/ps3-remote-play/register-attempts.log`. A line looks like:

```
2026-12-08T17:00:01Z	index=0	name=pc-km-u32be-iv-u64be	http=403	error=80029820
```

The nine names, in order:

| Candidate | Why it is in the list |
| --- | --- |
| `pc-km-u32be-iv-u64be` | PS4 key shape (PIN as 4-byte big-endian plus zeros) and the decompiler's 8-byte big-endian PIN as the IV mask |
| `pc-km-ascii-iv-u64be` | PIN digits as the 16-byte key, same IV |
| `pc-km-u32be-iv-u32high` | PIN in the first four bytes of the IV mask |
| `pc-km-u32be-iv-ascii` | IV mask is the eight digits on screen |
| `pc-km-halves-iv-halves` | The ad-hoc passphrase swaps the PIN halves |
| `pc-km-u32be-iv-zero` | IV mask left empty |
| `pc-km-u32be-iv-mac` | This PC's MAC, standing in for the VAIO machine id |
| `pc-km-u64be-iv-u64le` | The same integers with the opposite endian |
| `pc-lf-km-u32be-iv-u64be` | First candidate again, with a bare line feed, matching the decompiled request check |

`--reset` starts the list over. That is only useful with a fresh PIN.

#### Optional: a console you can already read

If the PS3 is on custom firmware or HEN and you already have FTP (webMAN or similar), registration can be skipped. `/dev_flash2/etc/xRegistry.sys` is an unencrypted settings file. Remote Play devices live under `/setting/premo/psp01/` through `psp05/`: `id` (16 bytes), `macAddress` (6 bytes), `nickname`, `keyType`, and `key` (the 16-byte shared secret). Back the file up first. A tool such as ManaGunZ or stoker25's xRegistry editor can add a slot whose `key` you choose. Import that same id, MAC, and key with `ps3rp pair import-json`. This is optional. A stock console does not need it, and a bad edit can disturb other settings. This program does not write the file.

## Run

```bash
uv run ps3rp discover          # UDP SRCH, prints nickname, address, MAC
uv run ps3rp ui                # launcher: discover, resolution, bitrate, connect
uv run ps3rp play --host 192.168.1.32
uv run ps3rp wol --mac aa:bb:cc:dd:ee:ff
uv run ps3rp demo              # local mock only, for trying the window
```

The launcher lists consoles, and the option buttons cycle resolution, bitrate, framerate, and platform. Connect saves the choice under `~/.config/ps3-remote-play/config.json`.

While streaming, the bottom bar shows connection phase, the resolution and bitrate the console reported, frames per second, stream delay, video codec, and exec mode (`VSH` is the XMB, `GAME` / `PS1` when the console says so). Delay is how far local receive time has drifted from the 90 kHz packet clock.

`play` and `ui` accept:

| Flag | Meaning |
| --- | --- |
| `--resolution` | `320x240`, `432x240`, `480x272`, `852x480` |
| `--bitrate` | `256000`, `384000`, `512000`, `768000`, `1024000`, `2500000` |
| `--framerate` | `7.5`, `10`, `15`, `30` |
| `--platform` | `PSP` (default), `Phone`, `PC`, `VITA` |
| `--wan` | Send the PSN sign-in id and encrypt the pad stream |
| `--encrypt-pad` | Encrypt pad reports on a LAN session too |
| `--legacy-headers` | Omit the codec/resolution request headers |
| `--pad-hz` | Pad reports per second (default 30, `0` sends only on change) |

The console makes the final choice and reports it on the session response. The control channel then requests `change-bitrate` for 256–1024 kbps, which is the range the older client negotiated. `2500000` is only sent as a session preference (the Vita HD rate). The legacy control channel is left at its 1024 kbps ceiling in that case.

Disconnect with Ctrl+Q or by closing the window. The client sends `session-term` on the control channel and closes the video, audio, and pad sockets.

Wake-on-LAN is a normal magic packet (6 × `0xff` plus the MAC sixteen times) to UDP port 9293. The PS3 honors it only when Remote Play standby is on and at least one device is already registered. Give the console several seconds, then discover again.

### Keyboard

| Key | PS button |
| --- | --- |
| Arrow keys | D-pad |
| W A S D | Left stick |
| J / K / U / I | Cross / Circle / Square / Triangle |
| Q / E | L1 / R1 |
| Z / C | L2 / R2 |
| Tab / Enter | Select / Start |
| Shift+H | PS (home) |
| F1 | Show or hide this list |
| F11 | Fullscreen |
| Ctrl+Q | Disconnect |

### Gamepad

SDL's controller map is used when the device has one, so an Xbox pad and a DualSense/DualShock both come out as Cross = south button, Circle = east, Square = west, Triangle = north, with the triggers as L2/R2. A joystick SDL does not recognize falls back to that same button order by index, plus the hat for the D-pad. Sticks override WASD when they leave center.

## Limits

These are properties of PS3 Remote Play, not of this window.

- **Resolution.** The PSP session is 480×272, 30 fps, and the bitrate steps above, topping out at 1024 kbps. The protocol also lists 320×240, 432×240, and a Vita mode at 852×480 with a 2500 kbps step. There is no 720p or 1080p mode.
- **Codecs.** Older sessions are MPEG-4 (`M4V`) plus ATRAC3 (`AT3`). Newer ones are H.264 (`AVC`, `AVC/MP`, `AVC/CAVLC`) plus AAC (`M4A`). Audio is 48 kHz stereo. The PyAV build used in CI can open all of those decoders. ATRAC3 still depends on that ffmpeg build; if a title sends AT3 and decode fails, video keeps going.
- **Which games.** The XMB works (exec mode `VSH`). PS1 games usually work. A PS3 game works only when its `PARAM.SFO` remote-play flag is set. Many retail games do not set it. There is no official complete list; the [PSDevWiki Remote Play page](https://www.psdevwiki.com/ps3/Remote_Play) has a community table. This client does not patch the console and does not clear that flag.
- **Firmware.** LAN play needs 1.60 or newer. Internet play needs 1.80 or newer plus a PSN sign-in id (`--wan` and `psn_login` in the profile). Remote start / wake needs 2.00 or newer and Remote Play standby. From 2.80 onward an unregistered client is rejected. Vita support arrived in 4.00, VAIO PCs in 3.30. The session shape this client sends is the 0.3 PREMO session used by the later clients.
- **Network.** The PS3 should be on Ethernet if you can. Wi-Fi on older consoles is 2.4 GHz only. The PC opens TCP 9293 for the session, video, audio, control, and pad channels, and sends UDP `SRCH` to 9293 and to 1119 (a second discovery port reported against later firmware). Replies are matched by address. After discovery the TCP connection uses port 9293. Internet play needs the console reachable on TCP/UDP 9293; this client does not punch NAT.
- **Latency.** This is a 2006–2007 streaming design aimed at a PSP. It will not feel like a PS5 Remote Play client. Use a wired console and a 5 GHz or wired PC, and keep the bitrate inside what your Wi-Fi can hold.
- **Pad encryption.** On a LAN the historical client sent pad reports in the clear and encrypted them only for an internet session. That is the default here. `--encrypt-pad` or `--wan` encrypts them with the session key, CBC continuing across reports. If a console ignores your input, try the other setting. Reports are the 128-byte PSP layout, 60 of them per HTTP body, then a short acknowledgement and another body.
- **PC registration.** The body layout is implemented from the decompiled handler and checked against the mock. Whether a console accepts one of the nine PIN candidates is not known. A VAIO machine id is not something this client can copy. Do not buy a PSP solely on the strength of `ps3rp register --guide`.

## What is verified

Verified in CI, against the mock, with synthetic keys (not firmware keys):

- UDP `SRCH` / 156-byte `RESP` (MAC, nickname, NPX id).
- `GET /sce/premo/session`, device-id check, nonce, and `PREMO-Auth` for the stream, for bitrate changes, and for `session-term`.
- AES-128-CBC with the key and IV rules above, IV reset on every media packet, IV carried across pad reports.
- Chunk framing (`6 hex digits`, CRLF, payload) and the 32-byte media header, including which magic bytes are decrypted.
- An MPEG-4 frame encrypted by the mock, decrypted, and decoded to the color that was encoded. AAC packets are received when the encoder is present.
- A Cross press encoded into the PSP report, encrypted, and observed by the mock.
- `session-term` on disconnect.
- ORP `export.orp` / `keys.orp` import, secret files left at mode `0600`, and logs that do not contain the key bytes.
- PC registration: 480-byte prefix, `Client-Type: VITA` text fields, response decrypted with the IV left after the request, the guided list stopping after three `80029820` replies and resuming at the next candidate. The mock accepts only the candidate it was told to accept.
- The launcher and the stream HUD draw under SDL's dummy video driver. `ps3rp demo` connects to the mock and shows a frame.

Not verified, because there is no PS3 on this network:

- Any real console accepting the session, the auth token, or a bitrate change.
- Picture quality, audio sync, and input feel on hardware.
- ATRAC3 against a real AT3 bitstream (the decoder opens; we do not have a captured frame).
- H.264 against a console bitstream (the decoder opens; the mock sends MPEG-4 because that encoder is in the ffmpeg build).
- Wake-on-LAN actually powering a console.
- `POST /sce/premo/regist` against a console. The mock accepts our own plaintext. A PS3 should still be expected to reject it.
- The 80-byte pad acknowledgement. The historical client only checks that 80 bytes came back. The mock sends 80 bytes. A console may send a different 80.
- Discovery on UDP 1119. Port 9293 is what the client that shipped used. 1119 is queried as well because later notes listed it.
- NVIDIA and AMD desktops, Wayland compositors, and Bluetooth gamepads. The demo screenshot in development was SDL's dummy driver, which does not exercise a GPU.

## Config files

All under `~/.config/ps3-remote-play/` (or `$PS3RP_CONFIG_DIR`, or `$XDG_CONFIG_HOME/ps3-remote-play`):

| File | Mode | Contents |
| --- | --- | --- |
| `config.json` | normal | resolution, bitrate, framerate, platform, pad rate |
| `keys.json` | `0600` | static keys, optional registration constants |
| `pairing.json` | `0600` | device id, MACs, shared key, owner, optional PSN id |

## Development

```bash
uv sync --all-groups
uv run pytest
uv run ps3rp self-test
```

GitHub Actions runs those on Ubuntu with Python 3.12. The mock is `ps3rp.mock`. It binds to `127.0.0.1` on an ephemeral port and uses whatever keys the test just generated.

## License and prior art

Copyright (C) 2026 PS3Play-Remote contributors.

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 2 of the License, or (at your option) any later version. See `LICENSE`.

The wire behavior (HTTP paths, the 32-byte media header, which packets are encrypted, the PSP pad map, the control-channel auth tags, and the `ORP` config container) follows public session captures and the GPL-2.0 Open Remote Play client by Dash Hacker / dsokoloski ([shoobyban/open-rp](https://github.com/shoobyban/open-rp)). This tree is a new Python implementation of that protocol, and it is GPL-2.0-or-later so it can sit beside that work. Other sources used for the description, not for code:

- Jim Paris, 2007 session capture, `ps3.jim.sh/remoteplay` and the ps2dev.org thread.
- [PSDevWiki: Remote Play](https://www.psdevwiki.com/ps3/Remote_Play), for codecs, resolutions, bitrates, and firmware dates.
- [PsOldRemotePlay](https://github.com/dsdmsa/PsOldRemotePlay) (MIT), for the 2026 registration status: the session math is published, the 8-byte registration context is not.

Chiaki and chiaki-ng speak the PS4/PS5 protocol. They do not speak PREMO.

No Sony firmware, no `sprx`, no VAIO installer, and no firmware key bytes are in this repository.
