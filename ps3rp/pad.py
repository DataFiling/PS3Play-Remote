"""PSP-layout pad reports used by PS3 Remote Play.

A report is 128 bytes. Buttons are level bits. Sticks are big-endian
16-bit values centered at 0x80. The event id and timestamp sit at fixed
offsets and are big-endian.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

PAD_LEN = 128

# (byte offset, mask) from the PSP report map.
BUTTONS: dict[str, tuple[int, int]] = {
    "home": (0x01, 0x01),
    "select": (0x05, 0x01),
    "l3": (0x05, 0x02),
    "r3": (0x05, 0x04),
    "start": (0x05, 0x08),
    "up": (0x05, 0x10),
    "right": (0x05, 0x20),
    "down": (0x05, 0x40),
    "left": (0x05, 0x80),
    "r2": (0x07, 0x01),
    "l2": (0x07, 0x02),
    "l1": (0x07, 0x04),
    "r1": (0x07, 0x08),
    "triangle": (0x07, 0x10),
    "circle": (0x07, 0x20),
    "cross": (0x07, 0x40),
    "square": (0x07, 0x80),
}

AXES = {"rx": 0x08, "ry": 0x0A, "lx": 0x0C, "ly": 0x0E}
TIMESTAMP_AT = 0x40
EVENT_AT = 0x48


def neutral_report() -> bytearray:
    buf = bytearray(PAD_LEN)
    buf[3] = 0x74
    for offset in AXES.values():
        buf[offset : offset + 2] = struct.pack(">H", 0x80)
    buf[40:48] = bytes((0x02, 0x00, 0x02, 0x00, 0x02, 0x00, 0x02, 0x00))
    buf[80] = 0x00
    buf[81] = 0x01
    return buf


@dataclass
class Controls:
    buttons: set[str] = field(default_factory=set)
    lx: int = 0x80
    ly: int = 0x80
    rx: int = 0x80
    ry: int = 0x80

    def clamped(self) -> Controls:
        def axis(value: int) -> int:
            return max(0, min(255, int(value)))

        return Controls(
            buttons={name for name in self.buttons if name in BUTTONS},
            lx=axis(self.lx),
            ly=axis(self.ly),
            rx=axis(self.rx),
            ry=axis(self.ry),
        )


def build_report(controls: Controls, event_id: int, timestamp: int) -> bytes:
    report = neutral_report()
    current = controls.clamped()
    for name in current.buttons:
        offset, mask = BUTTONS[name]
        report[offset] |= mask
    for name, offset in AXES.items():
        report[offset : offset + 2] = struct.pack(">H", getattr(current, name))
    if event_id:
        report[TIMESTAMP_AT : TIMESTAMP_AT + 4] = struct.pack(">I", timestamp & 0xFFFFFFFF)
        report[EVENT_AT : EVENT_AT + 4] = struct.pack(">I", event_id & 0xFFFFFFFF)
    return bytes(report)


def pressed(report: bytes, name: str) -> bool:
    offset, mask = BUTTONS[name]
    return bool(report[offset] & mask)


def axis_value(report: bytes, name: str) -> int:
    offset = AXES[name]
    return struct.unpack_from(">H", report, offset)[0]


def event_fields(report: bytes) -> tuple[int, int]:
    timestamp = struct.unpack_from(">I", report, TIMESTAMP_AT)[0]
    event_id = struct.unpack_from(">I", report, EVENT_AT)[0]
    return event_id, timestamp
