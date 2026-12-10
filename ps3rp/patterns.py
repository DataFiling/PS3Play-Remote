"""Generate short test pictures and tones. Used by the mock and self-test."""

from __future__ import annotations

import math
from fractions import Fraction

import numpy as np

from ps3rp.errors import PS3RPError

try:
    import av
except ImportError:  # pragma: no cover
    av = None


def encode_solid(color: tuple[int, int, int], width: int = 480, height: int = 272) -> bytes:
    if av is None:
        raise PS3RPError("PyAV is not installed")
    image = np.empty((height, width, 3), dtype=np.uint8)
    image[:, :] = color
    ctx = av.CodecContext.create("mpeg4", "w")
    ctx.width = width
    ctx.height = height
    ctx.pix_fmt = "yuv420p"
    ctx.time_base = Fraction(1, 30)
    ctx.bit_rate = 1_500_000
    frame = av.VideoFrame.from_ndarray(image, format="rgb24").reformat(format="yuv420p")
    packets = list(ctx.encode(frame))
    packets.extend(ctx.encode(None))
    data = b"".join(bytes(packet) for packet in packets)
    if not data:
        raise PS3RPError("mpeg4 encoder produced no packets")
    return data


def encode_tone(sample_rate: int = 48000, samples: int = 2048) -> tuple[bytes, bytes]:
    """Return (aac_packet, extradata). Raises PS3RPError if AAC encode is unavailable."""
    if av is None:
        raise PS3RPError("PyAV is not installed")
    ctx = av.CodecContext.create("aac", "w")
    ctx.sample_rate = sample_rate
    ctx.layout = "stereo"
    ctx.format = "fltp"
    ctx.time_base = Fraction(1, sample_rate)
    ctx.bit_rate = 128_000
    ctx.open()
    tone = np.zeros((2, samples), dtype=np.float32)
    for index in range(samples):
        tone[0, index] = 0.2 * math.sin(2 * math.pi * 440 * index / sample_rate)
        tone[1, index] = tone[0, index]
    frame = av.AudioFrame.from_ndarray(tone, format="fltp", layout="stereo")
    frame.sample_rate = sample_rate
    try:
        packets = list(ctx.encode(frame))
        packets.extend(ctx.encode(None))
    except av.FFmpegError as exc:
        raise PS3RPError("AAC encoder could not open") from exc
    data = b"".join(bytes(packet) for packet in packets)
    if not data:
        raise PS3RPError("AAC encoder produced no packets")
    extra = bytes(ctx.extradata or b"")
    return data, extra
