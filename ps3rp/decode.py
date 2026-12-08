"""Decode PREMO video and audio with PyAV.

ATRAC3 (AT3) needs a 14-byte decoder config that the historical client
always installed. AAC (M4A) prefers a config blob from PREMO-Audio-Config
when the console sends one. Codecs that this ffmpeg build lacks are
reported instead of raising during import.
"""

from __future__ import annotations

import struct

from ps3rp.errors import PS3RPError
from ps3rp.protocol import AUDIO_FFMPEG, VIDEO_FFMPEG

try:
    import av
except ImportError:  # pragma: no cover
    av = None


ATRAC_EXTRADATA = struct.pack("<HHHHHHH", 1, 1024, 0, 1, 1, 1, 0)


class VideoDecoder:
    def __init__(self, premo_codec: str) -> None:
        if av is None:
            raise PS3RPError("PyAV is not installed")
        name = VIDEO_FFMPEG.get(premo_codec.upper())
        if name is None:
            raise PS3RPError(f"no video decoder mapping for {premo_codec}")
        self.premo_codec = premo_codec
        self.ffmpeg_name = name
        try:
            self.ctx = av.CodecContext.create(name, "r")
        except av.FFmpegError as exc:
            raise PS3RPError(f"ffmpeg has no {name} decoder") from exc

    def feed(self, payload: bytes) -> list[tuple[bytes, int, int]]:
        if not payload:
            return []
        frames = []
        try:
            decoded = self.ctx.decode(av.Packet(payload))
        except av.FFmpegError:
            return []
        for frame in decoded:
            array = frame.to_ndarray(format="rgb24")
            frames.append((array.tobytes(), int(array.shape[1]), int(array.shape[0])))
        return frames


class AudioDecoder:
    def __init__(
        self,
        premo_codec: str,
        sample_rate: int = 48000,
        channels: int = 2,
        config: bytes | None = None,
    ) -> None:
        self.available = False
        self.sample_rate = sample_rate
        self.channels = channels
        self.ctx = None
        if av is None:
            return
        name = AUDIO_FFMPEG.get(premo_codec.upper())
        if name is None:
            return
        self.ffmpeg_name = name
        try:
            ctx = av.CodecContext.create(name, "r")
        except av.FFmpegError:
            return
        ctx.sample_rate = sample_rate
        try:
            ctx.layout = "stereo" if channels == 2 else "mono"
        except Exception:
            pass
        if config:
            ctx.extradata = config
        elif name == "atrac3":
            ctx.extradata = ATRAC_EXTRADATA
        self.ctx = ctx
        self.resampler = av.AudioResampler(format="s16", layout="stereo", rate=sample_rate)
        self.available = True

    def feed(self, payload: bytes) -> list[tuple[bytes, int, int]]:
        if not self.available or not payload or self.ctx is None:
            return []
        try:
            decoded = self.ctx.decode(av.Packet(payload))
        except av.FFmpegError:
            return []
        output = []
        for frame in decoded:
            converted = self.resampler.resample(frame)
            if converted is None:
                continue
            if not isinstance(converted, list):
                converted = [converted]
            for item in converted:
                array = item.to_ndarray()
                pcm = np_pcm(array)
                channels = 2 if getattr(item.layout, "name", "") == "stereo" else 1
                output.append((pcm, int(item.sample_rate or self.sample_rate), channels))
        return output


def np_pcm(array) -> bytes:
    if array.ndim == 2 and array.shape[0] == 1:
        return array.astype("<i2", copy=False).tobytes()
    if array.ndim == 2:
        return array.T.astype("<i2", copy=False).tobytes()
    return array.astype("<i2", copy=False).tobytes()


def codec_support() -> dict[str, bool]:
    if av is None:
        return {}
    found = {}
    for label, name in {**VIDEO_FFMPEG, **AUDIO_FFMPEG}.items():
        try:
            av.CodecContext.create(name, "r")
            found[label] = True
        except Exception:
            found[label] = False
    return found
