"""Threaded session: handshake, decode, pad, and a clean disconnect."""

from __future__ import annotations

import logging
import queue
import threading
import time
from dataclasses import dataclass

from ps3rp.config import Settings
from ps3rp.crypto import StaticKeys
from ps3rp.decode import AudioDecoder, VideoDecoder
from ps3rp.errors import PS3RPError
from ps3rp.pad import Controls
from ps3rp.pairing import Profile
from ps3rp.protocol import MAGIC_SHUTDOWN
from ps3rp.session import (
    LiveSession,
    handshake,
    iter_packets,
    open_pad,
    open_stream,
    pad_sender,
    terminate,
)

log = logging.getLogger("ps3rp")


@dataclass
class Stats:
    phase: str = "idle"
    detail: str = ""
    frames: int = 0
    fps: float = 0.0
    delay_ms: float = 0.0
    audio_packets: int = 0
    video_codec: str = ""
    audio_codec: str = ""
    resolution: str = ""
    bitrate: str = ""
    framerate: str = ""
    exec_mode: str = ""
    nickname: str = ""
    connected: bool = False


class Client:
    def __init__(self, profile: Profile, settings: Settings, keys: StaticKeys) -> None:
        self.profile = profile
        self.settings = settings
        self.keys = keys
        self.stop = threading.Event()
        self.stats = Stats()
        self.error: PS3RPError | None = None
        self.audio: queue.Queue[tuple[bytes, int, int]] = queue.Queue(maxsize=12)
        self._controls = Controls()
        self._lock = threading.Lock()
        self._frame: tuple[bytes, int, int] | None = None
        self._live: LiveSession | None = None
        self._io: list[threading.Thread] = []
        self._term_sent = False

    def set_controls(self, controls: Controls) -> None:
        with self._lock:
            self._controls = controls.clamped()

    def get_controls(self) -> Controls:
        with self._lock:
            return self._controls

    def latest_frame(self) -> tuple[bytes, int, int] | None:
        with self._lock:
            return self._frame

    def request_stop(self) -> None:
        self.stop.set()
        live = self._live
        if live is not None:
            live.close_all()

    def run(self) -> None:
        try:
            self._phase("connecting", "opening session")
            live = handshake(self.profile, self.settings, self.keys)
            self._live = live
            self._phase("streaming", live.info.nickname or self.profile.host)
            with self._lock:
                info = live.info
                self.stats.connected = True
                self.stats.video_codec = info.video_codec
                self.stats.audio_codec = info.audio_codec
                self.stats.resolution = info.resolution
                self.stats.bitrate = info.bitrate
                self.stats.framerate = info.framerate
                self.stats.exec_mode = info.exec_mode
                self.stats.nickname = info.nickname
            self._io = [
                threading.Thread(target=self._video, name="ps3rp-video", daemon=True),
                threading.Thread(target=self._audio, name="ps3rp-audio", daemon=True),
                threading.Thread(target=self._pad, name="ps3rp-pad", daemon=True),
            ]
            for thread in self._io:
                thread.start()
            while not self.stop.is_set():
                self.stop.wait(0.1)
        except PS3RPError as exc:
            self.error = exc
            self._phase("error", str(exc))
            log.warning("session failed: %s", exc)
        finally:
            self._finish()

    def _video(self) -> None:
        live = self._live
        if live is None:
            return
        try:
            decoder = VideoDecoder(live.info.video_codec)
            sock = open_stream(live, True)
        except PS3RPError as exc:
            self.error = exc
            self._phase("error", str(exc))
            self.stop.set()
            return
        first_clock = None
        first_time = None
        ticks: list[float] = []
        try:
            for packet in iter_packets(sock, live.key, live.iv, self.stop):
                if packet.magic[1] == MAGIC_SHUTDOWN:
                    log.info("console closed the video stream")
                    break
                if packet.kind not in {"mpeg4", "h264"}:
                    continue
                now = time.monotonic()
                if first_clock is None or first_time is None:
                    first_clock = packet.clock
                    first_time = now
                delay = (now - first_time - (packet.clock - first_clock) / live.info.clock_hz) * 1000
                for frame in decoder.feed(packet.payload):
                    ticks.append(time.monotonic())
                    cutoff = ticks[-1] - 1.0
                    ticks = [item for item in ticks if item >= cutoff]
                    with self._lock:
                        self._frame = frame
                        self.stats.frames += 1
                        self.stats.fps = float(len(ticks))
                        self.stats.delay_ms = delay
        except PS3RPError as exc:
            self.error = exc
            self._phase("error", str(exc))
            self.stop.set()

    def _audio(self) -> None:
        live = self._live
        if live is None:
            return
        try:
            decoder = AudioDecoder(
                live.info.audio_codec,
                live.info.audio_rate,
                live.info.audio_channels,
                live.info.audio_config or None,
            )
            sock = open_stream(live, False)
        except PS3RPError as exc:
            log.info("audio stream did not start: %s", exc)
            return
        if not decoder.available:
            log.info("this ffmpeg build cannot decode %s", live.info.audio_codec)
        try:
            for packet in iter_packets(sock, live.key, live.iv, self.stop):
                if packet.magic[1] == MAGIC_SHUTDOWN:
                    break
                if packet.kind not in {"aac", "atrac"}:
                    continue
                chunks = decoder.feed(packet.payload) if decoder.available else []
                with self._lock:
                    self.stats.audio_packets += 1
                for chunk in chunks:
                    try:
                        self.audio.put_nowait(chunk)
                    except queue.Full:
                        try:
                            self.audio.get_nowait()
                        except queue.Empty:
                            pass
                        try:
                            self.audio.put_nowait(chunk)
                        except queue.Full:
                            pass
        except PS3RPError as exc:
            log.info("audio stopped: %s", exc)

    def _pad(self) -> None:
        live = self._live
        if live is None:
            return
        try:
            sock = open_pad(live)
            pad_sender(sock, live, self.get_controls, self.stop)
        except PS3RPError as exc:
            log.info("pad channel stopped: %s", exc)
            self.error = self.error or exc

    def _finish(self) -> None:
        self.stop.set()
        live = self._live
        if live is not None and not self._term_sent:
            self._term_sent = True
            try:
                terminate(live)
                log.info("sent session-term")
            except PS3RPError:
                log.info("session-term was not acknowledged")
            live.close_all()
        for thread in self._io:
            thread.join(timeout=1.5)
        if self.stats.phase != "error":
            self._phase("closed", "disconnected")
        with self._lock:
            self.stats.connected = False

    def _phase(self, phase: str, detail: str) -> None:
        with self._lock:
            self.stats.phase = phase
            self.stats.detail = detail
            self.stats.connected = phase == "streaming"
