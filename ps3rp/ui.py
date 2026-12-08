"""Pygame window: launcher, stream, keyboard, and gamepad."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field

os.environ.setdefault("PYGAME_HIDE_SUPPORT_PROMPT", "1")

import pygame

from ps3rp.config import load_keys, load_settings, save_settings
from ps3rp.crypto import StaticKeys
from ps3rp.discovery import discover
from ps3rp.errors import PS3RPError
from ps3rp.pad import Controls
from ps3rp.pairing import Profile, active_profile, load_profiles, upsert_profile
from ps3rp.player import Client
from ps3rp.protocol import BITRATES, FRAMERATES, PLATFORMS, RESOLUTIONS, DiscoveredConsole

BG = (18, 20, 24)
PANEL = (32, 36, 44)
ACCENT = (78, 161, 232)
TEXT = (230, 232, 235)
MUTED = (150, 156, 166)
OK = (92, 184, 122)
WARN = (214, 164, 72)
DANGER = (210, 96, 96)

KEY_BUTTONS = {
    pygame.K_j: "cross",
    pygame.K_k: "circle",
    pygame.K_u: "square",
    pygame.K_i: "triangle",
    pygame.K_q: "l1",
    pygame.K_e: "r1",
    pygame.K_z: "l2",
    pygame.K_c: "r2",
    pygame.K_TAB: "select",
    pygame.K_RETURN: "start",
    pygame.K_UP: "up",
    pygame.K_DOWN: "down",
    pygame.K_LEFT: "left",
    pygame.K_RIGHT: "right",
}
KEY_STICK = {
    pygame.K_a: (-1.0, 0.0),
    pygame.K_d: (1.0, 0.0),
    pygame.K_w: (0.0, -1.0),
    pygame.K_s: (0.0, 1.0),
}


@dataclass
class AppOptions:
    autoconnect: bool = False
    screenshot: str = ""
    exit_after_frames: int = 0
    discover_host: str = ""
    discover_ports: tuple[int, ...] = (9293, 1119)
    service_port: int | None = None


@dataclass
class Button:
    name: str
    label: str
    rect: pygame.Rect


@dataclass
class LauncherView:
    status: str
    detail: str
    consoles: list[str] = field(default_factory=list)
    selected: int = 0
    resolution: str = "480x272"
    bitrate: str = "512000"
    framerate: str = "30"
    platform: str = "PSP"
    message: str = ""
    buttons: list[Button] = field(default_factory=list)


def _font(size: int) -> pygame.font.Font:
    return pygame.font.Font(None, size)


def _axis_byte(value: float) -> int:
    return max(0, min(255, int(round(128 + value * 127))))


def keyboard_controls(pressed) -> Controls:
    buttons = {name for key, name in KEY_BUTTONS.items() if pressed[key]}
    if pressed[pygame.K_h] and (pressed[pygame.K_LSHIFT] or pressed[pygame.K_RSHIFT]):
        buttons.add("home")
    lx, ly = 0.0, 0.0
    for key, (x, y) in KEY_STICK.items():
        if pressed[key]:
            lx += x
            ly += y
    lx = max(-1.0, min(1.0, lx))
    ly = max(-1.0, min(1.0, ly))
    return Controls(buttons, _axis_byte(lx), _axis_byte(ly), 0x80, 0x80)


def gamepad_controls() -> Controls:
    try:
        mapped = _mapped_gamepad()
    except Exception:
        mapped = None
    if mapped is not None:
        return mapped
    try:
        return _raw_gamepad()
    except Exception:
        return Controls()


def _mapped_gamepad() -> Controls | None:
    """Use SDL's controller map so Xbox and PlayStation pads share one layout."""
    try:
        from pygame._sdl2 import controller as sdlc
    except Exception:
        return None
    if not sdlc.get_init():
        sdlc.init()
    count = sdlc.get_count()
    if count <= 0:
        return None
    buttons: set[str] = set()
    lx = ly = rx = ry = 0x80
    found = False
    cache = getattr(_mapped_gamepad, "cache", {})
    pairs = (
        (pygame.CONTROLLER_BUTTON_A, "cross"),
        (pygame.CONTROLLER_BUTTON_B, "circle"),
        (pygame.CONTROLLER_BUTTON_X, "square"),
        (pygame.CONTROLLER_BUTTON_Y, "triangle"),
        (pygame.CONTROLLER_BUTTON_LEFTSHOULDER, "l1"),
        (pygame.CONTROLLER_BUTTON_RIGHTSHOULDER, "r1"),
        (pygame.CONTROLLER_BUTTON_BACK, "select"),
        (pygame.CONTROLLER_BUTTON_START, "start"),
        (pygame.CONTROLLER_BUTTON_GUIDE, "home"),
        (pygame.CONTROLLER_BUTTON_LEFTSTICK, "l3"),
        (pygame.CONTROLLER_BUTTON_RIGHTSTICK, "r3"),
        (pygame.CONTROLLER_BUTTON_DPAD_UP, "up"),
        (pygame.CONTROLLER_BUTTON_DPAD_DOWN, "down"),
        (pygame.CONTROLLER_BUTTON_DPAD_LEFT, "left"),
        (pygame.CONTROLLER_BUTTON_DPAD_RIGHT, "right"),
    )
    for index in range(count):
        if not sdlc.is_controller(index):
            continue
        pad = cache.get(index)
        if pad is None or not pad.attached():
            pad = sdlc.Controller.from_joystick(pygame.joystick.Joystick(index))
            cache[index] = pad
        found = True
        for code, name in pairs:
            if pad.get_button(code):
                buttons.add(name)
        lx = _axis_byte(pad.get_axis(pygame.CONTROLLER_AXIS_LEFTX))
        ly = _axis_byte(pad.get_axis(pygame.CONTROLLER_AXIS_LEFTY))
        rx = _axis_byte(pad.get_axis(pygame.CONTROLLER_AXIS_RIGHTX))
        ry = _axis_byte(pad.get_axis(pygame.CONTROLLER_AXIS_RIGHTY))
        if pad.get_axis(pygame.CONTROLLER_AXIS_TRIGGERLEFT) > 0.4:
            buttons.add("l2")
        if pad.get_axis(pygame.CONTROLLER_AXIS_TRIGGERRIGHT) > 0.4:
            buttons.add("r2")
    _mapped_gamepad.cache = cache
    if not found:
        return None
    return Controls(buttons, lx, ly, rx, ry)


def _raw_gamepad() -> Controls:
    buttons: set[str] = set()
    lx = ly = rx = ry = 0x80
    if not pygame.joystick.get_init():
        return Controls()
    mapping = (
        (0, "cross"),
        (1, "circle"),
        (2, "square"),
        (3, "triangle"),
        (4, "l1"),
        (5, "r1"),
        (6, "select"),
        (7, "start"),
        (8, "home"),
        (9, "l3"),
        (10, "r3"),
    )
    for index in range(pygame.joystick.get_count()):
        stick = pygame.joystick.Joystick(index)
        if not stick.get_init():
            stick.init()
        for button, name in mapping:
            if button < stick.get_numbuttons() and stick.get_button(button):
                buttons.add(name)
        if stick.get_numhats():
            hat_x, hat_y = stick.get_hat(0)
            if hat_y > 0:
                buttons.add("up")
            elif hat_y < 0:
                buttons.add("down")
            if hat_x < 0:
                buttons.add("left")
            elif hat_x > 0:
                buttons.add("right")
        axes = stick.get_numaxes()

        def axis(number: int, count: int = axes, device=stick) -> float:
            if number < count:
                return float(device.get_axis(number))
            return 0.0

        lx, ly = _axis_byte(axis(0)), _axis_byte(axis(1))
        if axes >= 6:
            rx, ry = _axis_byte(axis(3)), _axis_byte(axis(4))
            if axis(2) > 0.4:
                buttons.add("l2")
            if axis(5) > 0.4:
                buttons.add("r2")
        elif axes >= 4:
            rx, ry = _axis_byte(axis(2)), _axis_byte(axis(3))
    return Controls(buttons, lx, ly, rx, ry)


def merge_controls(keyboard: Controls, pad: Controls) -> Controls:
    def pick(key_axis: int, pad_axis: int) -> int:
        if abs(pad_axis - 128) > 8:
            return pad_axis
        return key_axis

    return Controls(
        set(keyboard.buttons) | set(pad.buttons),
        pick(keyboard.lx, pad.lx),
        pick(keyboard.ly, pad.ly),
        pick(keyboard.rx, pad.rx),
        pick(keyboard.ry, pad.ry),
    )


def draw_launcher(surface: pygame.Surface, view: LauncherView) -> list[Button]:
    surface.fill(BG)
    title = _font(42)
    body = _font(24)
    small = _font(20)
    surface.blit(title.render("PS3 Remote Play", True, TEXT), (36, 28))
    surface.blit(small.render(view.status, True, OK if view.status == "Ready" else WARN), (36, 78))
    surface.blit(body.render(view.detail, True, MUTED), (36, 108))

    panel = pygame.Rect(36, 160, 520, 300)
    pygame.draw.rect(surface, PANEL, panel, border_radius=8)
    surface.blit(small.render("Consoles", True, MUTED), (52, 172))
    if not view.consoles:
        surface.blit(body.render("None yet. Discover, or connect to a saved address.", True, TEXT), (52, 214))
    for index, line in enumerate(view.consoles[:8]):
        y = 210 + index * 28
        color = ACCENT if index == view.selected else TEXT
        surface.blit(body.render(line, True, color), (52, y))

    side = pygame.Rect(580, 160, 340, 300)
    pygame.draw.rect(surface, PANEL, side, border_radius=8)
    surface.blit(small.render("Stream options", True, MUTED), (596, 172))
    rows = [
        ("resolution", view.resolution),
        ("bitrate", view.bitrate),
        ("framerate", view.framerate),
        ("platform", view.platform),
    ]
    buttons: list[Button] = []
    for index, (name, value) in enumerate(rows):
        y = 214 + index * 52
        surface.blit(small.render(name, True, MUTED), (596, y))
        rect = pygame.Rect(596, y + 18, 300, 28)
        pygame.draw.rect(surface, (46, 52, 64), rect, border_radius=4)
        surface.blit(body.render(value, True, TEXT), (606, y + 20))
        buttons.append(Button(name, value, rect))

    labels = [("discover", "Discover"), ("connect", "Connect"), ("quit", "Quit")]
    for index, (name, label) in enumerate(labels):
        rect = pygame.Rect(36 + index * 180, 490, 160, 44)
        pygame.draw.rect(surface, ACCENT if name == "connect" else (46, 52, 64), rect, border_radius=6)
        text = body.render(label, True, (16, 18, 22) if name == "connect" else TEXT)
        surface.blit(text, text.get_rect(center=rect.center))
        buttons.append(Button(name, label, rect))

    message = view.message or "Ctrl+Q leaves a stream. F1 shows controls. Shift+H is the PS button."
    surface.blit(small.render(message[:110], True, WARN if view.message else MUTED), (36, 556))
    view.buttons = buttons
    return buttons


def draw_stream(
    surface: pygame.Surface,
    frame: pygame.Surface | None,
    lines: list[str],
    help_on: bool,
) -> None:
    surface.fill((0, 0, 0))
    if frame is not None:
        fitted = _fit(frame, surface.get_width(), surface.get_height() - 36)
        x = (surface.get_width() - fitted.get_width()) // 2
        y = (surface.get_height() - 36 - fitted.get_height()) // 2
        surface.blit(fitted, (x, y))
    else:
        text = _font(28).render("Waiting for video", True, TEXT)
        surface.blit(text, text.get_rect(center=(surface.get_width() // 2, surface.get_height() // 2)))
    bar = pygame.Rect(0, surface.get_height() - 36, surface.get_width(), 36)
    pygame.draw.rect(surface, PANEL, bar)
    surface.blit(_font(20).render("  ".join(lines), True, TEXT), (12, surface.get_height() - 28))
    if help_on:
        overlay = pygame.Surface((460, 220), pygame.SRCALPHA)
        overlay.fill((16, 18, 22, 220))
        surface.blit(overlay, (16, 16))
        help_lines = [
            "Arrows d-pad, WASD left stick",
            "J cross  K circle  U square  I triangle",
            "Q/E L1/R1   Z/C L2/R2",
            "Tab select  Enter start  Shift+H PS",
            "F11 fullscreen   F1 hide   Ctrl+Q quit",
        ]
        for index, line in enumerate(help_lines):
            surface.blit(_font(22).render(line, True, TEXT), (28, 28 + index * 36))


def _fit(frame: pygame.Surface, width: int, height: int) -> pygame.Surface:
    scale = min(width / frame.get_width(), height / frame.get_height())
    scale = max(1, int(scale))
    if scale == 1:
        return frame
    return pygame.transform.scale(frame, (frame.get_width() * scale, frame.get_height() * scale))


def frame_surface(frame: tuple[bytes, int, int]) -> pygame.Surface:
    data, width, height = frame
    return pygame.image.frombytes(data, (width, height), "RGB")


class App:
    def __init__(self, options: AppOptions | None = None) -> None:
        self.options = options or AppOptions()
        self.settings = load_settings()
        self.keys: StaticKeys = load_keys()
        self.profile: Profile | None = active_profile()
        self.consoles: list[DiscoveredConsole] = []
        self.selected = 0
        self.message = ""
        self.client: Client | None = None
        self.client_thread = None
        self.help_on = False
        self.streaming = False
        self._shot_saved = False

    def _status_text(self) -> tuple[str, str]:
        if not self.keys.session_ready():
            return "Keys missing", "Import keys.orp or fill keys.json. This app does not include them."
        if self.profile is None or not self.profile.ready():
            return "Not paired", "Import a PSP export.orp or a pairing JSON file."
        if self.consoles:
            return "Ready", f"{len(self.consoles)} console(s) on the LAN"
        if self.profile.host:
            return "Ready", f"Saved address {self.profile.host}:{self.profile.port}"
        return "Ready", "Discover the console, or set a host."

    def _view(self) -> LauncherView:
        status, detail = self._status_text()
        lines = [f"{item.nickname}   {item.host}" for item in self.consoles]
        rate = self.settings.framerate
        rate_text = str(int(rate)) if float(rate).is_integer() else str(rate)
        return LauncherView(
            status=status,
            detail=detail,
            consoles=lines,
            selected=self.selected if self.consoles else 0,
            resolution=self.settings.resolution,
            bitrate=f"{int(self.settings.bitrate) // 1000} kbps",
            framerate=rate_text,
            platform=self.settings.platform,
            message=self.message,
        )

    def _cycle(self, name: str) -> None:
        if name == "resolution":
            values = list(RESOLUTIONS)
            index = values.index(self.settings.resolution) if self.settings.resolution in values else 0
            self.settings.resolution = values[(index + 1) % len(values)]
        elif name == "bitrate":
            values = list(BITRATES)
            index = values.index(int(self.settings.bitrate)) if int(self.settings.bitrate) in values else 0
            self.settings.bitrate = values[(index + 1) % len(values)]
        elif name == "framerate":
            values = list(FRAMERATES)
            current = float(self.settings.framerate)
            index = values.index(current) if current in values else 0
            self.settings.framerate = values[(index + 1) % len(values)]
        elif name == "platform":
            values = list(PLATFORMS)
            index = values.index(self.settings.platform) if self.settings.platform in values else 0
            self.settings.platform = values[(index + 1) % len(values)]
        save_settings(self.settings)

    def _discover(self) -> None:
        hosts: list[str] = []
        if self.options.discover_host:
            hosts.append(self.options.discover_host)
        if self.profile and self.profile.host and self.profile.host not in hosts:
            hosts.append(self.profile.host)
        try:
            self.consoles = discover(
                timeout=1.5 if hosts else 2.5,
                ports=self.options.discover_ports,
                hosts=hosts or None,
                service_port=self.options.service_port,
            )
        except OSError as exc:
            self.message = f"Discovery failed: {exc}"
            return
        self.selected = 0
        if not self.consoles:
            self.message = "No PS3 answered SRCH. Check the address, Wi-Fi, and Remote Play."
        else:
            self.message = ""

    def _connect(self) -> None:
        self.keys = load_keys()
        self.profile = active_profile()
        if not self.keys.session_ready():
            self.message = "Static keys are missing. See the README section on keys.json."
            return
        if self.profile is None or not self.profile.ready():
            self.message = "No pairing profile. Import export.orp from a PSP registered to this PS3."
            return
        if self.consoles:
            chosen = self.consoles[min(self.selected, len(self.consoles) - 1)]
            self.profile.host = chosen.host
            self.profile.port = chosen.port or self.profile.port
            self.profile.ps3_nickname = chosen.nickname or self.profile.ps3_nickname
            if not self.profile.ps3_mac:
                self.profile.ps3_mac = chosen.mac
            upsert_profile(self.profile)
        if not self.profile.host:
            self.message = "No address yet. Discover, or pass --host."
            return
        self.settings.platform = self.settings.platform or self.profile.platform
        save_settings(self.settings)
        self.client = Client(self.profile, self.settings, self.keys)
        import threading

        self.client_thread = threading.Thread(target=self.client.run, name="ps3rp-session", daemon=True)
        self.client_thread.start()
        self.streaming = True
        self.help_on = False

    def _stop_client(self) -> None:
        if self.client is not None:
            self.client.request_stop()
        if self.client_thread is not None:
            self.client_thread.join(timeout=4)
        self.client = None
        self.client_thread = None
        self.streaming = False

    def _pump_audio(self) -> None:
        if self.client is None or not pygame.mixer.get_init():
            return
        channel = pygame.mixer.Channel(0)
        while True:
            try:
                pcm, rate, channels = self.client.audio.get_nowait()
            except Exception:
                return
            if pygame.mixer.get_init()[:2] != (rate, channels) and pygame.mixer.get_init()[0] != rate:
                try:
                    pygame.mixer.quit()
                    pygame.mixer.init(rate, -16, channels, 1024)
                except pygame.error:
                    return
            try:
                sound = pygame.mixer.Sound(buffer=pcm)
                if channel.get_queue() is None:
                    channel.queue(sound)
                else:
                    channel.play(sound)
            except pygame.error:
                return

    def run(self) -> int:
        if sys.platform.startswith("linux") and os.environ.get("WAYLAND_DISPLAY"):
            os.environ.setdefault("SDL_VIDEODRIVER", os.environ.get("SDL_VIDEODRIVER", ""))
            if os.environ.get("SDL_VIDEODRIVER") == "":
                os.environ.pop("SDL_VIDEODRIVER", None)
        pygame.init()
        pygame.joystick.init()
        try:
            pygame.mixer.init(48000, -16, 2, 1024)
        except pygame.error:
            pass
        flags = pygame.RESIZABLE
        if self.settings.fullscreen:
            flags |= pygame.FULLSCREEN
        width, height = 960, 600
        screen = pygame.display.set_mode((width, height), flags)
        pygame.display.set_caption("PS3 Remote Play")
        clock = pygame.time.Clock()
        if self.options.discover_host or (self.profile and self.profile.host):
            self._discover()
        if self.options.autoconnect:
            self._connect()
        running = True
        while running:
            for event in pygame.event.get():
                if event.type == pygame.QUIT:
                    running = False
                elif event.type == pygame.KEYDOWN and event.key == pygame.K_q and event.mod & pygame.KMOD_CTRL:
                    running = False
                elif event.type == pygame.KEYDOWN and event.key == pygame.K_F11 and self.streaming:
                    pygame.display.toggle_fullscreen()
                elif event.type == pygame.KEYDOWN and event.key == pygame.K_F1 and self.streaming:
                    self.help_on = not self.help_on
                elif event.type == pygame.KEYDOWN and not self.streaming:
                    if event.key == pygame.K_UP and self.consoles:
                        self.selected = (self.selected - 1) % len(self.consoles)
                    elif event.key == pygame.K_DOWN and self.consoles:
                        self.selected = (self.selected + 1) % len(self.consoles)
                    elif event.key == pygame.K_d:
                        self._discover()
                    elif event.key == pygame.K_RETURN:
                        self._connect()
                elif event.type == pygame.MOUSEBUTTONDOWN and event.button == 1 and not self.streaming:
                    view = self._view()
                    draw_launcher(screen, view)
                    for button in view.buttons:
                        if button.rect.collidepoint(event.pos):
                            if button.name in {"resolution", "bitrate", "framerate", "platform"}:
                                self._cycle(button.name)
                            elif button.name == "discover":
                                self._discover()
                            elif button.name == "connect":
                                self._connect()
                            elif button.name == "quit":
                                running = False
            if self.streaming and self.client is not None:
                self.client.set_controls(merge_controls(keyboard_controls(pygame.key.get_pressed()), gamepad_controls()))
                self._pump_audio()
                frame = self.client.latest_frame()
                picture = frame_surface(frame) if frame else None
                stats = self.client.stats
                delay = f"{stats.delay_ms:.0f} ms delay" if stats.frames else "delay --"
                bitrate = stats.bitrate or str(self.settings.bitrate)
                try:
                    bitrate = f"{int(bitrate) // 1000} kbps"
                except ValueError:
                    pass
                lines = [
                    stats.phase,
                    stats.resolution or self.settings.resolution,
                    bitrate,
                    f"{stats.fps:.0f} fps",
                    delay,
                    stats.video_codec,
                    stats.exec_mode,
                    "F1 help",
                ]
                lines = [" · ".join(part for part in lines if part)]
                draw_stream(screen, picture, lines, self.help_on)
                if frame and self.options.screenshot and not self._shot_saved:
                    pygame.image.save(screen, self.options.screenshot)
                    self._shot_saved = True
                if self.options.exit_after_frames and stats.frames >= self.options.exit_after_frames:
                    running = False
                if stats.phase == "error":
                    self.message = stats.detail
                    self._stop_client()
            else:
                draw_launcher(screen, self._view())
            pygame.display.flip()
            clock.tick(60)
        self._stop_client()
        pygame.quit()
        return 0


def run_app(options: AppOptions | None = None) -> int:
    try:
        return App(options).run()
    except PS3RPError as exc:
        print(exc, file=sys.stderr)
        return 1
    except pygame.error as exc:
        print(f"Could not open a window ({exc}).", file=sys.stderr)
        print("On Fedora Wayland try SDL_VIDEODRIVER=wayland, or SDL_VIDEODRIVER=x11.", file=sys.stderr)
        return 1
