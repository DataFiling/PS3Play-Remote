import pygame

from ps3rp.ui import LauncherView, draw_launcher, draw_stream


def test_launcher_draws_actions():
    pygame.init()
    surface = pygame.Surface((960, 600))
    view = LauncherView(
        status="Ready",
        detail="Saved address",
        consoles=["Mock PS3   127.0.0.1"],
        selected=0,
        resolution="480x272",
        bitrate="512000",
        framerate="30",
        platform="PSP",
    )
    buttons = draw_launcher(surface, view)
    names = {button.name for button in buttons}
    assert {"discover", "connect", "quit", "resolution", "bitrate"} <= names
    connect = next(button for button in buttons if button.name == "connect")
    sample = (connect.rect.left + 12, connect.rect.top + 12)
    assert surface.get_at(sample)[:3] == (78, 161, 232)
    pygame.image.save(surface, "/tmp/ps3rp-launcher.png")
    pygame.quit()


def test_stream_hud_draws_stats():
    pygame.init()
    surface = pygame.Surface((960, 600))
    frame = pygame.Surface((480, 272))
    frame.fill((220, 30, 30))
    draw_stream(surface, frame, ["streaming", "480x272", "512000", "30 fps", "40 ms delay", "M4V", "VSH"], True)
    # The status bar sits on the bottom edge and is not the video color.
    assert surface.get_at((20, 590))[:3] != (220, 30, 30)
    assert surface.get_at((480, 200))[:3] == (220, 30, 30)
    pygame.image.save(surface, "/tmp/ps3rp-stream.png")
    pygame.quit()
