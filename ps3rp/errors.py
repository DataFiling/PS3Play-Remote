"""Errors a person can act on. Messages never include key material."""


class PS3RPError(Exception):
    """Expected failure: missing config, a refused session, a bad import."""
