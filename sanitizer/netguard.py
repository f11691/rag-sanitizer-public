"""Block all outgoing network connections inside this process.

Defence in depth next to running the container with `--network none`: even if a library
tried to call a cloud service (MarkItDown's optional LLM/Document-Intelligence features,
a remote recognizer), the connection fails instead of sending data.
"""
from __future__ import annotations

import socket


class NetworkBlocked(RuntimeError):
    pass


def _refuse(*_args, **_kwargs):
    raise NetworkBlocked("network access is disabled in the sanitizer")


def block_network() -> None:
    socket.socket.connect = _refuse            # type: ignore[assignment]
    socket.socket.connect_ex = _refuse         # type: ignore[assignment]
    socket.create_connection = _refuse         # type: ignore[assignment]
    socket.getaddrinfo = _refuse               # type: ignore[assignment]
