"""HTTP over local Unix-domain sockets."""

import http.client
import json
import os
import socket
from pathlib import Path
from urllib.parse import urlencode

from .config import MAX_RESPONSE_BYTES, READ_TIMEOUT


class ResponseTooLargeError(ValueError):
    """The HTTP response exceeds the bridge's buffer limit."""

    def __init__(self):
        super().__init__(
            "Ghidra response exceeds the bridge's 8 MiB limit. "
            "Request a smaller page or narrower result. "
            "For writes, check Ghidra's state before retrying."
        )


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: int = READ_TIMEOUT):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)


def socket_dirs() -> list[Path]:
    user = os.getenv("USER") or "unknown"
    paths: list[Path] = []

    def add(path: Path) -> None:
        if path not in paths:
            paths.append(path)

    if value := os.getenv("XDG_RUNTIME_DIR"):
        add(Path(value) / "ghidra-mcp")
    if hasattr(os, "getuid"):
        add(Path("/run/user") / str(os.getuid()) / "ghidra-mcp")
    if value := os.getenv("TMPDIR"):
        add(Path(value) / f"ghidra-mcp-{user}")
    for root in (Path("/var/folders"), Path("/private/var/folders")):
        try:
            for path in root.glob(f"*/*/T/ghidra-mcp-{user}"):
                add(path)
        except OSError:
            pass
    add(Path("/tmp") / f"ghidra-mcp-{user}")
    return paths


def request(
    socket_path: str,
    method: str,
    endpoint: str,
    *,
    query: dict | None = None,
    body: dict | None = None,
    timeout: int = READ_TIMEOUT,
) -> tuple[str, int]:
    path = endpoint if endpoint.startswith("/") else f"/{endpoint}"
    if query:
        path = f"{path}?{urlencode(query)}"
    payload = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    connection = UnixHTTPConnection(socket_path, timeout)
    try:
        connection.request(method, path, body=payload, headers=headers)
        response = connection.getresponse()
        expected_length = response.length
        if expected_length is not None and expected_length > MAX_RESPONSE_BYTES:
            raise ResponseTooLargeError()
        raw = response.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ResponseTooLargeError()
        if expected_length is not None and len(raw) < expected_length:
            raise http.client.IncompleteRead(raw, expected_length - len(raw))
        return raw.decode("utf-8"), response.status
    finally:
        connection.close()
