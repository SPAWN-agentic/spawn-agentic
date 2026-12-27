"""Loopback-only HTTP for the llama-server API. Standard library only.

Every URL is built here and checked to be loopback before a request is sent.
The opener has an empty ProxyHandler so a system proxy cannot reroute traffic.
"""

from __future__ import annotations

import ipaddress
import json
import socket

from wraith.errors import WraithError

LOOPBACK = "127.0.0.1"


def assert_loopback(host: str) -> str:
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise WraithError(f"AI host {host!r} must be a loopback IP address") from exc
    if not address.is_loopback:
        raise WraithError(f"AI host {host} is not loopback. Refused.")
    return str(address)


def loopback_url(host: str, port: int, path: str) -> str:
    host = assert_loopback(host)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise WraithError("AI port must be between 1 and 65535")
    if not path.startswith("/") or "//" in path or "@" in path:
        raise WraithError("AI API path is not allowed")
    return f"http://{host}:{port}{path}"


def free_port(host: str = LOOPBACK) -> int:
    host = assert_loopback(host)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _check_url(url: str) -> None:
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    if parts.scheme != "http" or parts.username or parts.password:
        raise WraithError("AI requests use plain http to loopback only")
    assert_loopback(parts.hostname or "")


class UrllibTransport:
    """The only network client in wraith.ai. Loopback, no proxy, short timeouts."""

    def __init__(self) -> None:
        self._opener = None

    def _open(self):
        if self._opener is None:
            import urllib.request

            self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        return self._opener

    def get(self, url: str, timeout: float) -> tuple[int, bytes]:
        import urllib.error

        _check_url(url)
        try:
            with self._open().open(url, timeout=timeout) as response:
                return int(response.status), response.read()
        except urllib.error.HTTPError as exc:
            return int(exc.code), b""
        except (urllib.error.URLError, OSError):
            return 0, b""

    def post_json(self, url: str, payload: dict, timeout: float) -> tuple[int, dict]:
        import urllib.error
        import urllib.request

        _check_url(url)
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            url, data=body, method="POST", headers={"Content-Type": "application/json"}
        )
        try:
            with self._open().open(request, timeout=timeout) as response:
                status = int(response.status)
                raw = response.read()
        except urllib.error.HTTPError as exc:
            return int(exc.code), {}
        except (urllib.error.URLError, OSError) as exc:
            raise WraithError("the local AI server did not answer") from exc
        try:
            return status, json.loads(raw.decode("utf-8"))
        except ValueError as exc:
            raise WraithError("AI server returned invalid JSON") from exc

    def post_stream(self, url: str, payload: dict, timeout: float):
        """POST with stream=true and yield each server-sent JSON event.

        timeout is the socket timeout per read. llama-server sends nothing while
        it processes the prompt, so it must cover time-to-first-token.
        """
        import socket
        import urllib.error
        import urllib.request

        _check_url(url)
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            url, data=body, method="POST", headers={"Content-Type": "application/json"}
        )
        try:
            response = self._open().open(request, timeout=timeout)
        except urllib.error.HTTPError as exc:
            raise WraithError(f"the local AI server answered HTTP {exc.code}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise WraithError("the local AI server did not answer") from exc
        try:
            kind = (response.headers.get("Content-Type") or "").lower()
            if "text/event-stream" not in kind:
                # A server that ignored stream=true: one JSON reply, same shape out.
                try:
                    data = json.loads(response.read().decode("utf-8"))
                    content = data["choices"][0]["message"]["content"] or ""
                except (ValueError, KeyError, IndexError, TypeError) as exc:
                    raise WraithError("the local AI server returned an unexpected reply") from exc
                event = {"choices": [{"delta": {"content": content}}]}
                if isinstance(data.get("timings"), dict):
                    event["timings"] = data["timings"]
                yield event
                return
            for raw in response:
                line = raw.decode("utf-8", "replace").strip()
                if not line.startswith("data:"):
                    continue
                data = line[5:].strip()
                if data == "[DONE]":
                    break
                try:
                    event = json.loads(data)
                except ValueError:
                    continue
                if isinstance(event, dict):
                    yield event
        except (socket.timeout, TimeoutError) as exc:
            raise WraithError("the local AI server stopped answering (timeout)") from exc
        except OSError as exc:
            raise WraithError("the local AI server connection failed") from exc
        finally:
            response.close()
