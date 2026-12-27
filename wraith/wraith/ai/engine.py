"""llama.cpp llama-server adapter: lazy start, idle stop, loopback only.

The server is a child process of WRAITH. It is started on the first request
that actually requires the model, after the model hash is verified, and
stopped by stop() or stop_if_idle(). It listens on 127.0.0.1 only. The binary
must be a CPU build that does not need AVX (the target CPU has SSE4.2 only).
"""

from __future__ import annotations

import os
import subprocess
import threading
import time
from pathlib import Path

from wraith.ai.guard import LoopDetector
from wraith.ai.net import LOOPBACK, UrllibTransport, free_port, loopback_url
from wraith.ai.settings import AISettings, ai_dir, model_path, server_path
from wraith.ai.verify import sha256_file, verify_model
from wraith.errors import WraithError

IDLE = "idle"
LOADING = "loading"
READY = "ready"
ERROR = "error"

_CREATE_NO_WINDOW = 0x08000000


def build_command(server: Path, model: Path, *, port: int, ctx: int, threads: int, mmap: bool) -> list[str]:
    command = [
        str(server),
        "-m",
        str(model),
        "--host",
        LOOPBACK,
        "--port",
        str(int(port)),
        "-c",
        str(int(ctx)),
        "-t",
        str(int(threads)),
        "-np",
        "1",
    ]
    if not mmap:
        command.append("--no-mmap")
    return command


class LlamaEngine:
    """One model server at a time. Thread-safe. All I/O is injectable for tests."""

    def __init__(
        self,
        home: Path,
        settings: AISettings,
        *,
        spawn=None,
        transport=None,
        clock=time.monotonic,
        sleep=time.sleep,
        verifier=verify_model,
        on_state=None,
    ) -> None:
        self.home = home
        self.settings = settings
        self._spawn = spawn or _spawn
        self.transport = transport or UrllibTransport()
        self._clock = clock
        self._sleep = sleep
        self._verify = verifier
        self._on_state = on_state
        self._lock = threading.RLock()
        self.process = None
        self.port = 0
        self.profile_name = ""
        self.last_used = 0.0
        self.state = IDLE
        self.detail = ""
        self.last_timings: dict | None = None
        self.truncated = ""

    def _set(self, state: str, detail: str = "") -> None:
        self.state = state
        self.detail = detail
        if self._on_state is not None:
            try:
                self._on_state(state, detail)
            except Exception:
                pass

    def running(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def ensure_started(self, profile_name: str | None = None) -> None:
        with self._lock:
            if not self.settings.enabled:
                raise WraithError("the AI is turned off in config (ai.enabled is false)")
            profile = self.settings.profile(profile_name)
            if self.running() and self.profile_name == profile.name:
                return
            if self.running():
                self.stop(reason="model switch")
            server = server_path(self.home, self.settings)
            if not server.is_file():
                raise WraithError(
                    f"llama-server not found at {server}. Put a no-AVX CPU build of "
                    "llama.cpp there, or set ai.server in config."
                )
            if self.settings.server_sha256:
                actual = sha256_file(server)
                if actual != self.settings.server_sha256:
                    self._set(ERROR, "llama-server hash mismatch")
                    raise WraithError(
                        f"llama-server hash mismatch: expected {self.settings.server_sha256[:16]}..., "
                        f"got {actual[:16]}... The server was NOT started."
                    )
            model = model_path(self.home, profile)
            self._set(LOADING, f"verifying {model.name}")
            try:
                self._verify(model, profile.sha256, ai_dir(self.home))
            except WraithError as exc:
                self._set(ERROR, str(exc))
                raise
            port = self.settings.port or free_port(LOOPBACK)
            command = build_command(
                server, model, port=port, ctx=profile.ctx, threads=self.settings.threads_for(profile), mmap=profile.mmap
            )
            self._set(LOADING, f"loading {profile.name}")
            log_file = ai_dir(self.home) / "llama-server.log"
            try:
                self.process = self._spawn(command, log_file)
            except OSError as exc:
                self._set(ERROR, "llama-server could not start")
                raise WraithError(f"llama-server could not start: {exc}") from exc
            self.port = port
            self.profile_name = profile.name
            deadline = self._clock() + self.settings.startup_seconds
            health = loopback_url(LOOPBACK, port, "/health")
            while True:
                if self.process.poll() is not None:
                    self.process = None
                    self._set(ERROR, "llama-server exited during startup")
                    raise WraithError(
                        f"llama-server exited during startup. See {log_file}. "
                        "If it crashed at once, the build may need AVX; use a no-AVX build."
                    )
                status, _body = self.transport.get(health, timeout=2.0)
                if status == 200:
                    break
                if self._clock() >= deadline:
                    self.stop(reason="startup timeout")
                    self._set(ERROR, "llama-server did not become ready")
                    raise WraithError("llama-server did not become ready in time")
                self._sleep(0.5)
            self.last_used = self._clock()
            self._set(READY, profile.name)

    def stop(self, *, reason: str = "stop") -> bool:
        with self._lock:
            process = self.process
            self.process = None
            self.port = 0
            if process is None:
                self._set(IDLE, reason)
                return False
            try:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
            except OSError:
                pass
            self._set(IDLE, reason)
            return True

    def idle_for(self) -> float:
        if not self.running():
            return 0.0
        return max(0.0, self._clock() - self.last_used)

    def stop_if_idle(self) -> bool:
        with self._lock:
            if self.running() and self.idle_for() >= self.settings.idle_seconds:
                return self.stop(reason="idle")
            return False

    def payload(self, messages: list[dict], max_tokens: int | None = None, *, grammar: str | None = None) -> dict:
        settings = self.settings
        body = {
            "messages": messages,
            "max_tokens": int(max_tokens or settings.max_tokens),
            "temperature": settings.temperature,
            "repeat_penalty": settings.repeat_penalty,
            "top_p": settings.top_p,
            "top_k": settings.top_k,
            "stop": list(settings.stop),
            "stream": bool(settings.stream),
            "cache_prompt": True,
        }
        if grammar:
            body["grammar"] = grammar
        return body

    def chat(
        self,
        messages: list[dict],
        *,
        max_tokens: int | None = None,
        on_token=None,
        grammar: str | None = None,
    ) -> str:
        """One completion. Streams when ai.stream is true and the transport can.

        When grammar (GBNF) is provided, it is included in the request body;
        if a non-streaming server replies HTTP 400 rejecting grammar, retries once
        without the grammar field so callers still validate the response fail-closed.
        """
        with self._lock:
            self.ensure_started()
            url = loopback_url(LOOPBACK, self.port, "/v1/chat/completions")
            payload = self.payload(messages, max_tokens, grammar=grammar)
            timeout = float(self.settings.request_timeout_seconds)
            self.last_timings = None
            self.truncated = ""
            self.last_used = self._clock()
            try:
                if payload["stream"] and hasattr(self.transport, "post_stream"):
                    return self._chat_stream(url, payload, timeout, on_token)
                payload["stream"] = False
                status, data = self.transport.post_json(url, payload, timeout=timeout)
                if status == 400 and "grammar" in payload:
                    fallback = dict(payload)
                    fallback.pop("grammar", None)
                    status, data = self.transport.post_json(url, fallback, timeout=timeout)
            finally:
                self.last_used = self._clock()
            if status != 200:
                raise WraithError(f"the local AI server answered HTTP {status}")
            try:
                if isinstance(data.get("timings"), dict):
                    self.last_timings = data["timings"]
                return str(data["choices"][0]["message"]["content"] or "")
            except (KeyError, IndexError, TypeError, AttributeError) as exc:
                raise WraithError("the local AI server returned an unexpected reply") from exc

    def _chat_stream(self, url: str, payload: dict, timeout: float, on_token) -> str:
        deadline = self._clock() + timeout
        parts: list[str] = []
        loops = LoopDetector()
        events = self.transport.post_stream(url, payload, timeout=timeout)
        try:
            for event in events:
                self.last_used = self._clock()
                if isinstance(event.get("timings"), dict):
                    self.last_timings = event["timings"]
                try:
                    delta = event["choices"][0].get("delta", {}).get("content") or ""
                except (KeyError, IndexError, TypeError, AttributeError):
                    delta = ""
                if delta:
                    parts.append(delta)
                    if on_token is not None:
                        try:
                            on_token(delta)
                        except Exception:
                            pass
                    if loops.feed(delta):
                        self.truncated = "loop"
                        break
                if self._clock() >= deadline:
                    self.truncated = "timeout"
                    break
        finally:
            close = getattr(events, "close", None)
            if close is not None:
                close()
        text = "".join(parts)
        if not text and self.truncated == "timeout":
            raise WraithError(
                f"the local AI did not answer within {timeout:.0f} s (ai.request_timeout_seconds)"
            )
        return text


def _spawn(command: list[str], log_file: Path):
    log_file.parent.mkdir(parents=True, exist_ok=True)
    handle = open(log_file, "ab")
    kwargs = {
        "stdin": subprocess.DEVNULL,
        "stdout": handle,
        "stderr": subprocess.STDOUT,
        "cwd": str(Path(command[0]).parent),
    }
    if os.name == "nt":
        kwargs["creationflags"] = _CREATE_NO_WINDOW
    try:
        return subprocess.Popen(command, **kwargs)
    finally:
        handle.close()
