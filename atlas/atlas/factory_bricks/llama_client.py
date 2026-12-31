"""Local llama-server client brick: ask the local model on this computer, never the internet.

Source idea: single-agent template llm() tweak point ("plug llama.cpp / local model here").
Provides: llm. Requires: nothing.
Only 127.0.0.1 / localhost addresses are allowed. If the server is not running, a clear
offline message is returned so the rest of the app still works.
"""
import json
from urllib import request
from urllib.parse import urlparse

DEFAULT_URL = "http://127.0.0.1:8080"


class LocalModel:
    def __init__(self, url=DEFAULT_URL, timeout=60):
        host = urlparse(url).hostname
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("only a local model on this computer is allowed")
        self.url = url.rstrip("/")
        self.timeout = timeout

    def ask(self, prompt, max_tokens=128):
        body = json.dumps({"prompt": str(prompt), "n_predict": int(max_tokens), "temperature": 0.2}).encode("utf-8")
        req = request.Request(self.url + "/completion", data=body, headers={"Content-Type": "application/json"})
        try:
            with request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            return {"ok": True, "text": str(data.get("content", "")), "offline_fallback": False}
        except Exception as exc:
            return {"ok": False, "text": "The local model is not reachable (" + type(exc).__name__ + ").",
                    "offline_fallback": True}


def ask_local(prompt, url=DEFAULT_URL):
    return LocalModel(url).ask(prompt)
