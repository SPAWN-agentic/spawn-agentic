"""A stand-in for llama-server used by tests. Loopback only, no model.

First chat reply asks for a tool; the reply after TOOL RESULTS answers and
cites the first library chunk it was shown.
"""

import json
import re
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


def main(argv):
    host = argv[argv.index("--host") + 1]
    port = int(argv[argv.index("--port") + 1])
    assert host == "127.0.0.1", host

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def _send(self, code, body):
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/health":
                self._send(200, {"status": "ok"})
            else:
                self._send(404, {})

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length))
            last = payload["messages"][-1]["content"]
            if "TOOL RESULTS" not in last:
                content = 'Checking.\n<tool>{"name": "list_findings", "args": {}}</tool>'
            else:
                first = payload["messages"][1]["content"]
                chunk = re.search(r"\[(D\d+-C\d+)\]", first)
                cite = f" [{chunk.group(1)}]" if chunk else ""
                content = (
                    "FACT: findings were read." + cite +
                    "\nNEXT ACTION (for the owner to approve): review finding 1."
                )
            self._send(200, {"choices": [{"message": {"role": "assistant", "content": content}}]})

    HTTPServer((host, port), Handler).serve_forever()


if __name__ == "__main__":
    main(sys.argv)
