"""
Code Cleaner v2.0 tests - ML Innovations Research Lab (Michael L. McKnight); co-author Korg (Grok Bot).
Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer


class MockAI:
    """A local OpenAI-compatible /v1/chat/completions server that returns a fixed answer and records
    every request (used by the Python and Rust --ai-review end-to-end tests)."""

    def __init__(self, answer: str, status: int = 200):
        self.answer = answer
        self.status = status
        self.requests = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):   # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(n).decode("utf-8")
                owner.requests.append({"path": self.path, "auth": self.headers.get("Authorization"),
                                       "body": json.loads(body)})
                if owner.status != 200:
                    self.send_response(owner.status)
                    self.end_headers()
                    return
                data = json.dumps({"id": "mock", "object": "chat.completion",
                                   "choices": [{"index": 0, "message": {"role": "assistant", "content": owner.answer},
                                                "finish_reason": "stop"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d/v1" % self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.server.shutdown()
        self.server.server_close()
