"""Serve the browser test on loopback. Drop one socket, then echo two frames."""
import base64
import hashlib
import http.server
import os
from pathlib import Path
import subprocess
import tempfile
import threading

page = b"""<!doctype html><meta charset="utf-8">
<script>
function reportResult(code) { fetch('/result/' + code); }
window.onerror = () => reportResult(1);
window.onunhandledrejection = () => reportResult(1);
</script>
<script src="/test.js"></script>"""
finished = threading.Event()


class Handler(http.server.BaseHTTPRequestHandler):
    def reply(self, body, mime, status=200):
        self.send_response(status)
        self.send_header("A-Test", "Content-Type: ignored")
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self.reply(page, "text/html")
        elif self.path in ("/test.js", "/test.wasm"):
            mime = "text/javascript" if self.path.endswith(".js") else "application/wasm"
            self.reply(Path(self.path[1:]).read_bytes(), mime)
        elif self.path == "/ws":
            self.websocket()
        elif self.path.startswith("/result/"):
            self.server.ok = self.path == "/result/0"
            self.reply(b"", "text/plain")
            finished.set()
        elif self.path != "/cancel":
            self.send_error(404)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/echo":
            return self.reply(body, "application/octet-stream")
        mime = "application/grpc-web+proto"
        if self.headers.get("Content-Type") != mime or body != b"\0\0\0\0\x03a\0b":
            return self.send_error(400)
        if self.path == "/service/Invalid":
            return self.reply(body[:-1], mime)
        error = self.path == "/service/Missing"
        trailers = b"grpc-status: " + (b"5" if error else b"0")
        frame = b"\x80" + len(trailers).to_bytes(4, "big") + trailers
        self.reply((b"" if error else body * 2) + frame, mime)

    def websocket(self):
        key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        accept = base64.b64encode(hashlib.sha1(key.encode()).digest())
        self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                         b"Upgrade: websocket\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
        self.server.connections += 1
        self.connection.settimeout(4)
        for opcode, payload in [(0x81, b"hello"), (0x82, b"a\0b")]:
            if self.rfile.read(2) != bytes([opcode, 0x80 | len(payload)]):
                return
            mask = self.rfile.read(4)
            data = self.rfile.read(len(payload))
            if len(mask) != 4 or bytes(c ^ mask[i % 4] for i, c in enumerate(data)) != payload:
                return
            if self.server.connections == 1:
                return
            self.wfile.write(bytes([opcode, len(data)]) + payload)


with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
    server.connections = 0
    server.ok = False
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory(dir=".") as profile:
        browser = subprocess.Popen([os.environ.get("FIREFOX", "firefox"), "--headless",
                                    "--no-remote", "--profile", str(Path(profile).resolve()),
                                    f"http://127.0.0.1:{server.server_port}/"])
        try:
            if not finished.wait(20) or not server.ok or server.connections != 2:
                raise SystemExit("Browser test failed")
        finally:
            browser.terminate()
            try:
                browser.wait(timeout=5)
            except subprocess.TimeoutExpired:
                browser.kill()
                browser.wait()
    server.shutdown()
    print("Browser test passed")
