"""Start a tiny vulnerable-looking lab on 127.0.0.1 so you can try portscope safely.

    python examples/lab.py          # in one terminal
    python -m portscope 127.0.0.1 -p lab    # in another  (or: -p 2121,2222,3306,6379,8080)

Every service is fake: it only sends a realistic greeting, nothing is executed.
"""

import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"


def greeter(greeting: bytes):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.sendall(greeting)
            time.sleep(0.2)
    return Handler


class FakeRedis(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(64)
        if data.upper().startswith(b"PING"):
            self.request.sendall(b"+PONG\r\n")


class FakeWeb(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.41"
    sys_version = "(Ubuntu)"

    def do_GET(self):
        body = b"<html><head><title>Admin Panel - Login</title></head><body>login</body></html>"
        self.send_response(200)
        self.send_header("X-Powered-By", "PHP/7.4.3")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


SERVICES = {
    2121: ("ftp", greeter(b"220 (vsFTPd 3.0.3)\r\n")),
    2222: ("ssh", greeter(b"SSH-2.0-OpenSSH_7.4\r\n")),
    2323: ("telnet", greeter(b"\xff\xfd\x18\xff\xfd\x20Ubuntu 18.04 LTS\r\nlogin: ")),
    3306: ("mysql", greeter(b"\x4a\x00\x00\x00\x0a5.7.33-log\x00\x08\x00\x00\x00")),
    6379: ("redis", FakeRedis),
}


def main():
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    servers = []
    for port, (name, handler) in SERVICES.items():
        servers.append(socketserver.ThreadingTCPServer((HOST, port), handler))
        print(f"  {name:<7} listening on {HOST}:{port}")
    servers.append(ThreadingHTTPServer((HOST, 8080), FakeWeb))
    print(f"  {'http':<7} listening on {HOST}:8080")
    for srv in servers:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    print("\nLab is running. Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        for srv in servers:
            srv.shutdown()


if __name__ == "__main__":
    main()
