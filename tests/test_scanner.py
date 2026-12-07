import json
import socket
import socketserver
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from portscope import report
from portscope.scanner import Scanner, analyze_banner, discover
from portscope.targets import Target


class _BannerHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"SSH-2.0-OpenSSH_9.6 portscope-test\r\n")


class _HttpHandler(BaseHTTPRequestHandler):
    server_version = "TestServer/1.2"

    def do_GET(self):
        body = b"<html><head><title>Hello Lab</title></head></html>"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _start(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ScannerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        socketserver.ThreadingTCPServer.allow_reuse_address = True
        cls.ssh = _start(socketserver.ThreadingTCPServer(("127.0.0.1", 0), _BannerHandler))
        cls.http = _start(ThreadingHTTPServer(("127.0.0.1", 0), _HttpHandler))
        cls.ssh_port = cls.ssh.server_address[1]
        cls.http_port = cls.http.server_address[1]
        cls.closed_port = _free_port()

    @classmethod
    def tearDownClass(cls):
        for srv in (cls.ssh, cls.http):
            srv.shutdown()
            srv.server_close()

    def scan(self):
        ports = [self.ssh_port, self.http_port, self.closed_port]
        return Scanner(ports, timeout=3.0, workers=10).scan([Target("127.0.0.1", "localhost")])

    def test_detects_open_and_closed(self):
        host = self.scan().hosts[0]
        self.assertEqual([p.port for p in host.open_ports], sorted([self.ssh_port, self.http_port]))
        self.assertEqual(host.closed, 1)

    def test_banners_and_services(self):
        ports = {p.port: p for p in self.scan().hosts[0].open_ports}
        ssh, http = ports[self.ssh_port], ports[self.http_port]
        self.assertEqual(ssh.service, "ssh")
        self.assertIn("OpenSSH_9.6", ssh.banner)
        self.assertEqual(http.service, "http")
        self.assertIn("TestServer/1.2", http.banner)
        self.assertIn("Hello Lab", http.banner)
        self.assertTrue(any("version" in f.message for f in http.findings))

    def test_reports_render(self):
        result = self.scan()
        data = json.loads(report.to_json(result))
        self.assertEqual(data["hosts"][0]["ip"], "127.0.0.1")
        self.assertIn("Hello Lab", report.to_html(result))
        self.assertIn(str(self.ssh_port), report.to_csv(result))
        self.assertIn("open", report.render_terminal(result, color=False))

    def test_discover(self):
        alive = discover([Target("127.0.0.1")], timeout=3.0, ports=[self.closed_port])
        self.assertEqual([t.ip for t in alive], ["127.0.0.1"])  # RST means the host is up


class AnalyzeBannerTest(unittest.TestCase):
    def test_redis_without_auth(self):
        service, _, findings = analyze_banner(6379, b"+PONG\r\n")
        self.assertEqual(service, "redis")
        self.assertEqual(findings[0].severity, "critical")

    def test_ssh_v1(self):
        _, _, findings = analyze_banner(22, b"SSH-1.5-old\r\n")
        self.assertEqual(findings[0].severity, "high")

    def test_ftp(self):
        service, banner, _ = analyze_banner(21, b"220 (vsFTPd 3.0.3)\r\n")
        self.assertEqual(service, "ftp")
        self.assertIn("vsFTPd", banner)

    def test_mysql_greeting(self):
        raw = b"\x4a\x00\x00\x00\x0a8.0.36\x00rest"
        service, banner, _ = analyze_banner(3306, raw)
        self.assertEqual((service, banner), ("mysql", "mysql 8.0.36"))

    def test_https_without_hsts(self):
        raw = b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n"
        service, _, findings = analyze_banner(443, raw, tls=True)
        self.assertEqual(service, "https")
        self.assertTrue(any("Strict-Transport-Security" in f.message for f in findings))


if __name__ == "__main__":
    unittest.main()
