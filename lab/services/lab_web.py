"""Serve the mock POS and live host metrics on separate lab ports."""

import argparse
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


PORTS = {"pos": 8080, "monitoring": 19999}
POS_PAGE = Path(__file__).parent / "pos" / "index.html"


def monitoring_page():
    one, five, fifteen = os.getloadavg()
    uptime_minutes = int(float(Path("/proc/uptime").read_text().split()[0]) / 60)
    memory = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        name, value = line.split(":", maxsplit=1)
        memory[name] = int(value.split()[0])
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Services VM Monitoring</title>
<style>
body {{ font: 1rem/1.5 system-ui, sans-serif; color: #1b2b25; background: #eef3ed;
        max-width: 34rem; margin: 8vh auto; padding: 1.5rem; }}
dt {{ font-weight: 700; }} dd {{ margin: .25rem 0 1rem; }}
</style>
</head>
<body>
<main>
<h1>Services VM Monitoring</h1>
<dl>
  <dt>Uptime</dt><dd>{uptime_minutes} minutes</dd>
  <dt>Load average over 1, 5, and 15 minutes</dt><dd>{one:.2f}, {five:.2f}, {fifteen:.2f}</dd>
  <dt>Available memory</dt><dd>{memory['MemAvailable'] // 1024} of {memory['MemTotal'] // 1024} MiB</dd>
</dl>
</main>
</body>
</html>""".encode("utf-8")


class LabHandler(BaseHTTPRequestHandler):
    timeout = 5

    def do_GET(self):
        self.respond(include_body=True)

    def do_HEAD(self):
        self.respond(include_body=False)

    def respond(self, include_body):
        if self.path not in ("/", "/healthz"):
            self.send_error(404)
            return
        service = self.server.service
        try:
            page = POS_PAGE.read_bytes() if service == "pos" else monitoring_page()
        except OSError:
            self.send_error(503, "Lab service unavailable")
            return
        if self.path == "/healthz":
            name = "mock-pos" if service == "pos" else "monitoring"
            body = f"{name} ok\n".encode("utf-8")
            content_type = "text/plain; charset=utf-8"
        else:
            body = page
            content_type = "text/html; charset=utf-8"

        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if include_body:
            self.wfile.write(body)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("service", choices=PORTS)
    parser.add_argument("address")
    options = parser.parse_args()
    with ThreadingHTTPServer((options.address, PORTS[options.service]), LabHandler) as server:
        server.service = options.service
        server.serve_forever()
