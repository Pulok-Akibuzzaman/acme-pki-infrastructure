#!/usr/bin/env python3
"""
Minimal RFC 3161 Time-Stamping Authority for the Dhrubotara lab (R8: "consider timestamping").

It wraps `openssl ts -reply`. The TSA certificate is issued by the OV issuing CA with the
critical id-kp-timeStamping EKU, so a timestamp proves WHEN a pathologist signed a report.
That matters after a key compromise: reports timestamped before the revocation date can
still be trusted; anything signed later cannot.

Listens on 127.0.0.1 only — only the report-signing service on the server needs it.

    python3 tsa_server.py --config /etc/dhrubotara-tsa/tsa.cnf --port 8318
"""
import argparse
import os
import subprocess
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_QUERY = 4096


class Handler(BaseHTTPRequestHandler):
    server_version = "DhrubotaraTSA/1.0"

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        if self.headers.get("Content-Type", "") != "application/timestamp-query" or not 0 < length <= MAX_QUERY:
            self.send_error(400, "expected application/timestamp-query")
            return
        query = self.rfile.read(length)
        with tempfile.TemporaryDirectory() as tmp:
            q = os.path.join(tmp, "q.tsq")
            r = os.path.join(tmp, "r.tsr")
            with open(q, "wb") as fh:
                fh.write(query)
            proc = subprocess.run(
                ["openssl", "ts", "-reply", "-config", self.server.tsa_config, "-queryfile", q, "-out", r],
                capture_output=True, timeout=10,
            )
            if proc.returncode != 0 or not os.path.exists(r):
                self.send_error(500, "timestamping failed")
                self.log_message("openssl ts error: %s", proc.stderr.decode(errors="replace").strip()[:300])
                return
            with open(r, "rb") as fh:
                body = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", "application/timestamp-reply")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.send_error(405, "POST an RFC 3161 query")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8318)
    a = ap.parse_args()
    srv = ThreadingHTTPServer((a.bind, a.port), Handler)
    srv.tsa_config = a.config
    print(f"Dhrubotara TSA listening on http://{a.bind}:{a.port}/ (config {a.config})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
