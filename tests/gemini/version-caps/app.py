from http.server import BaseHTTPRequestHandler, HTTPServer

import requests  # noqa: F401
import urllib3


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(f"urllib3 {urllib3.__version__}".encode())


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
