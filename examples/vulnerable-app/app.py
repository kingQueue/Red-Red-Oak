from http.server import BaseHTTPRequestHandler, HTTPServer

import jinja2
import requests  # noqa: F401  (imported so the dependency is real)

TEMPLATE = jinja2.Template("<h1>Hello {{ name }}</h1>")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = TEMPLATE.render(name="redredoak demo").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
