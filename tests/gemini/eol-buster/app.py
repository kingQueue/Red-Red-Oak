from http.server import BaseHTTPRequestHandler, HTTPServer

import jinja2

TEMPLATE = jinja2.Template("<h1>Hello {{ name }}</h1>")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(TEMPLATE.render(name="buster").encode())


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
