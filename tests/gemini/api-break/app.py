from http.server import BaseHTTPRequestHandler, HTTPServer

from jinja2 import Markup, Template, escape  # removed from jinja2 in 3.1 (moved to markupsafe)

TEMPLATE = Template("<h1>Hello {{ name }}</h1>{{ note }}")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = TEMPLATE.render(name=escape("<api-break>"), note=Markup("<p>ok</p>"))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body.encode())


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
