import http.server
import os
import ssl
import urllib.parse
from html import escape

CERT = os.environ["LAB_CERT"]
KEY = os.environ["LAB_KEY"]
PAGES = {
    "/": (
        '<html><body><a href="/search?q=a">search</a> <a href="/item?id=1">item</a> '
        '<a href="/files/">files</a> <a href="/go?url=/">go</a> <a href="/safe">safe</a>'
        "</body></html>"
    ),
    "/files/": (
        "<html><head><title>Index of /files</title></head>"
        '<body><h1>Index of /files</h1><a href="secret.txt">secret.txt</a></body></html>'
    ),
    "/safe": "<html><body>safe</body></html>",
}
SAFE_HEADERS = (
    ("Content-Security-Policy", "default-src 'self'"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "geolocation=()"),
)
COOKIES = (
    ("Set-Cookie", "sid=abc123; Path=/"),
    ("Set-Cookie", "prefs=dark; Path=/; HttpOnly"),
    ("Set-Cookie", "good=1; Path=/; Secure; HttpOnly; SameSite=Strict"),
)


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "FlawApp/1.0"
    sys_version = ""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002  # reason: the name of the base class
        del format, args

    def send(self, code: int, body: str, ctype: str = "text/html", extra: tuple = ()) -> None:
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("X-Powered-By", "PHP/5.6.40")
        self.send_header("Access-Control-Allow-Origin", "*")
        for key, value in extra:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        url = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(url.query)
        first = {key: values[0] for key, values in query.items()}
        if url.path == "/":
            self.send(200, PAGES["/"], extra=COOKIES)
        elif url.path == "/search":
            self.send(200, "<html><body>Results for " + first.get("q", "") + "</body></html>")
        elif url.path == "/item":
            item = first.get("id", "1")
            if "'" in item:
                error = "You have an error in your SQL syntax; check the manual that corresponds"
                error += " to your MySQL server version near '" + item + "'"
                self.send(500, error)
            else:
                self.send(200, "<html><body>item " + escape(item) + "</body></html>")
        elif url.path == "/go":
            self.send(302, "", extra=(("Location", first.get("url", "/")),))
        elif url.path == "/.env":
            self.send(200, "DB_PASSWORD=hunter2\nAPP_KEY=base64:abcdef\n", "text/plain")
        elif url.path == "/safe":
            self.send(200, PAGES["/safe"], extra=SAFE_HEADERS)
        elif url.path in PAGES:
            self.send(200, PAGES[url.path])
        else:
            self.send(404, "not found")


def main() -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(CERT, KEY)
    server = http.server.ThreadingHTTPServer(("0.0.0.0", 8443), Handler)  # noqa: S104  # reason: it runs in a container of its own
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


main()
