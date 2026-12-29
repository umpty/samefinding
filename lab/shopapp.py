import http.server
import urllib.parse

PAGE = "<html><body>{}</body></html>"
HOME = '<a href="/login">log in</a> <a href="/about">about</a> <a href="/search?q=a">search</a>'
LOGIN = (
    '<form method="post" action="/login"><input name="user"><input name="password" type="password">'
    '<input type="submit" value="go"></form>'
)


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "ShopApp/1.0"
    sys_version = ""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002  # reason: the name of the base class
        del format, args

    def send(self, body: str, cookie: str | None = None) -> None:
        data = PAGE.format(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        url = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(url.query)
        if url.path == "/login":
            self.send(LOGIN, "sid=abc123; Path=/")
        elif url.path == "/about":
            self.send("about us")
        elif url.path == "/search":
            self.send("results for " + query.get("q", [""])[0])
        else:
            self.send(HOME, "sid=abc123; Path=/")

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(min(length, 10000))
        self.send("welcome back", "sid=def456; Path=/")


def main() -> None:
    server = http.server.ThreadingHTTPServer(("0.0.0.0", 8000), Handler)  # noqa: S104  # reason: it runs in a container of its own
    server.serve_forever()


main()
