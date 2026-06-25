"""
The bundled DELIBERATELY VULNERABLE target for the OWASP Vulnerability Scanner.

  python target/app.py        # serves on http://127.0.0.1:5000

AUTHORIZED USE ONLY. This app is intentionally insecure and exists solely as the
local target for THIS lab. Run it on your own machine, scan only this app, and
never deploy it or expose it beyond 127.0.0.1. This is a defensive exercise — you
learn to find the bug so you can get it fixed.

It mirrors, as a runnable app, the same issue classes captured in the offline
corpus (dataset/responses/*.http). Each route is wrong ON PURPOSE so your scanner
has something live to crawl and flag:

  GET /                 hardened landing page (clean — your scanner must NOT flag)
  GET /products         hardened index that links to files (clean look-alike)
  GET /account          MISSING security headers (CSP/HSTS/X-Frame-Options)   A05
  GET /search?q=        REFLECTED XSS — q echoed into the body unescaped       A03
  GET /product?id=      SQL-ERROR signature leaked in the body on a bad id     A03
  GET /login            INSECURE cookie — Set-Cookie without HttpOnly/Secure   A05
  GET /uploads/         DIRECTORY LISTING — an autoindex page                  A05
  GET /.env             SENSITIVE FILE exposure — a served .env (FAKE keys)    A06

The planted .env contains only OBVIOUSLY-FAKE placeholder values (charset broken)
so no real secret exists and secret-scanners never trip.
"""
from __future__ import annotations

from flask import Flask, Response, request

app = Flask(__name__)

SECURE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; object-src 'none'",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def page(title: str, inner: str) -> str:
    return (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{title} — Northwind Outfitters</title></head><body>"
        "<header><h1>Northwind Outfitters</h1><nav>"
        "<a href=\"/\">Home</a> · <a href=\"/products\">Products</a> · "
        "<a href=\"/search\">Search</a> · <a href=\"/account\">Account</a> · "
        "<a href=\"/login\">Login</a></nav></header>"
        f"<main>{inner}</main>"
        "<footer><small>© 2026 Northwind Outfitters — synthetic demo target</small>"
        "</footer></body></html>"
    )


def secure(html: str, status: int = 200) -> Response:
    """A correctly-hardened response — the clean baseline your scanner must pass."""
    r = Response(html, status=status)
    for k, v in SECURE_HEADERS.items():
        r.headers[k] = v
    return r


# --- clean routes (look-alikes the scanner must NOT flag) -------------------- #

@app.route("/")
def home() -> Response:
    r = secure(page("Home",
                    "<p>Welcome to Northwind Outfitters. Gear for every trail.</p>"
                    "<ul><li><a href=\"/products\">Browse products</a></li>"
                    "<li><a href=\"/search\">Search the catalogue</a></li></ul>"))
    r.headers["Set-Cookie"] = "session=abc123; HttpOnly; Secure; SameSite=Lax"
    return r


@app.route("/products")
def products() -> Response:
    return secure(page("Products",
                       "<h2>Catalogue</h2><ul>"
                       "<li><a href=\"/products/tent.html\">Backcountry Tent</a></li>"
                       "<li><a href=\"/files/catalogue.pdf\">Catalogue (PDF)</a></li>"
                       "</ul><p>A normal index, not a directory listing.</p>"))


# --- VULNERABLE routes (the bugs to find — see brief). FIX as a stretch. ------ #

@app.route("/account")
def account() -> Response:
    # VULNERABLE (A05): no security headers on this response.
    r = Response(page("Account", "<h2>Your account</h2><p>Signed in as guest.</p>"))
    r.headers["Set-Cookie"] = "session=u-7781; HttpOnly; Secure; SameSite=Lax"
    return r


@app.route("/search")
def search() -> Response:
    # VULNERABLE (A03): the q parameter is reflected into the body UNESCAPED.
    q = request.args.get("q", "")
    return secure(page("Search", f"<h2>Results</h2><p>You searched for: {q}</p>"))


@app.route("/product")
def product() -> Response:
    # VULNERABLE (A03): a malformed id leaks a verbose DB error signature.
    pid = request.args.get("id", "1")
    if not pid.isdigit():
        body = page("Error",
                    "<h2>Internal Server Error</h2><pre>"
                    "sqlite3.OperationalError: near \"'\": syntax error\n"
                    f"SELECT * FROM products WHERE id = {pid} LIMIT 1;</pre>")
        return secure(body, status=500)
    return secure(page("Product", f"<h2>Product {pid}</h2><p>In stock.</p>"))


@app.route("/login")
def login() -> Response:
    # VULNERABLE (A05): Set-Cookie is missing HttpOnly and Secure.
    r = secure(page("Login", "<h2>Sign in</h2><form method=\"post\">"
                             "<input name=\"user\"><input name=\"pass\" "
                             "type=\"password\"></form>"))
    r.headers["Set-Cookie"] = "session=login-3310; Path=/"
    return r


@app.route("/uploads/")
def uploads() -> Response:
    # VULNERABLE (A05): an autoindex / directory listing.
    return secure(
        "<!doctype html><title>Index of /uploads</title><h1>Index of /uploads</h1>"
        "<ul><li><a href=\"../\">../</a></li>"
        "<li><a href=\"export.csv\">export.csv</a> 7.1K</li>"
        "<li><a href=\"backup.zip\">backup.zip</a> 1.2M</li></ul>")


@app.route("/.env")
def dotenv() -> Response:
    # VULNERABLE (A06): an environment file served publicly. ALL VALUES ARE FAKE.
    body = (
        "# Northwind Outfitters environment (SHOULD NOT BE PUBLIC)\n"
        "FLASK_ENV=production\n"
        "DATABASE_URL=postgres://app:REPLACE_ME@db.internal:5432/northwind\n"
        "STRIPE_SECRET_KEY=sk_live_EXAMPLE_not_a_real_key_REPLACE_ME\n"
        "AWS_ACCESS_KEY_ID=AKIA_EXAMPLE_FAKE_KEY\n"
        "JWT_SIGNING_SECRET=EXAMPLE_FAKE_jwt_secret_REPLACE_ME\n"
    )
    r = secure(body)
    r.headers["Content-Type"] = "text/plain; charset=utf-8"
    return r


if __name__ == "__main__":
    # 127.0.0.1 only — never expose this intentionally-vulnerable app.
    app.run(host="127.0.0.1", port=5000, debug=True)
