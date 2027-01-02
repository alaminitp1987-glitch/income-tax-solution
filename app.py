import base64
import csv
import hashlib
import hmac
import io
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import quote

import psycopg
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from psycopg.rows import dict_row

APP_TITLE = "Income Tax Solution"
DATABASE_URL = os.getenv("DATABASE_URL", "")
ADMIN_USER = os.getenv("ADMIN_USER", "")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
BUSINESS_WHATSAPP = os.getenv("BUSINESS_WHATSAPP", "")
META_PIXEL_ID = os.getenv("META_PIXEL_ID", "1301452035561297").strip()
app = FastAPI(title=APP_TITLE)
app.mount("/static", StaticFiles(directory="static"), name="static")
ADMIN_SESSION_SECRET = os.getenv("ADMIN_SESSION_SECRET", ADMIN_PASSWORD)
ADMIN_SESSION_COOKIE = "its_admin_session"
ADMIN_SESSION_SECONDS = 30 * 60

@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "").lower() == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.url.path.startswith("/admin"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Robots-Tag"] = "noindex, nofollow"
    return response

def db():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is not configured. Add your Neon PostgreSQL connection string.")
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)

@app.on_event("startup")
def startup():
    if DATABASE_URL:
        with db() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS enquiries (
                    id BIGSERIAL PRIMARY KEY,
                    full_name TEXT NOT NULL,
                    phone TEXT NOT NULL,
                    service TEXT NOT NULL DEFAULT '',
                    message TEXT NOT NULL DEFAULT '',
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS admin_login_attempts (
                    ip_hash TEXT PRIMARY KEY,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    window_started TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    blocked_until TIMESTAMPTZ,
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

def _client_ip_hash(request: Request) -> str:
    # Store only a one-way hash of the client IP in the login-throttling table.
    client_ip = request.client.host if request.client else "unknown"
    return hashlib.sha256(client_ip.encode("utf-8")).hexdigest()


def _make_admin_session(username: str) -> str:
    if not ADMIN_SESSION_SECRET:
        raise HTTPException(status_code=503, detail="Admin session secret is not configured.")
    payload = json.dumps({
        "u": username,
        "exp": int(datetime.now(timezone.utc).timestamp()) + ADMIN_SESSION_SECONDS,
        "n": secrets.token_urlsafe(12)
    }, separators=(",", ":")).encode("utf-8")
    encoded = base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")
    signature = hmac.new(ADMIN_SESSION_SECRET.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).hexdigest()
    return encoded + "." + signature


def _valid_admin_session(request: Request) -> bool:
    token = request.cookies.get(ADMIN_SESSION_COOKIE, "")
    if not token or "." not in token or not ADMIN_SESSION_SECRET:
        return False
    encoded, supplied_signature = token.rsplit(".", 1)
    expected_signature = hmac.new(
        ADMIN_SESSION_SECRET.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(supplied_signature, expected_signature):
        return False
    try:
        padded = encoded + "=" * (-len(encoded) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
        return (
            payload.get("u") == ADMIN_USER
            and int(payload.get("exp", 0)) > int(datetime.now(timezone.utc).timestamp())
        )
    except (ValueError, TypeError, json.JSONDecodeError):
        return False


def _check_admin_credentials(username: str, password: str, request: Request):
    if not ADMIN_USER or not ADMIN_PASSWORD:
        raise HTTPException(status_code=503, detail="Admin credentials are not configured.")

    ip_hash = _client_ip_hash(request)
    now = datetime.now(timezone.utc)
    retry_seconds = 0
    login_failed = False

    with db() as conn:
        attempt = conn.execute(
            "SELECT blocked_until FROM admin_login_attempts WHERE ip_hash = %s",
            (ip_hash,)
        ).fetchone()

        if attempt and attempt["blocked_until"] and attempt["blocked_until"] > now:
            retry_seconds = max(1, int((attempt["blocked_until"] - now).total_seconds()))
        else:
            ok_user = secrets.compare_digest(username.encode("utf-8"), ADMIN_USER.encode("utf-8"))
            ok_pass = secrets.compare_digest(password.encode("utf-8"), ADMIN_PASSWORD.encode("utf-8"))
            if not (ok_user and ok_pass):
                conn.execute("""
                    INSERT INTO admin_login_attempts
                        (ip_hash, attempts, window_started, blocked_until, updated_at)
                    VALUES (%s, 1, NOW(), NULL, NOW())
                    ON CONFLICT (ip_hash) DO UPDATE SET
                        attempts = CASE
                            WHEN admin_login_attempts.window_started < NOW() - INTERVAL '15 minutes'
                            THEN 1 ELSE admin_login_attempts.attempts + 1 END,
                        window_started = CASE
                            WHEN admin_login_attempts.window_started < NOW() - INTERVAL '15 minutes'
                            THEN NOW() ELSE admin_login_attempts.window_started END,
                        blocked_until = CASE
                            WHEN (CASE
                                WHEN admin_login_attempts.window_started < NOW() - INTERVAL '15 minutes'
                                THEN 1 ELSE admin_login_attempts.attempts + 1 END) >= 5
                            THEN NOW() + INTERVAL '15 minutes' ELSE NULL END,
                        updated_at = NOW()
                """, (ip_hash,))
                login_failed = True
            else:
                conn.execute("DELETE FROM admin_login_attempts WHERE ip_hash = %s", (ip_hash,))

    # Raise after the failed-attempt counter has committed.
    if retry_seconds:
        raise HTTPException(
            status_code=429,
            detail="Too many failed login attempts. Please try again later.",
            headers={"Retry-After": str(retry_seconds)}
        )
    if login_failed:
        raise HTTPException(status_code=401, detail="Incorrect username or password.")


def _login_page(error: str = "") -> str:
    safe_error = esc(error)
    error_html = f'<p class="login-error">{safe_error}</p>' if safe_error else ""
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Admin Login | Income Tax Solution</title><link rel="stylesheet" href="/static/style.css">
<style>
.login-wrap{min-height:100vh;display:grid;place-items:center;padding:24px;background:#f5f7fa}
.login-card{width:min(100%,430px);background:#fff;padding:38px;border-radius:16px;box-shadow:0 12px 40px #10243a18}
.login-card h1{font-size:28px;margin:10px 0}.login-card p{color:#64748b;line-height:1.6}
.login-card label{display:block;margin:18px 0 6px;font-weight:600}
.login-card input{width:100%;padding:13px;border:1px solid #d8dee8;border-radius:8px;font:inherit;box-sizing:border-box}
.login-card button{width:100%;margin-top:24px;cursor:pointer}
.login-error{padding:10px 12px;background:#fff1f0;color:#a32222!important;border-radius:8px}
</style></head><body><main class="login-wrap"><section class="login-card">
<span class="eyebrow">PRIVATE AREA</span><h1>Admin Login</h1>
<p>Income Tax Solution — সুরক্ষিত অ্যাডমিন প্রবেশ</p>""" + error_html + """
<form method="post" action="/admin/login">
<label for="username">Username</label><input id="username" name="username" autocomplete="username" required maxlength="120">
<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required>
<button class="btn primary" type="submit">Login / প্রবেশ করুন</button>
</form></section></main></body></html>"""


def require_admin(request: Request):
    if not _valid_admin_session(request):
        raise HTTPException(status_code=303, headers={"Location": "/admin/login"})
    return ADMIN_USER


@app.get("/admin/login", response_class=HTMLResponse)
def admin_login_page(request: Request):
    if _valid_admin_session(request):
        return RedirectResponse("/admin", status_code=303)
    return HTMLResponse(_login_page())


@app.post("/admin/login", response_class=HTMLResponse)
def admin_login(request: Request, username: str = Form(...), password: str = Form(...)):
    try:
        _check_admin_credentials(username.strip(), password, request)
    except HTTPException as exc:
        if exc.status_code == 429:
            return HTMLResponse(_login_page("Too many attempts. Please wait 15 minutes and try again."), status_code=429,
                                headers={"Retry-After": exc.headers.get("Retry-After", "900")})
        if exc.status_code == 401:
            return HTMLResponse(_login_page("Incorrect username or password."), status_code=401)
        raise

    response = RedirectResponse("/admin", status_code=303)
    response.set_cookie(
        key=ADMIN_SESSION_COOKIE,
        value=_make_admin_session(ADMIN_USER),
        max_age=ADMIN_SESSION_SECONDS,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/admin"
    )
    return response


@app.post("/admin/logout")
def admin_logout():
    response = RedirectResponse("/admin/login", status_code=303)
    response.delete_cookie(key=ADMIN_SESSION_COOKIE, path="/admin", secure=True, httponly=True, samesite="strict")
    return response

@app.get("/", response_class=HTMLResponse)
def home():
    pixel_code = ""
    if META_PIXEL_ID.isdigit():
        pixel_code = f"""<!-- Meta Pixel -->
<script>
!function(f,b,e,v,n,t,s){{if(f.fbq)return;n=f.fbq=function(){{n.callMethod?n.callMethod.apply(n,arguments):n.queue.push(arguments)}};if(!f._fbq)f._fbq=n;n.push=n;n.loaded=!0;n.version='2.0';n.queue=[];t=b.createElement(e);t.async=!0;t.src=v;s=b.getElementsByTagName(e)[0];s.parentNode.insertBefore(t,s)}}(window, document,'script','https://connect.facebook.net/en_US/fbevents.js');
fbq('init', '{META_PIXEL_ID}');
fbq('track', 'PageView');
</script>
<noscript><img height="1" width="1" style="display:none" src="https://www.facebook.com/tr?id={META_PIXEL_ID}&ev=PageView&noscript=1"/></noscript>
<!-- End Meta Pixel -->"""
    return (open("templates/index.html", encoding="utf-8").read()
        .replace("{{BUSINESS_WHATSAPP}}", BUSINESS_WHATSAPP)
        .replace("{{META_PIXEL_CODE}}", pixel_code))

@app.post("/enquiry")
def enquiry(full_name: str = Form(...), phone: str = Form(...),
            service: str = Form(""), message: str = Form(""),
            consent: Optional[str] = Form(None)):
    if not consent:
        raise HTTPException(status_code=400, detail="Please provide consent before submitting.")
    name, number = full_name.strip(), phone.strip()
    if not name or not number or len(name) > 120 or len(number) > 40:
        raise HTTPException(status_code=400, detail="Please enter a valid name and phone number.")
    with db() as conn:
        conn.execute(
            "INSERT INTO enquiries (full_name, phone, service, message) VALUES (%s, %s, %s, %s)",
            (name, number, service[:120], message[:2000])
        )
    text = f"Hello, I am {name}. I would like assistance with {service or 'income tax services'}. {message}"
    whatsapp_url = f"https://wa.me/{BUSINESS_WHATSAPP}?text={quote(text)}"
    if META_PIXEL_ID.isdigit():
        safe_url = whatsapp_url.replace("&", "&amp;").replace('"', "&quot;")
        return HTMLResponse(f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Enquiry received | Income Tax Solution</title></head><body style="font-family:Arial,sans-serif;background:#f4f6f8;color:#17345f;display:grid;place-items:center;min-height:90vh;text-align:center"><main style="background:white;padding:32px;border-radius:14px;max-width:520px;box-shadow:0 8px 30px #10243a18"><h2>Thank you! Your enquiry has been received.</h2><p>You will be redirected to WhatsApp shortly to continue the conversation.</p><a href="{safe_url}" style="display:inline-block;background:#c99a48;color:#10243a;padding:12px 20px;border-radius:7px;text-decoration:none;font-weight:bold">Continue to WhatsApp</a></main><script>!function(f,b,e,v,n,t,s){{if(f.fbq)return;n=f.fbq=function(){{n.callMethod?n.callMethod.apply(n,arguments):n.queue.push(arguments)}};if(!f._fbq)f._fbq=n;n.push=n;n.loaded=!0;n.version='2.0';n.queue=[];t=b.createElement(e);t.async=!0;t.src=v;s=b.getElementsByTagName(e)[0];s.parentNode.insertBefore(t,s)}}(window,document,'script','https://connect.facebook.net/en_US/fbevents.js');fbq('init','{META_PIXEL_ID}');fbq('track','Lead');setTimeout(function(){{window.location.href="{safe_url}"}},2200);</script></body></html>""")
    return RedirectResponse(whatsapp_url, status_code=303)

@app.get("/admin", response_class=HTMLResponse)
def admin(request: Request):
    require_admin(request)
    with db() as conn:
        rows = conn.execute(
            "SELECT id, full_name, phone, service, message, created_at FROM enquiries ORDER BY created_at DESC LIMIT 500"
        ).fetchall()
    template = open("templates/admin.html", encoding="utf-8").read()
    rendered_rows = "".join(
        "<tr>" + "".join(f"<td>{esc(str(row[k] or ''))}</td>" for k in
        ("id","full_name","phone","service","message","created_at")) + "</tr>"
        for row in rows
    )
    return template.replace("{{ROWS}}", rendered_rows or '<tr><td colspan="6">No enquiries yet.</td></tr>')

@app.get("/admin/export.csv")
def export_csv(request: Request):
    require_admin(request)
    with db() as conn:
        rows = conn.execute(
            "SELECT id, full_name, phone, service, message, created_at FROM enquiries ORDER BY created_at DESC"
        ).fetchall()

    # Excel opens UTF-8-BOM CSV files with Bangla text correctly.
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["ID", "Name", "Phone", "Service", "Message", "Created at"])

    for row in rows:
        phone = str(row["phone"] or "")
        # Force digit-only phone numbers to remain text in Excel, preserving a leading zero.
        # Non-digit phone values are apostrophe-prefixed to prevent spreadsheet formula execution.
        if phone.isdigit():
            phone_cell = f'="{phone}"'
        elif phone[:1] in ("=", "+", "-", "@", "\t", "\r"):
            phone_cell = "'" + phone
        else:
            phone_cell = phone

        values = [
            row["id"],
            row["full_name"],
            phone_cell,
            row["service"],
            row["message"],
            row["created_at"].isoformat() if row["created_at"] else "",
        ]
        # Protect other user-entered text cells against CSV formula injection.
        for index in (1, 3, 4):
            value = str(values[index] or "")
            if value[:1] in ("=", "+", "-", "@", "\t", "\r"):
                values[index] = "'" + value
        writer.writerow(values)

    csv_bytes = output.getvalue().encode("utf-8-sig")
    return StreamingResponse(
        iter([csv_bytes]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="income-tax-enquiries.csv"'}
    )

@app.get("/health")
def health():
    return {"status": "ok", "database_configured": bool(DATABASE_URL)}

def esc(value: str) -> str:
    return (value.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
            .replace('"',"&quot;").replace("'","&#x27;"))
