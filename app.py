import csv
import hashlib
import io
import os
import secrets
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import quote

import psycopg
from fastapi import FastAPI, Form, HTTPException, Request, Depends
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from psycopg.rows import dict_row

APP_TITLE = "Income Tax Solution"
DATABASE_URL = os.getenv("DATABASE_URL", "")
ADMIN_USER = os.getenv("ADMIN_USER", "")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
BUSINESS_WHATSAPP = os.getenv("BUSINESS_WHATSAPP", "")
app = FastAPI(title=APP_TITLE)
app.mount("/static", StaticFiles(directory="static"), name="static")
security = HTTPBasic()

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

def require_admin(request: Request, credentials: HTTPBasicCredentials = Depends(security)):
    if not ADMIN_USER or not ADMIN_PASSWORD:
        raise HTTPException(status_code=503, detail="Admin credentials are not configured.")

    # Hash the client IP before storing it; raw IP addresses are not retained in this table.
    client_ip = request.client.host if request.client else "unknown"
    ip_hash = hashlib.sha256(client_ip.encode("utf-8")).hexdigest()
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
            ok_user = secrets.compare_digest(credentials.username.encode(), ADMIN_USER.encode())
            ok_pass = secrets.compare_digest(credentials.password.encode(), ADMIN_PASSWORD.encode())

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

    # Raise only after the database context commits the failed-attempt record.
    if retry_seconds:
        raise HTTPException(
            status_code=429,
            detail="Too many failed login attempts. Please try again later.",
            headers={"Retry-After": str(retry_seconds)}
        )
    if login_failed:
        raise HTTPException(
            status_code=401,
            detail="Incorrect admin credentials",
            headers={"WWW-Authenticate": "Basic"}
        )
    return credentials.username

@app.get("/", response_class=HTMLResponse)
def home():
    return open("templates/index.html", encoding="utf-8").read().replace(
        "{{BUSINESS_WHATSAPP}}", BUSINESS_WHATSAPP
    )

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
    return RedirectResponse(
        f"https://wa.me/{BUSINESS_WHATSAPP}?text={quote(text)}",
        status_code=303
    )

@app.get("/admin", response_class=HTMLResponse)
def admin(_: str = Depends(require_admin)):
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
def export_csv(_: str = Depends(require_admin)):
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
