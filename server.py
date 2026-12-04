import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import smtplib
import ssl
import time
from datetime import datetime
from email.message import EmailMessage
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, unquote, urlencode, urlsplit

from database import connect_db, integrity_errors


ROOT = Path(__file__).resolve().parent
DATABASE = Path(os.environ.get("CRM_DATABASE", ROOT / "casa_norte.sqlite3"))
HOST = os.environ.get("CRM_HOST", "0.0.0.0")
PORT = int(os.environ.get("CRM_PORT", "8000"))
SESSION_SECONDS = 8 * 60 * 60
SESSION_IDLE_SECONDS = 30 * 60
ONLINE_WINDOW_SECONDS = 120
COOKIE_NAME = "casa_norte_session_v2"
HTTPS_ONLY = os.environ.get("CRM_HTTPS", "0") == "1" or os.environ.get("VERCEL") == "1"
PASSWORD_ITERATIONS = 600_000
MAX_PROFILE_PHOTO_BYTES = 512 * 1024
MAX_LEAD_DOCUMENT_BYTES = 10 * 1024 * 1024
MAX_DOCUMENTS_PER_LEAD = 10
PASSWORD_RESET_SECONDS = 30 * 60
PASSWORD_RESET_MESSAGE = (
    "Se houver uma conta ativa associada a este e-mail, enviaremos instruções para redefinir a senha."
)
logger = logging.getLogger(__name__)


def initialize_db():
    with connect_db() as db:
        if db.postgres:
            statements = (
                """CREATE TABLE IF NOT EXISTS users (
                    id BIGSERIAL PRIMARY KEY,
                    name TEXT NOT NULL,
                    username TEXT NOT NULL UNIQUE,
                    email TEXT NOT NULL DEFAULT '',
                    photo TEXT NOT NULL DEFAULT '',
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin', 'member')),
                    active INTEGER NOT NULL DEFAULT 1,
                    approved INTEGER NOT NULL DEFAULT 1,
                    auth_version INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP::text)
                )""",
                """CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    auth_version INTEGER NOT NULL,
                    expires_at BIGINT NOT NULL,
                    last_seen BIGINT NOT NULL DEFAULT 0
                )""",
                """CREATE TABLE IF NOT EXISTS login_attempts (
                    id BIGSERIAL PRIMARY KEY,
                    address TEXT NOT NULL,
                    username TEXT NOT NULL,
                    attempted_at BIGINT NOT NULL
                )""",
                """CREATE TABLE IF NOT EXISTS password_reset_tokens (
                    token_hash TEXT PRIMARY KEY,
                    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    expires_at BIGINT NOT NULL,
                    created_at BIGINT NOT NULL
                )""",
                """CREATE TABLE IF NOT EXISTS password_reset_attempts (
                    id BIGSERIAL PRIMARY KEY,
                    address TEXT NOT NULL,
                    email_hash TEXT NOT NULL,
                    attempted_at BIGINT NOT NULL
                )""",
                """CREATE TABLE IF NOT EXISTS leads (
                    id TEXT PRIMARY KEY,
                    data TEXT NOT NULL,
                    updated_at BIGINT NOT NULL,
                    created_by BIGINT REFERENCES users(id) ON DELETE SET NULL
                )""",
                """CREATE TABLE IF NOT EXISTS owners (
                    id TEXT PRIMARY KEY,
                    data TEXT NOT NULL,
                    updated_at BIGINT NOT NULL,
                    created_by BIGINT REFERENCES users(id) ON DELETE SET NULL
                )""",
                """CREATE TABLE IF NOT EXISTS lead_documents (
                    id BIGSERIAL PRIMARY KEY,
                    lead_id TEXT NOT NULL REFERENCES leads(id) ON DELETE CASCADE,
                    name TEXT NOT NULL,
                    mime_type TEXT NOT NULL CHECK (mime_type IN ('image/jpeg', 'application/pdf')),
                    content BYTEA NOT NULL,
                    size BIGINT NOT NULL,
                    created_at BIGINT NOT NULL
                )""",
                """CREATE TABLE IF NOT EXISTS appointments (
                    id TEXT PRIMARY KEY,
                    lead_id TEXT NOT NULL REFERENCES leads(id) ON DELETE CASCADE,
                    starts_at TEXT NOT NULL,
                    details TEXT NOT NULL,
                    created_at BIGINT NOT NULL
                )""",
                "CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at)",
                "CREATE INDEX IF NOT EXISTS sessions_last_seen ON sessions(last_seen)",
                "CREATE INDEX IF NOT EXISTS login_attempts_lookup ON login_attempts(address, username, attempted_at)",
                "CREATE INDEX IF NOT EXISTS password_reset_tokens_expiry ON password_reset_tokens(expires_at)",
                "CREATE INDEX IF NOT EXISTS password_reset_attempts_lookup ON password_reset_attempts(address, attempted_at)",
                "CREATE INDEX IF NOT EXISTS password_reset_attempts_email ON password_reset_attempts(email_hash, attempted_at)",
                "CREATE INDEX IF NOT EXISTS leads_updated ON leads(updated_at DESC)",
                "CREATE INDEX IF NOT EXISTS owners_updated ON owners(updated_at DESC)",
                "CREATE INDEX IF NOT EXISTS lead_documents_lookup ON lead_documents(lead_id, created_at DESC)",
                "CREATE INDEX IF NOT EXISTS appointments_starts_at ON appointments(starts_at)",
            )
            for statement in statements:
                db.execute(statement)
            for statement in (
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS email TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS photo TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS approved INTEGER NOT NULL DEFAULT 1",
                "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS last_seen BIGINT NOT NULL DEFAULT 0",
                "ALTER TABLE leads ADD COLUMN IF NOT EXISTS created_by BIGINT REFERENCES users(id) ON DELETE SET NULL",
                "ALTER TABLE owners ADD COLUMN IF NOT EXISTS created_by BIGINT REFERENCES users(id) ON DELETE SET NULL",
                "CREATE INDEX IF NOT EXISTS leads_created_by ON leads(created_by)",
                "CREATE INDEX IF NOT EXISTS owners_created_by ON owners(created_by)",
            ):
                db.execute(statement)
            return

        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                email TEXT NOT NULL DEFAULT '',
                photo TEXT NOT NULL DEFAULT '',
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin', 'member')),
                active INTEGER NOT NULL DEFAULT 1,
                approved INTEGER NOT NULL DEFAULT 1,
                auth_version INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                auth_version INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                last_seen INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                address TEXT NOT NULL,
                username TEXT NOT NULL,
                attempted_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS login_attempts_lookup ON login_attempts(address, username, attempted_at);
            CREATE TABLE IF NOT EXISTS password_reset_tokens (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS password_reset_tokens_expiry ON password_reset_tokens(expires_at);
            CREATE TABLE IF NOT EXISTS password_reset_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                address TEXT NOT NULL,
                email_hash TEXT NOT NULL,
                attempted_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS password_reset_attempts_lookup ON password_reset_attempts(address, attempted_at);
            CREATE INDEX IF NOT EXISTS password_reset_attempts_email ON password_reset_attempts(email_hash, attempted_at);
            CREATE TABLE IF NOT EXISTS leads (
                id TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                created_by INTEGER REFERENCES users(id) ON DELETE SET NULL
            );
            CREATE INDEX IF NOT EXISTS leads_updated ON leads(updated_at DESC);
            CREATE TABLE IF NOT EXISTS owners (
                id TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                created_by INTEGER REFERENCES users(id) ON DELETE SET NULL
            );
            CREATE INDEX IF NOT EXISTS owners_updated ON owners(updated_at DESC);
            CREATE TABLE IF NOT EXISTS lead_documents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                lead_id TEXT NOT NULL REFERENCES leads(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                mime_type TEXT NOT NULL CHECK (mime_type IN ('image/jpeg', 'application/pdf')),
                content BLOB NOT NULL,
                size INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS lead_documents_lookup ON lead_documents(lead_id, created_at DESC);
            CREATE TABLE IF NOT EXISTS appointments (
                id TEXT PRIMARY KEY,
                lead_id TEXT NOT NULL REFERENCES leads(id) ON DELETE CASCADE,
                starts_at TEXT NOT NULL,
                details TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS appointments_starts_at ON appointments(starts_at);
        """)
        user_columns = {row["name"] for row in db.execute("PRAGMA table_info(users)")}
        if "email" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT ''")
        if "photo" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN photo TEXT NOT NULL DEFAULT ''")
        if "approved" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN approved INTEGER NOT NULL DEFAULT 1")
        session_columns = {row["name"] for row in db.execute("PRAGMA table_info(sessions)")}
        if "last_seen" not in session_columns:
            db.execute("ALTER TABLE sessions ADD COLUMN last_seen INTEGER NOT NULL DEFAULT 0")
        db.execute("CREATE INDEX IF NOT EXISTS sessions_last_seen ON sessions(last_seen)")
        for table in ("leads", "owners"):
            columns = {row["name"] for row in db.execute(f"PRAGMA table_info({table})")}
            if "created_by" not in columns:
                db.execute(
                    f"ALTER TABLE {table} ADD COLUMN created_by INTEGER REFERENCES users(id) ON DELETE SET NULL"
                )
            db.execute(f"CREATE INDEX IF NOT EXISTS {table}_created_by ON {table}(created_by)")


def validate_profile_photo(value):
    if not value:
        return ""
    if not isinstance(value, str) or len(value) > 700_000:
        return None
    try:
        header, encoded = value.split(",", 1)
        mime_type = header.removeprefix("data:").removesuffix(";base64")
        if header != f"data:{mime_type};base64" or mime_type not in ("image/png", "image/jpeg", "image/webp"):
            return None
        content = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        return None
    if len(content) > MAX_PROFILE_PHOTO_BYTES:
        return None
    signatures = {
        "image/png": content.startswith(b"\x89PNG\r\n\x1a\n"),
        "image/jpeg": content.startswith(b"\xff\xd8\xff"),
        "image/webp": len(content) >= 12 and content[:4] == b"RIFF" and content[8:12] == b"WEBP",
    }
    if not signatures[mime_type]:
        return None
    return value


def valid_action_datetime(value):
    if value == "":
        return True
    if not isinstance(value, str) or len(value) != 16:
        return False
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M")
        return True
    except ValueError:
        return False


def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS)
    return f"pbkdf2_sha256${PASSWORD_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password, stored):
    try:
        algorithm, iterations, salt_hex, digest_hex = stored.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations))
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def token_digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def password_reset_smtp_config():
    required = ("SMTP_HOST", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_FROM")
    values = {name: os.environ.get(name, "").strip() for name in required}
    if not any(values.values()):
        return None
    if not all(values.values()):
        raise RuntimeError("Configure SMTP_HOST, SMTP_USERNAME, SMTP_PASSWORD e SMTP_FROM juntos.")
    if any("\r" in value or "\n" in value for value in values.values()):
        raise RuntimeError("As configurações SMTP contêm caracteres inválidos.")

    try:
        port = int(os.environ.get("SMTP_PORT", "587"))
    except ValueError as error:
        raise RuntimeError("SMTP_PORT deve ser uma porta numérica.") from error
    if not 1 <= port <= 65535:
        raise RuntimeError("SMTP_PORT deve estar entre 1 e 65535.")

    security = os.environ.get("SMTP_SECURITY", "starttls").strip().lower()
    if security not in ("starttls", "ssl"):
        raise RuntimeError("SMTP_SECURITY deve ser 'starttls' ou 'ssl'.")
    base_url = os.environ.get("APP_BASE_URL", "https://casanorte.vercel.app").strip().rstrip("/")
    if not re.fullmatch(r"https?://[^/\s]+", base_url):
        raise RuntimeError("APP_BASE_URL deve ser uma URL HTTPS válida.")
    if base_url.startswith("http://") and os.environ.get("VERCEL") == "1":
        raise RuntimeError("APP_BASE_URL deve usar HTTPS na Vercel.")

    return {
        **values,
        "port": port,
        "security": security,
        "base_url": base_url,
    }


def send_password_reset_email(smtp_config, recipient, token):
    reset_url = f"{smtp_config['base_url']}/redefinir-senha#{urlencode({'token': token})}"
    message = EmailMessage()
    message["Subject"] = "Redefinição de senha - Casa Norte CRM"
    message["From"] = smtp_config["SMTP_FROM"]
    message["To"] = recipient
    message.set_content(
        "Recebemos uma solicitação para redefinir a senha da sua conta Casa Norte CRM.\n\n"
        f"Para escolher uma nova senha, acesse este link (válido por 30 minutos):\n{reset_url}\n\n"
        "Se você não solicitou a alteração, ignore esta mensagem."
    )
    context = ssl.create_default_context()
    if smtp_config["security"] == "ssl":
        with smtplib.SMTP_SSL(
            smtp_config["SMTP_HOST"],
            smtp_config["port"],
            timeout=10,
            context=context,
        ) as smtp:
            smtp.login(smtp_config["SMTP_USERNAME"], smtp_config["SMTP_PASSWORD"])
            smtp.send_message(message)
    else:
        with smtplib.SMTP(smtp_config["SMTP_HOST"], smtp_config["port"], timeout=10) as smtp:
            smtp.ehlo()
            smtp.starttls(context=context)
            smtp.ehlo()
            smtp.login(smtp_config["SMTP_USERNAME"], smtp_config["SMTP_PASSWORD"])
            smtp.send_message(message)


class CRMServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class CRMHandler(BaseHTTPRequestHandler):
    server_version = "CasaNorteCRM"
    sys_version = ""

    def log_message(self, format_string, *args):
        print(f"{self.address_string()} - {format_string % args}")

    @property
    def request_path(self):
        return urlsplit(self.path).path.rstrip("/") or "/"

    def send_json(self, status, payload, headers=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        if headers:
            for name, value in headers.items():
                self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def send_html_file(self, filename, status=200):
        body = (ROOT / filename).read_bytes()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'self' https://fonts.googleapis.com https://fonts.gstatic.com https://cdn.jsdelivr.net https://unpkg.com; script-src 'self' https://cdn.jsdelivr.net https://unpkg.com 'unsafe-inline'; style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self, max_length=16_384):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length < 1 or length > max_length:
            return None
        try:
            return json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None

    def request_is_same_origin(self):
        origin = self.headers.get("Origin")
        if origin:
            expected_scheme = "https" if HTTPS_ONLY else "http"
            expected_host = self.headers.get("Host", "").lower()
            if os.environ.get("CRM_TRUST_PROXY") == "1":
                expected_host = self.headers.get("X-Forwarded-Host", expected_host).lower()
                expected_scheme = self.headers.get("X-Forwarded-Proto", expected_scheme).lower()
            return origin.rstrip("/").lower() == f"{expected_scheme}://{expected_host}"
        return self.headers.get("Sec-Fetch-Site", "same-origin") in ("same-origin", "none")

    def get_session(self):
        cookie_header = self.headers.get("Cookie", "")
        parsed = cookies.SimpleCookie()
        try:
            parsed.load(cookie_header)
            token = parsed[COOKIE_NAME].value
        except (KeyError, cookies.CookieError):
            return None
        now = int(time.time())
        with connect_db() as db:
            row = db.execute("""
                SELECT users.id, users.name, users.username, users.email, users.role, users.active,
                       users.auth_version, sessions.token_hash, sessions.expires_at, sessions.last_seen
                FROM sessions JOIN users ON users.id = sessions.user_id
                WHERE sessions.token_hash = ? AND sessions.expires_at > ?
            """, (token_digest(token), now)).fetchone()
            if not row or not row["active"]:
                return None
            last_seen = row["last_seen"] or row["expires_at"] - SESSION_SECONDS
            if now - last_seen >= SESSION_IDLE_SECONDS:
                db.execute("DELETE FROM sessions WHERE token_hash = ?", (token_digest(token),))
                return None
            session_version = db.execute("SELECT auth_version FROM sessions WHERE token_hash = ?", (token_digest(token),)).fetchone()
            if not session_version or session_version["auth_version"] != row["auth_version"]:
                return None
            return dict(row)

    def require_user(self, admin=False):
        user = self.get_session()
        if not user:
            self.send_json(401, {"error": "Faça login para continuar."})
            return None
        if admin and user["role"] != "admin":
            self.send_json(403, {"error": "Acesso restrito à administração."})
            return None
        return user

    def can_access_lead(self, db, lead_id, user):
        if user["role"] == "admin":
            return bool(db.execute("SELECT 1 FROM leads WHERE id = ?", (lead_id,)).fetchone())
        return bool(db.execute(
            "SELECT 1 FROM leads WHERE id = ? AND created_by = ?",
            (lead_id, user["id"]),
        ).fetchone())

    def do_GET(self):
        path = self.request_path
        if path == "/api/me":
            user = self.require_user()
            if user:
                with connect_db() as db:
                    db.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (int(time.time()), user["token_hash"]))
                    photo = db.execute("SELECT photo FROM users WHERE id = ?", (user["id"],)).fetchone()["photo"]
                self.send_json(200, {"user": {"id": user["id"], "name": user["name"], "username": user["username"], "email": user["email"], "photo": photo, "role": user["role"]}})
            return
        if path == "/api/users":
            user = self.require_user(admin=True)
            if not user:
                return
            with connect_db() as db:
                users = db.execute("SELECT id, name, username, email, role, active, approved, created_at FROM users ORDER BY lower(name)").fetchall()
                online = db.execute("SELECT COUNT(DISTINCT sessions.user_id) FROM sessions JOIN users ON users.id = sessions.user_id WHERE users.active = 1 AND sessions.expires_at > ? AND sessions.last_seen > ?", (int(time.time()), int(time.time()) - ONLINE_WINDOW_SECONDS)).fetchone()[0]
            self.send_json(200, {"users": [dict(item) for item in users], "capacity": "unlimited", "online": online, "currentUserId": user["id"]})
            return
        if path == "/api/agents":
            user = self.require_user()
            if not user:
                return
            with connect_db() as db:
                if user["role"] == "admin":
                    rows = db.execute(
                        "SELECT name FROM users WHERE role = 'member' AND active = 1 AND approved = 1 ORDER BY lower(name), id"
                    ).fetchall()
                else:
                    rows = db.execute(
                        "SELECT name FROM users WHERE id = ? AND role = 'member' AND active = 1 AND approved = 1",
                        (user["id"],),
                    ).fetchall()
            self.send_json(200, {"agents": [row["name"] for row in rows]})
            return
        if path == "/api/leads":
            user = self.require_user()
            if not user:
                return
            with connect_db() as db:
                if user["role"] == "admin":
                    rows = db.execute("SELECT data, updated_at FROM leads ORDER BY updated_at DESC, id DESC").fetchall()
                else:
                    rows = db.execute(
                        "SELECT data, updated_at FROM leads WHERE created_by = ? ORDER BY updated_at DESC, id DESC",
                        (user["id"],),
                    ).fetchall()
            self.send_json(200, {"leads": [{**json.loads(row["data"]), "updatedAt": row["updated_at"]} for row in rows]})
            return
        if path == "/api/appointments":
            user = self.require_user()
            if not user:
                return
            with connect_db() as db:
                if user["role"] == "admin":
                    rows = db.execute(
                        "SELECT appointments.id, appointments.lead_id, appointments.starts_at, appointments.details, leads.data "
                        "FROM appointments JOIN leads ON leads.id = appointments.lead_id "
                        "ORDER BY appointments.starts_at, appointments.id"
                    ).fetchall()
                else:
                    rows = db.execute(
                        "SELECT appointments.id, appointments.lead_id, appointments.starts_at, appointments.details, leads.data "
                        "FROM appointments JOIN leads ON leads.id = appointments.lead_id "
                        "WHERE leads.created_by = ? ORDER BY appointments.starts_at, appointments.id",
                        (user["id"],),
                    ).fetchall()
            appointments = []
            for row in rows:
                lead = json.loads(row["data"])
                appointments.append({
                    "id": row["id"],
                    "leadId": row["lead_id"],
                    "startsAt": row["starts_at"],
                    "details": row["details"],
                    "clientName": lead["name"],
                    "phone": lead.get("phone", ""),
                    "email": lead.get("email", ""),
                    "property": lead.get("property", ""),
                    "agent": lead.get("agent", ""),
                })
            self.send_json(200, {"appointments": appointments})
            return
        if path == "/api/owners":
            user = self.require_user()
            if not user:
                return
            with connect_db() as db:
                if user["role"] == "admin":
                    rows = db.execute("SELECT data, updated_at FROM owners ORDER BY updated_at DESC, id DESC").fetchall()
                else:
                    rows = db.execute(
                        "SELECT data, updated_at FROM owners WHERE created_by = ? ORDER BY updated_at DESC, id DESC",
                        (user["id"],),
                    ).fetchall()
            self.send_json(200, {"owners": [{**json.loads(row["data"]), "updatedAt": row["updated_at"]} for row in rows]})
            return
        lead_documents_prefix = "/api/leads/"
        if path.startswith(lead_documents_prefix) and path.endswith("/documents"):
            lead_id = unquote(path[len(lead_documents_prefix):-len("/documents")])
            self.list_lead_documents(lead_id)
            return
        document_prefix = "/api/lead-documents/"
        if path.startswith(document_prefix):
            self.send_lead_document(unquote(path[len(document_prefix):]))
            return
        if path in ("/", "/login"):
            if self.get_session():
                self.send_html_file("dashboard.html")
            else:
                self.send_html_file("login.html")
            return
        if path == "/cadastro":
            if self.get_session():
                self.send_response(302)
                self.send_header("Location", "/")
                self.end_headers()
            else:
                self.send_html_file("cadastro.html")
            return
        if path == "/recuperar-senha":
            self.send_html_file("recuperar-senha.html")
            return
        if path == "/redefinir-senha":
            self.send_html_file("redefinir-senha.html")
            return
        if path == "/admin":
            user = self.get_session()
            if not user:
                self.send_response(302)
                self.send_header("Location", "/")
                self.end_headers()
            elif user["role"] != "admin":
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self.send_html_file("admin.html")
            return
        if path == "/favicon.ico":
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_json(404, {"error": "Página não encontrada."})

    def do_POST(self):
        path = self.request_path
        if not self.request_is_same_origin():
            self.send_json(403, {"error": "Origem da solicitação inválida."})
            return
        if path == "/api/logout":
            self.logout()
            return
        if path == "/api/heartbeat":
            self.heartbeat()
            return
        lead_documents_prefix = "/api/leads/"
        if path.startswith(lead_documents_prefix) and path.endswith("/documents"):
            lead_id = unquote(path[len(lead_documents_prefix):-len("/documents")])
            self.upload_lead_document(lead_id)
            return
        data = self.read_json(1_000_000 if path == "/api/register" else 16_384)
        if not isinstance(data, dict):
            self.send_json(400, {"error": "Dados inválidos."})
            return
        if path == "/api/password-reset/request":
            self.request_password_reset(data)
        elif path == "/api/password-reset/confirm":
            self.confirm_password_reset(data)
        elif path == "/api/login":
            self.login(data)
        elif path == "/api/register":
            self.register_user(data)
        elif path == "/api/users":
            self.create_user(data)
        elif path == "/api/account/delete":
            self.delete_own_account(data)
        elif path == "/api/leads":
            self.create_lead(data)
        elif path == "/api/owners":
            self.create_owner(data)
        elif path == "/api/appointments":
            self.create_appointment(data)
        elif path == "/api/leads/seed":
            self.seed_leads(data)
        else:
            self.send_json(404, {"error": "Rota não encontrada."})

    def do_PATCH(self):
        path = self.request_path
        if not self.request_is_same_origin():
            self.send_json(403, {"error": "Origem da solicitação inválida."})
            return
        data = self.read_json(32_768 if path.startswith("/api/leads/") else 16_384)
        if not isinstance(data, dict):
            self.send_json(400, {"error": "Dados inválidos."})
            return
        if path.startswith("/api/users/"):
            self.update_user(unquote(path[len("/api/users/"):]), data)
        elif path.startswith("/api/appointments/"):
            self.update_appointment(unquote(path[len("/api/appointments/"):]), data)
        elif path.startswith("/api/leads/"):
            self.update_lead(unquote(path[len("/api/leads/"):]), data)
        else:
            self.send_json(404, {"error": "Rota não encontrada."})

    def do_DELETE(self):
        path = self.request_path
        if not self.request_is_same_origin():
            self.send_json(403, {"error": "Origem da solicitação inválida."})
            return
        document_prefix = "/api/lead-documents/"
        if path.startswith(document_prefix):
            self.delete_lead_document(unquote(path[len(document_prefix):]))
            return
        appointment_prefix = "/api/appointments/"
        if path.startswith(appointment_prefix):
            self.delete_appointment(unquote(path[len(appointment_prefix):]))
            return
        lead_prefix = "/api/leads/"
        if path.startswith(lead_prefix):
            self.delete_lead(unquote(path[len(lead_prefix):]))
            return
        owner_prefix = "/api/owners/"
        if path.startswith(owner_prefix):
            self.delete_owner(unquote(path[len(owner_prefix):]))
            return
        prefix = "/api/users/"
        if not path.startswith(prefix):
            self.send_json(404, {"error": "Rota não encontrada."})
            return
        actor = self.require_user(admin=True)
        if not actor:
            return
        user_id = unquote(path[len(prefix):])
        if not user_id.isdigit():
            self.send_json(400, {"error": "Usuário inválido."})
            return
        target_id = int(user_id)
        if target_id == actor["id"]:
            self.send_json(400, {"error": "Não é possível excluir a própria conta de administrador."})
            return
        with connect_db() as db:
            db.execute("BEGIN IMMEDIATE")
            target = db.execute("SELECT id, role, active, approved FROM users WHERE id = ?", (target_id,)).fetchone()
            if not target:
                self.send_json(404, {"error": "Usuário não encontrado."})
                return
            if target["role"] == "admin" and target["active"] and target["approved"]:
                remaining_admins = db.execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND active = 1 AND approved = 1 AND id != ?", (target_id,)).fetchone()[0]
                if remaining_admins == 0:
                    self.send_json(400, {"error": "Mantenha pelo menos um administrador ativo."})
                    return
            db.execute("DELETE FROM users WHERE id = ?", (target_id,))
        self.send_json(200, {"ok": True})

    def list_lead_documents(self, lead_id):
        user = self.require_user()
        if not user:
            return
        with connect_db() as db:
            if not self.can_access_lead(db, lead_id, user):
                self.send_json(404, {"error": "Lead não encontrada."})
                return
            rows = db.execute("SELECT id, name, mime_type, size, created_at FROM lead_documents WHERE lead_id = ? ORDER BY created_at DESC, id DESC", (lead_id,)).fetchall()
        self.send_json(200, {"documents": [dict(row) for row in rows]})

    def upload_lead_document(self, lead_id):
        user = self.require_user()
        if not user:
            return
        encoded_name = self.headers.get("X-File-Name", "")
        name = unquote(encoded_name).replace("\\", "/").rsplit("/", 1)[-1].strip()
        if not name or len(name) > 180:
            self.send_json(400, {"error": "Nome de arquivo inválido."})
            return
        extension = Path(name).suffix.lower()
        if extension not in (".jpg", ".jpeg", ".pdf"):
            self.send_json(400, {"error": "Envie somente arquivos JPG ou PDF."})
            return
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_json(400, {"error": "Tamanho do arquivo inválido."})
            return
        if content_length < 1:
            self.send_json(400, {"error": "O arquivo está vazio."})
            return
        if content_length > MAX_LEAD_DOCUMENT_BYTES:
            self.send_json(413, {"error": "Cada arquivo pode ter no máximo 10 MB."})
            return
        content = self.rfile.read(content_length)
        if len(content) != content_length:
            self.send_json(400, {"error": "Não foi possível receber o arquivo completo."})
            return
        if content.startswith(b"\xff\xd8\xff"):
            mime_type = "image/jpeg"
            valid_extension = extension in (".jpg", ".jpeg")
        elif content.startswith(b"%PDF-"):
            mime_type = "application/pdf"
            valid_extension = extension == ".pdf"
        else:
            self.send_json(400, {"error": "O conteúdo não corresponde a um JPG ou PDF válido."})
            return
        request_mime = self.headers.get("Content-Type", "").split(";", 1)[0].lower()
        if not valid_extension or request_mime not in (mime_type, "application/octet-stream"):
            self.send_json(400, {"error": "A extensão e o conteúdo do arquivo não correspondem."})
            return
        with connect_db() as db:
            db.execute("BEGIN IMMEDIATE")
            if not self.can_access_lead(db, lead_id, user):
                self.send_json(404, {"error": "Lead não encontrada."})
                return
            document_count = db.execute("SELECT COUNT(*) FROM lead_documents WHERE lead_id = ?", (lead_id,)).fetchone()[0]
            if document_count >= MAX_DOCUMENTS_PER_LEAD:
                self.send_json(400, {"error": "Cada lead pode ter no máximo 10 documentos."})
                return
            cursor = db.execute("INSERT INTO lead_documents(lead_id, name, mime_type, content, size, created_at) VALUES (?, ?, ?, ?, ?, ?)", (lead_id, name, mime_type, content, len(content), int(time.time())))
        self.send_json(201, {"document": {"id": cursor.lastrowid, "name": name, "mime_type": mime_type, "size": len(content)}})

    def send_lead_document(self, document_id):
        user = self.require_user()
        if not user:
            return
        if not document_id.isdigit():
            self.send_json(400, {"error": "Documento inválido."})
            return
        with connect_db() as db:
            row = db.execute("SELECT lead_id, name, mime_type, content FROM lead_documents WHERE id = ?", (int(document_id),)).fetchone()
        if not row:
            self.send_json(404, {"error": "Documento não encontrado."})
            return
        with connect_db() as db:
            if not self.can_access_lead(db, row["lead_id"], user):
                self.send_json(404, {"error": "Documento não encontrado."})
                return
        self.send_response(200)
        self.send_header("Content-Type", row["mime_type"])
        self.send_header("Content-Length", str(len(row["content"])))
        self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{quote(row['name'])}")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(row["content"])

    def delete_lead_document(self, document_id):
        user = self.require_user()
        if not user:
            return
        if not document_id.isdigit():
            self.send_json(400, {"error": "Documento inválido."})
            return
        with connect_db() as db:
            row = db.execute("SELECT lead_id FROM lead_documents WHERE id = ?", (int(document_id),)).fetchone()
            if not row or not self.can_access_lead(db, row["lead_id"], user):
                self.send_json(404, {"error": "Documento não encontrado."})
                return
            deleted = db.execute("DELETE FROM lead_documents WHERE id = ?", (int(document_id),)).rowcount
        if not deleted:
            self.send_json(404, {"error": "Documento não encontrado."})
            return
        self.send_json(200, {"ok": True})

    def delete_lead(self, lead_id):
        user = self.require_user()
        if not user:
            return
        if not lead_id or "/" in lead_id:
            self.send_json(400, {"error": "Lead inválida."})
            return
        with connect_db() as db:
            if user["role"] == "admin":
                deleted = db.execute("DELETE FROM leads WHERE id = ?", (lead_id,)).rowcount
            else:
                deleted = db.execute(
                    "DELETE FROM leads WHERE id = ? AND created_by = ?",
                    (lead_id, user["id"]),
                ).rowcount
        if not deleted:
            self.send_json(404, {"error": "Lead não encontrada."})
            return
        self.send_json(200, {"ok": True})

    def validate_appointment(self, data):
        lead_id = data.get("leadId")
        starts_at = data.get("startsAt")
        details = data.get("details", "")
        if not isinstance(lead_id, str) or not lead_id or len(lead_id) > 100 or "/" in lead_id:
            return None, "Selecione um cliente válido."
        if not isinstance(starts_at, str) or not starts_at or not valid_action_datetime(starts_at):
            return None, "Informe uma data e hora válidas para o agendamento."
        if not isinstance(details, str) or len(details.strip()) > 1000:
            return None, "As informações do agendamento devem ter até 1.000 caracteres."
        return {
            "lead_id": lead_id,
            "starts_at": starts_at,
            "details": details.strip(),
        }, None

    def create_appointment(self, data):
        user = self.require_user()
        if not user:
            return
        appointment, error = self.validate_appointment(data)
        if error:
            self.send_json(400, {"error": error})
            return
        appointment_id = secrets.token_urlsafe(12)
        with connect_db() as db:
            if not self.can_access_lead(db, appointment["lead_id"], user):
                self.send_json(404, {"error": "Cliente não encontrado."})
                return
            db.execute(
                "INSERT INTO appointments(id, lead_id, starts_at, details, created_at) VALUES (?, ?, ?, ?, ?)",
                (appointment_id, appointment["lead_id"], appointment["starts_at"], appointment["details"], int(time.time())),
            )
        self.send_json(201, {"appointment": {"id": appointment_id, **appointment}})

    def update_appointment(self, appointment_id, data):
        user = self.require_user()
        if not user:
            return
        if not appointment_id or "/" in appointment_id:
            self.send_json(400, {"error": "Agendamento inválido."})
            return
        appointment, error = self.validate_appointment(data)
        if error:
            self.send_json(400, {"error": error})
            return
        with connect_db() as db:
            if not self.can_access_lead(db, appointment["lead_id"], user):
                self.send_json(404, {"error": "Cliente não encontrado."})
                return
            if user["role"] != "admin" and not db.execute(
                "SELECT 1 FROM appointments JOIN leads ON leads.id = appointments.lead_id "
                "WHERE appointments.id = ? AND leads.created_by = ?",
                (appointment_id, user["id"]),
            ).fetchone():
                self.send_json(404, {"error": "Agendamento não encontrado."})
                return
            updated = db.execute(
                "UPDATE appointments SET lead_id = ?, starts_at = ?, details = ? WHERE id = ?",
                (appointment["lead_id"], appointment["starts_at"], appointment["details"], appointment_id),
            ).rowcount
        if not updated:
            self.send_json(404, {"error": "Agendamento não encontrado."})
            return
        self.send_json(200, {"ok": True})

    def delete_appointment(self, appointment_id):
        user = self.require_user()
        if not user:
            return
        if not appointment_id or "/" in appointment_id:
            self.send_json(400, {"error": "Agendamento inválido."})
            return
        with connect_db() as db:
            if user["role"] == "admin":
                deleted = db.execute("DELETE FROM appointments WHERE id = ?", (appointment_id,)).rowcount
            else:
                deleted = db.execute(
                    "DELETE FROM appointments WHERE id = ? AND EXISTS ("
                    "SELECT 1 FROM leads WHERE leads.id = appointments.lead_id AND leads.created_by = ?)",
                    (appointment_id, user["id"]),
                ).rowcount
        if not deleted:
            self.send_json(404, {"error": "Agendamento não encontrado."})
            return
        self.send_json(200, {"ok": True})

    def delete_owner(self, owner_id):
        user = self.require_user()
        if not user:
            return
        if not owner_id:
            self.send_json(400, {"error": "Proprietário inválido."})
            return
        with connect_db() as db:
            if user["role"] == "admin":
                deleted = db.execute("DELETE FROM owners WHERE id = ?", (owner_id,)).rowcount
            else:
                deleted = db.execute(
                    "DELETE FROM owners WHERE id = ? AND created_by = ?",
                    (owner_id, user["id"]),
                ).rowcount
        if not deleted:
            self.send_json(404, {"error": "Proprietário não encontrado."})
            return
        self.send_json(200, {"ok": True})

    def create_lead(self, data):
        user = self.require_user()
        if not user:
            return
        lead = self.validate_lead(data)
        if not lead:
            return
        lead["id"] = secrets.token_urlsafe(12)
        lead["updated"] = "Agora"
        with connect_db() as db:
            db.execute(
                "INSERT INTO leads(id, data, updated_at, created_by) VALUES (?, ?, ?, ?)",
                (lead["id"], json.dumps(lead, ensure_ascii=False), int(time.time()), user["id"]),
            )
        self.send_json(201, {"lead": lead})

    def create_owner(self, data):
        user = self.require_user()
        if not user:
            return
        owner = self.validate_owner(data)
        if not owner:
            return
        owner["id"] = secrets.token_urlsafe(12)
        owner["updated"] = "Agora"
        with connect_db() as db:
            db.execute(
                "INSERT INTO owners(id, data, updated_at, created_by) VALUES (?, ?, ?, ?)",
                (owner["id"], json.dumps(owner, ensure_ascii=False), int(time.time()), user["id"]),
            )
        self.send_json(201, {"owner": owner})

    def seed_leads(self, data):
        user = self.require_user(admin=True)
        if not user:
            return
        seeds = data.get("leads") if isinstance(data, dict) else None
        if not isinstance(seeds, list) or len(seeds) > 100:
            self.send_json(400, {"error": "Dados iniciais inválidos."})
            return
        seeded = False
        with connect_db() as db:
            db.execute("BEGIN IMMEDIATE")
            count = db.execute("SELECT COUNT(*) FROM leads").fetchone()[0]
            if count == 0:
                now = int(time.time())
                for lead_data in seeds:
                    if not isinstance(lead_data, dict):
                        continue
                    lead = self.validate_lead(lead_data, respond=False)
                    if not lead:
                        continue
                    lead["id"] = secrets.token_urlsafe(12)
                    lead["updated"] = str(lead_data.get("updated", "Recente"))[:60]
                    db.execute(
                        "INSERT INTO leads(id, data, updated_at, created_by) VALUES (?, ?, ?, ?)",
                        (lead["id"], json.dumps(lead, ensure_ascii=False), now, user["id"]),
                    )
                seeded = True
        with connect_db() as db:
            rows = db.execute("SELECT data, updated_at FROM leads ORDER BY updated_at DESC, id DESC").fetchall()
        self.send_json(200, {"leads": [{**json.loads(row["data"]), "updatedAt": row["updated_at"]} for row in rows], "seeded": seeded})

    def validate_lead(self, data, respond=True):
        stages = ("Lead", "Atendimento", "Agendamento", "Visita", "Proposta", "Venda concretizada", "Venda perdida")
        if not isinstance(data, dict):
            if respond:
                self.send_json(400, {"error": "Dados da lead inválidos."})
            return None
        name = str(data.get("name", "")).strip()[:100]
        phone = str(data.get("phone", "")).strip()[:40]
        next_action_at = data.get("nextActionAt", "") or ""
        stage = data.get("stage", "Lead")
        value = data.get("value", 0)
        if len(name.split()) < 2:
            if respond:
                self.send_json(400, {"error": "Informe o nome completo, com nome e sobrenome."})
            return None
        phone_digits = re.sub(r"\D", "", phone)
        if not 8 <= len(phone_digits) <= 15:
            if respond:
                self.send_json(400, {"error": "Informe um telefone válido com 8 a 15 dígitos."})
            return None
        if stage not in stages:
            if respond:
                self.send_json(400, {"error": "Informe uma etapa válida."})
            return None
        if not valid_action_datetime(next_action_at):
            if respond:
                self.send_json(400, {"error": "Informe uma data e hora válidas para a próxima ação."})
            return None
        try:
            value = max(0, min(float(value or 0), 1_000_000_000_000))
        except (TypeError, ValueError):
            if respond:
                self.send_json(400, {"error": "Valor estimado inválido."})
            return None
        return {
            "name": name,
            "phone": phone,
            "email": str(data.get("email", ""))[:254],
            "property": str(data.get("property", ""))[:200],
            "value": value,
            "stage": stage,
            "agent": str(data.get("agent", ""))[:100],
            "priority": str(data.get("priority", "Normal"))[:30],
            "nextAction": str(data.get("nextAction", ""))[:200],
            "nextActionAt": next_action_at,
            "notes": str(data.get("notes", ""))[:5000],
            "source": str(data.get("source", "Contato direto"))[:100],
        }

    def validate_owner(self, data, respond=True):
        if not isinstance(data, dict):
            if respond:
                self.send_json(400, {"error": "Dados do proprietário inválidos."})
            return None
        name = str(data.get("name", "")).strip()[:100]
        phone = str(data.get("phone", "")).strip()[:40]
        email = str(data.get("email", "")).strip().lower()[:254]
        notes = str(data.get("notes", "")).strip()[:5000]
        if len(name.split()) < 2:
            if respond:
                self.send_json(400, {"error": "Informe o nome completo do proprietário."})
            return None
        phone_digits = re.sub(r"\D", "", phone)
        if not 8 <= len(phone_digits) <= 15:
            if respond:
                self.send_json(400, {"error": "Informe um telefone válido para o proprietário."})
            return None
        if email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            if respond:
                self.send_json(400, {"error": "Informe um e-mail válido para o proprietário."})
            return None

        raw_properties = data.get("properties")
        legacy_property = raw_properties is None
        if legacy_property:
            raw_properties = [{
                "property": data.get("property", ""),
                "value": data.get("value", 0),
                "status": data.get("status", "Disponível"),
                "address": data.get("address", ""),
                "city": data.get("city", ""),
            }]
        if not isinstance(raw_properties, list) or not raw_properties:
            if respond:
                self.send_json(400, {"error": "Cadastre ao menos um imóvel para o proprietário."})
            return None
        properties = []
        legacy_statuses = {"Disponível", "Indisponível", "Reservado", "Vendido", "Em negociação"}
        for raw_property in raw_properties:
            if not isinstance(raw_property, dict):
                if respond:
                    self.send_json(400, {"error": "Dados de imóvel inválidos."})
                return None
            property_name = str(raw_property.get("property", "")).strip()[:200]
            if len(property_name) < 3:
                if respond:
                    self.send_json(400, {"error": "Informe a descrição de cada imóvel."})
                return None
            try:
                value = max(0, min(float(raw_property.get("value", 0) or 0), 1_000_000_000_000))
            except (TypeError, ValueError):
                if respond:
                    self.send_json(400, {"error": "Valor do imóvel inválido."})
                return None
            status = str(raw_property.get("status", "Disponível")).strip()
            valid_statuses = legacy_statuses if legacy_property else {"Disponível", "Indisponível"}
            if status not in valid_statuses:
                if respond:
                    self.send_json(400, {"error": "Selecione Disponível ou Indisponível para cada imóvel."})
                return None
            properties.append({
                "property": property_name,
                "value": value,
                "status": status,
                "address": str(raw_property.get("address", "")).strip()[:200],
                "city": str(raw_property.get("city", "")).strip()[:80],
            })
        first_property = properties[0]
        return {
            "name": name,
            "phone": phone,
            "email": email,
            "properties": properties,
            "property": first_property["property"],
            "address": first_property["address"],
            "city": first_property["city"],
            "value": first_property["value"],
            "status": first_property["status"],
            "notes": notes,
            "source": "Cadastro do proprietário",
        }

    def update_lead(self, lead_id, data):
        user = self.require_user()
        if not user:
            return
        stages = ("Lead", "Atendimento", "Agendamento", "Visita", "Proposta", "Venda concretizada", "Venda perdida")
        if "stage" in data and data["stage"] not in stages:
            self.send_json(400, {"error": "Etapa inválida."})
            return
        if "notes" in data and (not isinstance(data["notes"], str) or len(data["notes"]) > 5000):
            self.send_json(400, {"error": "As anotações devem ter até 5.000 caracteres."})
            return
        if "nextAction" in data and (not isinstance(data["nextAction"], str) or len(data["nextAction"]) > 200):
            self.send_json(400, {"error": "A próxima ação deve ter até 200 caracteres."})
            return
        if "nextActionAt" in data and not valid_action_datetime(data["nextActionAt"]):
            self.send_json(400, {"error": "Informe uma data e hora válidas para a próxima ação."})
            return
        if not any(field in data for field in ("stage", "notes", "nextAction", "nextActionAt")):
            self.send_json(400, {"error": "Nenhuma alteração informada."})
            return
        with connect_db() as db:
            if user["role"] == "admin":
                row = db.execute("SELECT data FROM leads WHERE id = ?", (lead_id,)).fetchone()
            else:
                row = db.execute(
                    "SELECT data FROM leads WHERE id = ? AND created_by = ?",
                    (lead_id, user["id"]),
                ).fetchone()
            if not row:
                self.send_json(404, {"error": "Lead não encontrada."})
                return
            lead = json.loads(row["data"])
            if "stage" in data:
                lead["stage"] = data["stage"]
            if "notes" in data:
                lead["notes"] = data["notes"].strip()
            if "nextAction" in data:
                lead["nextAction"] = data["nextAction"].strip()
            if "nextActionAt" in data:
                lead["nextActionAt"] = data["nextActionAt"]
            lead["updated"] = "Agora"
            db.execute("UPDATE leads SET data = ?, updated_at = ? WHERE id = ?", (json.dumps(lead, ensure_ascii=False), int(time.time()), lead_id))
        self.send_json(200, {"lead": lead})

    def login(self, data):
        username = str(data.get("username", "")).strip().lower()[:80]
        password = str(data.get("password", ""))[:256]
        address = self.client_address[0]
        now = int(time.time())
        with connect_db() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM login_attempts WHERE attempted_at < ?", (now - 900,))
            attempts = db.execute("SELECT COUNT(*) FROM login_attempts WHERE address = ? AND username = ?", (address, username)).fetchone()[0]
            if attempts >= 5:
                self.send_json(429, {"error": "Muitas tentativas. Aguarde 15 minutos e tente novamente."})
                return
            row = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            if not row or not verify_password(password, row["password_hash"]):
                db.execute("INSERT INTO login_attempts(address, username, attempted_at) VALUES (?, ?, ?)", (address, username, now))
                self.send_json(401, {"error": "Usuário ou senha incorretos."})
                return
            if not row["approved"]:
                self.send_json(403, {"error": "Cadastro aguardando aprovação do administrador."})
                return
            if not row["active"]:
                self.send_json(403, {"error": "Esta conta está desativada. Fale com o administrador."})
                return
            db.execute("DELETE FROM login_attempts WHERE address = ? AND username = ?", (address, username))
            token = secrets.token_urlsafe(32)
            db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
            db.execute("INSERT INTO sessions(token_hash, user_id, auth_version, expires_at, last_seen) VALUES (?, ?, ?, ?, ?)", (token_digest(token), row["id"], row["auth_version"], now + SESSION_SECONDS, now))
        cookie = f"{COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/"
        if HTTPS_ONLY:
            cookie += "; Secure"
        self.send_json(200, {"user": {"name": row["name"], "role": row["role"]}}, {"Set-Cookie": cookie})

    def logout(self):
        user = self.get_session()
        if user:
            try:
                parsed = cookies.SimpleCookie(self.headers.get("Cookie", ""))
                token = parsed[COOKIE_NAME].value
                with connect_db() as db:
                    db.execute("DELETE FROM sessions WHERE token_hash = ?", (token_digest(token),))
            except (KeyError, cookies.CookieError):
                pass
        cookie = f"{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0" + ("; Secure" if HTTPS_ONLY else "")
        self.send_json(200, {"ok": True}, {"Set-Cookie": cookie})

    def request_password_reset(self, data):
        email = str(data.get("email", "")).strip().lower()[:254]
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            self.send_json(400, {"error": "Informe um e-mail válido."})
            return

        try:
            smtp_config = password_reset_smtp_config()
        except RuntimeError as error:
            logger.error("Password reset email configuration error: %s", error)
            self.send_json(503, {"error": "A recuperação por e-mail está temporariamente indisponível. Solicite ajuda ao administrador."})
            return
        if smtp_config is None:
            logger.error("Password reset email is unavailable because SMTP is not configured.")
            self.send_json(503, {"error": "A recuperação por e-mail está temporariamente indisponível. Solicite ajuda ao administrador."})
            return

        now = int(time.time())
        address = self.client_address[0][:80]
        email_hash = hashlib.sha256(email.encode("utf-8")).hexdigest()
        reset_token = None
        with connect_db() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM password_reset_attempts WHERE attempted_at < ?", (now - 86_400,))
            db.execute("DELETE FROM password_reset_tokens WHERE expires_at <= ?", (now,))
            address_attempts = db.execute(
                "SELECT COUNT(*) FROM password_reset_attempts WHERE address = ? AND attempted_at > ?",
                (address, now - 900),
            ).fetchone()[0]
            email_attempts = db.execute(
                "SELECT COUNT(*) FROM password_reset_attempts WHERE email_hash = ? AND attempted_at > ?",
                (email_hash, now - 900),
            ).fetchone()[0]
            if address_attempts >= 20 or email_attempts >= 3:
                self.send_json(200, {"ok": True, "message": PASSWORD_RESET_MESSAGE})
                return

            db.execute(
                "INSERT INTO password_reset_attempts(address, email_hash, attempted_at) VALUES (?, ?, ?)",
                (address, email_hash, now),
            )
            account = db.execute(
                "SELECT id, email FROM users WHERE lower(email) = ? AND active = 1 AND approved = 1 LIMIT 1",
                (email,),
            ).fetchone()
            if account:
                db.execute("DELETE FROM password_reset_tokens WHERE user_id = ?", (account["id"],))
                reset_token = secrets.token_urlsafe(32)
                db.execute(
                    "INSERT INTO password_reset_tokens(token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
                    (token_digest(reset_token), account["id"], now + PASSWORD_RESET_SECONDS, now),
                )

        if reset_token and account:
            try:
                send_password_reset_email(smtp_config, account["email"], reset_token)
            except (OSError, smtplib.SMTPException):
                logger.exception("Password reset email delivery failed.")
                with connect_db() as db:
                    db.execute("DELETE FROM password_reset_tokens WHERE token_hash = ?", (token_digest(reset_token),))

        self.send_json(200, {"ok": True, "message": PASSWORD_RESET_MESSAGE})

    def confirm_password_reset(self, data):
        token = str(data.get("token", ""))
        password = str(data.get("password", ""))
        if not re.fullmatch(r"[A-Za-z0-9_-]{40,64}", token):
            self.send_json(400, {"error": "Link de redefinição inválido ou expirado."})
            return
        if not 12 <= len(password) <= 256:
            self.send_json(400, {"error": "A senha deve ter entre 12 e 256 caracteres."})
            return

        now = int(time.time())
        token_hash = token_digest(token)
        with connect_db() as db:
            db.execute("BEGIN IMMEDIATE")
            reset = db.execute(
                """SELECT password_reset_tokens.user_id
                   FROM password_reset_tokens
                   JOIN users ON users.id = password_reset_tokens.user_id
                   WHERE password_reset_tokens.token_hash = ?
                     AND password_reset_tokens.expires_at > ?
                     AND users.active = 1
                     AND users.approved = 1""",
                (token_hash, now),
            ).fetchone()
            if not reset:
                self.send_json(400, {"error": "Link de redefinição inválido ou expirado."})
                return

            db.execute(
                "UPDATE users SET password_hash = ?, auth_version = auth_version + 1 WHERE id = ?",
                (hash_password(password), reset["user_id"]),
            )
            db.execute("DELETE FROM sessions WHERE user_id = ?", (reset["user_id"],))
            db.execute("DELETE FROM password_reset_tokens WHERE user_id = ?", (reset["user_id"],))

        self.send_json(200, {"ok": True, "message": "Senha redefinida. Entre usando sua nova senha."})

    def heartbeat(self):
        user = self.require_user()
        if not user:
            return
        with connect_db() as db:
            db.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (int(time.time()), user["token_hash"]))
        self.send_json(200, {"ok": True})

    def delete_own_account(self, data):
        user = self.require_user()
        if not user:
            return
        password = str(data.get("password", ""))[:256]
        cookie = f"{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0" + ("; Secure" if HTTPS_ONLY else "")
        with connect_db() as db:
            db.execute("BEGIN IMMEDIATE")
            account = db.execute("SELECT password_hash, role, active FROM users WHERE id = ?", (user["id"],)).fetchone()
            if not account or not verify_password(password, account["password_hash"]):
                self.send_json(401, {"error": "Senha incorreta."})
                return
            if account["role"] == "admin" and account["active"]:
                active_admins = db.execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND active = 1").fetchone()[0]
                if active_admins <= 1:
                    self.send_json(409, {"error": "Não é possível excluir o último administrador ativo."})
                    return
            db.execute("UPDATE users SET active = 0, auth_version = auth_version + 1 WHERE id = ?", (user["id"],))
            db.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))
        self.send_json(200, {"ok": True}, {"Set-Cookie": cookie})

    def create_user(self, data):
        actor = self.require_user(admin=True)
        if not actor:
            return
        name = str(data.get("name", "")).strip()[:100]
        username = str(data.get("username", "")).strip().lower()
        email = str(data.get("email", "")).strip().lower()[:254]
        password = str(data.get("password", ""))
        role = data.get("role", "member")
        if not name or not 3 <= len(username) <= 80 or any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789._-" for ch in username):
            self.send_json(400, {"error": "Informe nome e usuário válido (letras, números, ponto, hífen ou sublinhado)."})
            return
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            self.send_json(400, {"error": "Informe um e-mail válido para recuperação de senha."})
            return
        if not 12 <= len(password) <= 256:
            self.send_json(400, {"error": "A senha deve ter entre 12 e 256 caracteres."})
            return
        if role not in ("admin", "member"):
            self.send_json(400, {"error": "Perfil inválido."})
            return
        try:
            with connect_db() as db:
                db.execute("BEGIN IMMEDIATE")
                existing_email = db.execute(
                    "SELECT 1 FROM users WHERE lower(email) = ? LIMIT 1",
                    (email,),
                ).fetchone()
                if existing_email:
                    self.send_json(409, {"error": "Este e-mail já está cadastrado."})
                    return
                cursor = db.execute(
                    "INSERT INTO users(name, username, email, password_hash, role) VALUES (?, ?, ?, ?, ?)",
                    (name, username, email, hash_password(password), role),
                )
                user_id = cursor.lastrowid
        except integrity_errors():
            self.send_json(409, {"error": "Este usuário já existe."})
            return
        self.send_json(201, {"user": {"id": user_id, "name": name, "username": username, "email": email, "role": role, "active": 1}})

    def register_user(self, data):
        name = str(data.get("name", "")).strip()[:100]
        username = str(data.get("username", "")).strip().lower()
        email = str(data.get("email", "")).strip().lower()[:254]
        password = str(data.get("password", ""))
        photo = validate_profile_photo(data.get("photo", ""))
        if not name or not 3 <= len(username) <= 80 or any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789._-" for ch in username):
            self.send_json(400, {"error": "Informe nome e usuário válido (letras, números, ponto, hífen ou sublinhado)."})
            return
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            self.send_json(400, {"error": "Informe um e-mail válido."})
            return
        if photo is None:
            self.send_json(400, {"error": "Envie uma foto PNG, JPEG ou WebP de até 512 KB."})
            return
        if not 12 <= len(password) <= 256:
            self.send_json(400, {"error": "A senha deve ter entre 12 e 256 caracteres."})
            return
        try:
            with connect_db() as db:
                db.execute("BEGIN IMMEDIATE")
                existing_email = db.execute(
                    "SELECT 1 FROM users WHERE lower(email) = ? LIMIT 1",
                    (email,),
                ).fetchone()
                if existing_email:
                    self.send_json(409, {"error": "Este e-mail já está cadastrado."})
                    return
                cursor = db.execute("INSERT INTO users(name, username, email, photo, password_hash, role, active, approved) VALUES (?, ?, ?, ?, ?, 'member', 0, 0)", (name, username, email, photo, hash_password(password)))
                user_id = cursor.lastrowid
        except integrity_errors():
            self.send_json(409, {"error": "Este usuário já existe."})
            return
        self.send_json(201, {"user": {"id": user_id, "name": name, "username": username, "email": email, "role": "member", "active": 0, "approved": 0}})

    def update_user(self, user_id, data):
        actor = self.require_user(admin=True)
        if not actor:
            return
        if not user_id.isdigit():
            self.send_json(400, {"error": "Usuário inválido."})
            return
        target_id = int(user_id)
        if target_id == actor["id"]:
            self.send_json(400, {"error": "Não é possível alterar o próprio acesso por esta tela."})
            return
        with connect_db() as db:
            db.execute("BEGIN IMMEDIATE")
            target = db.execute("SELECT id, role, active, approved FROM users WHERE id = ?", (target_id,)).fetchone()
            if not target:
                self.send_json(404, {"error": "Usuário não encontrado."})
                return
            if data.get("approved") is True:
                if target["approved"]:
                    self.send_json(400, {"error": "Este cadastro já foi aprovado."})
                    return
                db.execute("UPDATE users SET approved = 1, active = 1, auth_version = auth_version + 1 WHERE id = ?", (target_id,))
                db.execute("DELETE FROM sessions WHERE user_id = ?", (target_id,))
            elif "active" in data:
                active = 1 if data["active"] else 0
                if not active and target["role"] == "admin" and target["active"]:
                    count = db.execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND active = 1").fetchone()[0]
                    if count <= 1:
                        self.send_json(400, {"error": "Mantenha pelo menos um administrador ativo."})
                        return
                db.execute("UPDATE users SET active = ?, auth_version = auth_version + 1 WHERE id = ?", (active, target_id))
                if not active:
                    db.execute("DELETE FROM sessions WHERE user_id = ?", (target_id,))
                    db.execute("DELETE FROM password_reset_tokens WHERE user_id = ?", (target_id,))
            elif "password" in data:
                password = str(data["password"])
                if not 12 <= len(password) <= 256:
                    self.send_json(400, {"error": "A senha deve ter entre 12 e 256 caracteres."})
                    return
                db.execute("UPDATE users SET password_hash = ?, auth_version = auth_version + 1 WHERE id = ?", (hash_password(password), target_id))
                db.execute("DELETE FROM sessions WHERE user_id = ?", (target_id,))
                db.execute("DELETE FROM password_reset_tokens WHERE user_id = ?", (target_id,))
            else:
                self.send_json(400, {"error": "Nenhuma alteração informada."})
                return
        self.send_json(200, {"ok": True})


def main():
    initialize_db()
    server = CRMServer((HOST, PORT), CRMHandler)
    print(f"Casa Norte CRM disponível em http://{HOST}:{PORT}")
    if HOST == "127.0.0.1":
        print("Acesso local ativo. Para equipe na rede, configure HTTPS antes de expor o servidor.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServidor encerrado.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()