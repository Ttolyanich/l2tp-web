import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import string
import time
from datetime import datetime, timedelta
from functools import wraps
from urllib.parse import urlparse

import requests
import urllib3
from dotenv import load_dotenv
from flask import Flask, abort, jsonify, redirect, render_template, request, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix

from l2tp_manager import (
    ALLOWED_DEVICE_TYPES,
    L2TPManager,
    _atomic_write,
    is_pppd_process,
    validate_description,
    validate_interface_name,
    validate_password,
    validate_pid,
    validate_static_ip,
    validate_username,
)

# Load environment variables
load_dotenv()

CONFIG_PATH = os.getenv("L2TP_WEB_CONFIG", "/app/data/config.json")
DEFAULT_SECRET_PLACEHOLDERS = {
    "",
    "default-secret-key-32-chars-long-please-change",
    "default-secret-key-change-me-please",
}
ALLOWED_ROLES = {"admin", "employee"}

config = {
    "auth_mode": "central",  # "central" (SSO / CA) or "standalone"
    "standalone_admin_user": "admin",
    "standalone_admin_password": "admin123",
    "secret_key": "default-secret-key-32-chars-long-please-change",
    "central_auth_url": "http://127.0.0.1:5001",
    "node_api_token": "default-token",
    "node_name": os.getenv("NODE_NAME", socket.gethostname()),
    "bind_host": "0.0.0.0",
    "bind_port": 5000,
    "verify_ssl": True,
    "public_ip": os.getenv("PUBLIC_IP", ""),
    "ip_pool_start": os.getenv("IP_POOL_START", "10.18.15.1"),
    "ip_pool_end": os.getenv("IP_POOL_END", "10.18.15.254"),
    "local_tunnel_ip": os.getenv("LOCAL_TUNNEL_IP", "10.18.12.1"),
    "local_ip": os.getenv("LOCAL_TUNNEL_IP", "10.18.12.1"),
    "netmask": os.getenv("L2TP_NETMASK", "255.255.255.0"),
    "database_path": os.getenv("DATABASE_PATH", "/app/data/node.db"),
    "admin_users": [],
    "admin_group": "VPN_Admins",
}

if os.path.exists(CONFIG_PATH):
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            file_config = json.load(f)
            if isinstance(file_config, dict):
                if "bind_port" in file_config:
                    file_config["bind_port"] = int(file_config["bind_port"])
                if "verify_ssl" in file_config and isinstance(file_config["verify_ssl"], str):
                    file_config["verify_ssl"] = file_config["verify_ssl"].lower() == "true"
                config.update(file_config)
    except Exception as e:
        print(f"Error loading config: {e}")

# Support environment variables (.env / Docker)
if os.getenv("AUTH_MODE"):
    config["auth_mode"] = os.getenv("AUTH_MODE").lower().strip()
if os.getenv("STANDALONE_ADMIN_USER"):
    config["standalone_admin_user"] = os.getenv("STANDALONE_ADMIN_USER").strip()
if os.getenv("STANDALONE_ADMIN_PASSWORD"):
    config["standalone_admin_password"] = os.getenv("STANDALONE_ADMIN_PASSWORD")
if os.getenv("SECRET_KEY"):
    config["secret_key"] = os.getenv("SECRET_KEY")
if os.getenv("CENTRAL_AUTH_URL"):
    config["central_auth_url"] = os.getenv("CENTRAL_AUTH_URL")
if os.getenv("NODE_API_TOKEN"):
    config["node_api_token"] = os.getenv("NODE_API_TOKEN")
if os.getenv("NODE_NAME"):
    config["node_name"] = os.getenv("NODE_NAME")
if os.getenv("BIND_HOST"):
    config["bind_host"] = os.getenv("BIND_HOST")
if os.getenv("BIND_PORT"):
    config["bind_port"] = int(os.getenv("BIND_PORT"))
if os.getenv("VERIFY_SSL"):
    config["verify_ssl"] = os.getenv("VERIFY_SSL").lower() in ("true", "1", "yes")
if os.getenv("PUBLIC_IP"):
    config["public_ip"] = os.getenv("PUBLIC_IP").strip()
if os.getenv("DATABASE_PATH"):
    config["database_path"] = os.getenv("DATABASE_PATH").strip()
if os.getenv("IP_POOL_START"):
    config["ip_pool_start"] = os.getenv("IP_POOL_START").strip()
if os.getenv("IP_POOL_END"):
    config["ip_pool_end"] = os.getenv("IP_POOL_END").strip()
if os.getenv("LOCAL_TUNNEL_IP"):
    config["local_tunnel_ip"] = os.getenv("LOCAL_TUNNEL_IP").strip()
    config["local_ip"] = config["local_tunnel_ip"]

if not config.get("verify_ssl", True):
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Admin users list from .env
admin_users_raw = os.getenv("ADMIN_USERS") or os.getenv("L2TP_ADMIN_USERS") or ""
if admin_users_raw:
    config["admin_users"] = [u.strip().lower() for u in admin_users_raw.split(",") if u.strip()]
elif isinstance(config.get("admin_users"), str):
    config["admin_users"] = [u.strip().lower() for u in config["admin_users"].split(",") if u.strip()]
elif isinstance(config.get("admin_users"), list):
    config["admin_users"] = [str(u).strip().lower() for u in config["admin_users"] if str(u).strip()]

if os.getenv("ADMIN_GROUP"):
    config["admin_group"] = os.getenv("ADMIN_GROUP").strip()
elif os.getenv("L2TP_ADMIN_GROUP"):
    config["admin_group"] = os.getenv("L2TP_ADMIN_GROUP").strip()

# Auto-generate and atomically persist 256-bit secret_key with 0600 permissions
if config.get("secret_key") in DEFAULT_SECRET_PLACEHOLDERS:
    config["secret_key"] = secrets.token_hex(32)
    try:
        _atomic_write(CONFIG_PATH, json.dumps(config, indent=4, ensure_ascii=False), mode=0o600)
    except Exception as e:
        print(f"Warning: Could not persist generated secret_key: {e}")

# Optional public IP auto-detection (disabled by default during local tests/offline runs)
if not config.get("public_ip") and str(os.getenv("AUTO_DETECT_PUBLIC_IP", "false")).lower() in ("true", "1", "yes"):
    try:
        r = requests.get("https://api.ipify.org", timeout=3)
        if r.status_code == 200:
            config["public_ip"] = r.text.strip()
    except Exception:
        pass

SESSION_LIFETIME_HOURS = max(1, min(168, int(os.getenv("SESSION_LIFETIME_HOURS", "12"))))
TRUST_PROXY = str(os.getenv("TRUST_PROXY", "true")).lower() in ("true", "1", "yes")

app = Flask(__name__)
app.secret_key = config["secret_key"]
app.config["PREFERRED_URL_SCHEME"] = os.getenv("PREFERRED_URL_SCHEME", "https")
if TRUST_PROXY:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1, x_prefix=1)

app.config.update(
    SESSION_COOKIE_NAME=os.getenv("SESSION_COOKIE_NAME", "l2tp_session"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=str(os.getenv("SESSION_COOKIE_SECURE", "false")).lower() == "true",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=SESSION_LIFETIME_HOURS),
    MAX_CONTENT_LENGTH=int(os.getenv("MAX_CONTENT_LENGTH", 2 * 1024 * 1024)),
)

manager = L2TPManager(data_dir=os.path.dirname(config["database_path"]) or ".")


# ==============================================================================
# Security Helpers: CSRF, Input Parsing, Headers
# ==============================================================================
def get_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


@app.context_processor
def inject_security_context():
    return {"csrf_token": get_csrf_token()}


def sanitize_log_text(value, max_len=256):
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    cleaned = value.replace("\r", " ").replace("\n", " ").replace("\x00", "").strip()
    return cleaned[:max_len]


def get_json_dict():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None
    return data


def get_str_field(data, key, default="", max_len=256, strip=True):
    if key not in data or data.get(key) is None:
        return default
    val = data.get(key)
    if not isinstance(val, str):
        return None
    if strip:
        val = val.strip()
    if len(val) > max_len:
        return None
    return val


def get_positive_int_field(data, key):
    val = data.get(key)
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val if val > 0 else None
    if isinstance(val, str) and val.strip().isdigit():
        num = int(val.strip())
        return num if num > 0 else None
    return None


@app.before_request
def enforce_csrf_and_origin():
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return None

    expected_host = (request.host or "").lower()
    origin = request.headers.get("Origin")
    if origin:
        parsed = urlparse(origin)
        if not parsed.netloc or parsed.netloc.lower() != expected_host:
            return jsonify({"error": "Недопустимый источник запроса (Origin)"}), 403
    else:
        referer = request.headers.get("Referer")
        if referer:
            parsed = urlparse(referer)
            if not parsed.netloc or parsed.netloc.lower() != expected_host:
                return jsonify({"error": "Недопустимый источник запроса (Referer)"}), 403

    expected_token = session.get("csrf_token")
    provided_token = request.headers.get("X-CSRF-Token")
    if (
        not expected_token
        or not isinstance(provided_token, str)
        or not hmac.compare_digest(provided_token, str(expected_token))
    ):
        return jsonify({"error": "Ошибка проверки CSRF-токена. Обновите страницу и повторите попытку."}), 403
    return None


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "font-src 'self'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none';"
    )
    response.headers.pop("X-XSS-Protection", None)
    return response


# ==============================================================================
# Database Initialization & Management (Unified SQLite WAL)
# ==============================================================================
def get_db_connection():
    db_path = config["database_path"]
    db_dir = os.path.dirname(db_path)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.row_factory = sqlite3.Row
    return conn


# Backwards-compatible alias for helper scripts
get_db = get_db_connection


def init_db():
    conn = get_db_connection()
    try:
        cursor = conn.cursor()

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS clients (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                assigned_ip TEXT UNIQUE NOT NULL,
                description TEXT,
                device_type TEXT DEFAULT 'synology',
                enabled INTEGER DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_connected TIMESTAMP
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                role TEXT NOT NULL DEFAULT 'employee',
                display_name TEXT,
                auth_source TEXT NOT NULL DEFAULT 'central',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT,
                action TEXT NOT NULL,
                details TEXT,
                ip_address TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS rate_limits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rate_key TEXT NOT NULL,
                attempt_time REAL NOT NULL
            )
            """
        )
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_rate_key_time ON rate_limits(rate_key, attempt_time)")

        conn.commit()
    finally:
        conn.close()


init_db()


# ==============================================================================
# Helpers: Audit, Rate Limiting, RBAC & Session Refresh
# ==============================================================================
def log_action(username, action, details):
    safe_user = sanitize_log_text(username or "anonymous", max_len=64) or "anonymous"
    safe_action = sanitize_log_text(action, max_len=64)
    safe_details = sanitize_log_text(details, max_len=500)
    ip = sanitize_log_text(request.remote_addr if request else "system", max_len=64)
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO audit_logs (username, action, details, ip_address) VALUES (?, ?, ?, ?)",
            (safe_user, safe_action, safe_details, ip),
        )
        cursor.execute(
            """
            DELETE FROM audit_logs
            WHERE id NOT IN (
                SELECT id FROM audit_logs ORDER BY id DESC LIMIT 1000
            )
            """
        )
        conn.commit()
    except Exception:
        app.logger.exception("Audit log error")
    finally:
        if conn:
            conn.close()


LOGIN_MAX_ATTEMPTS = 10
LOGIN_WINDOW_SECONDS = 300


def login_rate_limited(keys):
    if isinstance(keys, str):
        keys = [keys]
    now = time.time()
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM rate_limits WHERE attempt_time < ?", (now - LOGIN_WINDOW_SECONDS,))
        limited = False
        for key in keys:
            if not key:
                continue
            cursor.execute(
                "SELECT COUNT(*) FROM rate_limits WHERE rate_key = ? AND attempt_time >= ?",
                (key, now - LOGIN_WINDOW_SECONDS),
            )
            if cursor.fetchone()[0] >= LOGIN_MAX_ATTEMPTS:
                limited = True
                break
        conn.commit()
        return limited
    except Exception:
        app.logger.exception("Rate limit check error")
        return False
    finally:
        if conn:
            conn.close()


def register_failed_login(keys):
    if isinstance(keys, str):
        keys = [keys]
    now = time.time()
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        for key in keys:
            if key:
                cursor.execute("INSERT INTO rate_limits (rate_key, attempt_time) VALUES (?, ?)", (key, now))
        conn.commit()
    except Exception:
        app.logger.exception("Register failed login error")
    finally:
        if conn:
            conn.close()


def clear_rate_limit(keys):
    if isinstance(keys, str):
        keys = [keys]
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        for key in keys:
            if key:
                cursor.execute("DELETE FROM rate_limits WHERE rate_key = ?", (key,))
        conn.commit()
    except Exception:
        app.logger.exception("Clear rate limit error")
    finally:
        if conn:
            conn.close()


def _normalize_role(role_val):
    role_str = str(role_val or "employee").strip().lower()
    if role_str == "admin":
        return "admin"
    return "employee"


def sync_node_user(username, central_role="employee", display_name=None, auth_source="central"):
    """
    Synchronizes user in local node.db users table with fail-closed default role ('employee').
    Users listed in ADMIN_USERS receive 'admin'.
    """
    if not username:
        return "employee"
    clean_user = sanitize_log_text(username, max_len=128)
    short_login = clean_user.split("@")[0].split("\\")[-1].strip().lower()

    admin_users_all = set()
    for u in config.get("admin_users", []):
        u_clean = str(u).strip().lower()
        if u_clean:
            admin_users_all.add(u_clean)
            if "@" in u_clean:
                admin_users_all.add(u_clean.split("@")[0])
            elif "\\" in u_clean:
                admin_users_all.add(u_clean.split("\\")[-1])

    is_explicit_admin = clean_user.lower() in admin_users_all or short_login in admin_users_all
    disp_name = sanitize_log_text(display_name or clean_user, max_len=128)
    normalized_central = _normalize_role(central_role)

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, username, role, display_name FROM users WHERE auth_source = ? AND LOWER(username) IN (?, ?)",
            (auth_source, clean_user.lower(), short_login),
        )
        existing = cursor.fetchone()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if not existing:
            initial_role = "admin" if (is_explicit_admin or normalized_central == "admin") else "employee"
            cursor.execute("SELECT id FROM users WHERE LOWER(username) = ?", (clean_user.lower(),))
            collision = cursor.fetchone()
            target_username = f"{clean_user}@{auth_source}" if collision else clean_user
            cursor.execute(
                "INSERT INTO users (username, role, display_name, auth_source, last_login) VALUES (?, ?, ?, ?, ?)",
                (target_username, initial_role, disp_name, auth_source, now_str),
            )
            conn.commit()
            effective_role = initial_role
        else:
            effective_role = _normalize_role(existing["role"])
            if is_explicit_admin or normalized_central == "admin":
                effective_role = "admin"
            cursor.execute(
                "UPDATE users SET role = ?, display_name = ?, last_login = ? WHERE id = ?",
                (effective_role, disp_name or existing["display_name"], now_str, existing["id"]),
            )
            conn.commit()
        return effective_role
    except Exception:
        app.logger.exception("User sync error")
        return "employee"
    finally:
        if conn:
            conn.close()


def _refresh_session_from_db():
    """
    Re-checks active user record and role in node.db on every authenticated request
    to eliminate stale sessions after demotion or deletion.
    """
    if not session.get("logged_in"):
        return False
    username = session.get("username")
    auth_mode = session.get("auth_mode", "central")
    if not username or not isinstance(username, str):
        session.clear()
        return False

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        short_login = username.split("@")[0].split("\\")[-1].strip().lower()
        cursor.execute(
            "SELECT id, username, role, display_name FROM users WHERE auth_source = ? AND LOWER(username) IN (?, ?)",
            (auth_mode, username.lower(), short_login),
        )
        user = cursor.fetchone()
        if not user:
            session.clear()
            return False
        session["role"] = _normalize_role(user["role"])
        session["display_name"] = user["display_name"] or user["username"]
        return True
    except Exception:
        app.logger.exception("Session refresh error")
        return False
    finally:
        if conn:
            conn.close()


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not _refresh_session_from_db():
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "Unauthorized"}), 401
            return redirect(url_for("login"))
        return f(*args, **kwargs)

    return decorated_function


def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not _refresh_session_from_db():
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "Unauthorized"}), 401
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "Доступ запрещен: требуются права администратора"}), 403
            abort(403)
        return f(*args, **kwargs)

    return decorated_function


def generate_secure_password(length=16):
    # Safe alphabet for chap-secrets (no whitespace, quotes, or backslashes)
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    return "".join(secrets.choice(alphabet) for _ in range(max(12, length)))


def _get_pool_params():
    return (
        config.get("ip_pool_start", "10.18.15.1"),
        config.get("ip_pool_end", "10.18.15.254"),
        config.get("local_ip", config.get("local_tunnel_ip", "10.18.12.1")),
        config.get("netmask", "255.255.255.0"),
    )


# ==============================================================================
# Web Views & Authentication
# ==============================================================================
@app.route("/")
@login_required
def index():
    return render_template(
        "index.html",
        node_name=config["node_name"],
        username=session.get("username"),
        display_name=session.get("display_name"),
        role=session.get("role", "employee"),
        public_ip=config.get("public_ip") or "",
        auth_mode=config.get("auth_mode", "central"),
        local_tunnel_ip=config.get("local_ip", config.get("local_tunnel_ip", "10.18.12.1")),
        ip_pool_start=config.get("ip_pool_start", "10.18.15.1"),
        ip_pool_end=config.get("ip_pool_end", "10.18.15.254"),
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        data = get_json_dict()
        if data is None:
            return jsonify({"error": "Некорректный JSON-запрос"}), 400

        username = get_str_field(data, "username", default="", max_len=128, strip=True)
        password = get_str_field(data, "password", default="", max_len=256, strip=False)
        if username is None or password is None:
            return jsonify({"error": "Поля логина и пароля должны быть строками"}), 400
        if not username or not password:
            return jsonify({"error": "Заполните все поля"}), 400

        client_ip = request.remote_addr or "unknown"
        rate_keys = [f"ip:{client_ip}", f"user:{username.lower()}"]
        if login_rate_limited(rate_keys):
            return jsonify({"error": "Слишком много неудачных попыток входа. Попробуйте через 5 минут."}), 429

        auth_mode = config.get("auth_mode", "central")

        # 1. Standalone mode
        if auth_mode == "standalone":
            admin_user = str(config.get("standalone_admin_user", "admin"))
            admin_pass = str(config.get("standalone_admin_password", "admin123"))
            user_ok = hmac.compare_digest(username, admin_user)
            pass_ok = hmac.compare_digest(password, admin_pass)
            if user_ok and pass_ok:
                effective_role = sync_node_user(username, "admin", "Локальный администратор", "standalone")
                clear_rate_limit(rate_keys)
                session.clear()
                session.permanent = True
                session["logged_in"] = True
                session["username"] = username
                session["role"] = effective_role
                session["display_name"] = "Локальный администратор"
                session["auth_mode"] = "standalone"
                get_csrf_token()
                log_action(username, "LOGIN", f"Успешный автономный вход ({effective_role})")
                return jsonify({"success": True})

            register_failed_login(rate_keys)
            log_action(username, "LOGIN_FAILED", "Неверный логин или пароль (Standalone)")
            return jsonify({"error": "Неверный логин или пароль"}), 401

        # 2. Central Auth mode (SSO / CA)
        central_url = f"{config['central_auth_url'].rstrip('/')}/api/auth/verify"
        try:
            resp = requests.post(
                central_url,
                json={"username": username, "password": password},
                headers={"X-Node-Token": config["node_api_token"]},
                timeout=5,
                verify=config.get("verify_ssl", True),
            )
            if resp.status_code == 200:
                res_data = resp.json() if resp.content else {}
                if isinstance(res_data, dict) and res_data.get("success"):
                    # Fail-closed default role: 'employee'
                    c_role = _normalize_role(res_data.get("role", "employee"))
                    user_groups = res_data.get("groups", [])
                    if isinstance(user_groups, str):
                        user_groups = [user_groups]
                    admin_group = config.get("admin_group", "").strip().lower()
                    if admin_group and isinstance(user_groups, list):
                        if any(str(g).strip().lower() == admin_group for g in user_groups):
                            c_role = "admin"

                    resolved_user = sanitize_log_text(res_data.get("username") or username, max_len=128) or username
                    disp_name = sanitize_log_text(
                        res_data.get("display_name") or res_data.get("full_name") or resolved_user,
                        max_len=128,
                    )
                    effective_role = sync_node_user(resolved_user, c_role, disp_name, "central")

                    clear_rate_limit(rate_keys)
                    session.clear()
                    session.permanent = True
                    session["logged_in"] = True
                    session["username"] = resolved_user
                    session["role"] = effective_role
                    session["display_name"] = disp_name
                    session["auth_mode"] = "central"
                    session["last_verified"] = time.time()
                    get_csrf_token()
                    log_action(resolved_user, "LOGIN", f"Успешный вход через Central Auth ({effective_role})")
                    return jsonify({"success": True})

                register_failed_login(rate_keys)
                log_action(username, "LOGIN_FAILED", "Отказ Central Auth")
                return jsonify({"error": "Неверный логин или пароль"}), 401

            if resp.status_code == 403:
                err_msg = ""
                try:
                    err_data = resp.json()
                    if isinstance(err_data, dict):
                        err_msg = str(err_data.get("error") or "")
                except Exception:
                    err_msg = ""
                lower_err = err_msg.lower()
                if err_msg and any(k in lower_err for k in ("групп", "group", "доступ", "access", "запрещ")):
                    register_failed_login(rate_keys)
                    log_action(username, "LOGIN_FAILED", "Отказ доступа по группе в Central Auth")
                    return jsonify({"error": sanitize_log_text(err_msg, max_len=200)}), 403
                app.logger.error("Central Auth node token rejected (HTTP 403)")
                return jsonify({"error": "Ошибка авторизации ноды на сервере авторизации"}), 403

            register_failed_login(rate_keys)
            log_action(username, "LOGIN_FAILED", f"Неудачная попытка входа (HTTP {resp.status_code})")
            return jsonify({"error": "Неверный логин или пароль"}), 401 if resp.status_code == 401 else 502
        except requests.exceptions.RequestException:
            app.logger.exception("Central auth connection error")
            return jsonify({"error": "Центральный сервер авторизации недоступен"}), 503

    return render_template("login.html", node_name=config["node_name"], auth_mode=config.get("auth_mode", "central"))


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    username = session.get("username", "unknown")
    log_action(username, "LOGOUT", "Выход из системы")
    session.clear()
    return jsonify({"success": True})


# ==============================================================================
# API Routes: Clients & Credentials
# ==============================================================================
@app.route("/api/clients", methods=["GET"])
@login_required
def get_clients():
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, username, assigned_ip, description, device_type, enabled, created_at, updated_at, last_connected "
            "FROM clients ORDER BY id DESC"
        )
        rows = cursor.fetchall()
    finally:
        conn.close()

    active_sessions = manager.get_active_sessions()

    clients_list = []
    for r in rows:
        ip = r["assigned_ip"]
        is_online = ip in active_sessions
        session_info = active_sessions.get(ip, {})

        # Never expose plaintext client passwords in bulk list endpoint
        clients_list.append(
            {
                "id": r["id"],
                "username": r["username"],
                "assigned_ip": r["assigned_ip"],
                "description": r["description"] or "",
                "device_type": r["device_type"] or "synology",
                "enabled": bool(r["enabled"]),
                "created_at": r["created_at"],
                "updated_at": r["updated_at"],
                "online": is_online,
                "interface": session_info.get("interface", "-"),
                "rx_bytes": session_info.get("rx_bytes", 0),
                "tx_bytes": session_info.get("tx_bytes", 0),
            }
        )

    return jsonify({"clients": clients_list, "role": session.get("role", "employee")})


@app.route("/api/clients/next-ip", methods=["GET"])
@admin_required
def get_next_ip():
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT assigned_ip FROM clients")
        allocated = [r[0] for r in cursor.fetchall()]
    finally:
        conn.close()

    pool_start, pool_end, local_ip, _ = _get_pool_params()
    next_ip = manager.get_next_available_ip(allocated, pool_start, pool_end, local_ip)
    return jsonify({"next_ip": next_ip})


@app.route("/api/clients", methods=["POST"])
@admin_required
def create_client():
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный JSON-запрос"}), 400

    raw_username = get_str_field(data, "username", default="", max_len=64, strip=False)
    raw_password = get_str_field(data, "password", default="", max_len=128, strip=False)
    raw_ip = get_str_field(data, "assigned_ip", default="", max_len=64, strip=True)
    raw_desc = get_str_field(data, "description", default="", max_len=200, strip=False)
    raw_device = get_str_field(data, "device_type", default="synology", max_len=32, strip=True)

    if any(v is None for v in (raw_username, raw_password, raw_ip, raw_desc, raw_device)):
        return jsonify({"error": "Некорректный тип или длина одного из полей"}), 400

    clean_username, u_err = validate_username(raw_username)
    if u_err:
        return jsonify({"error": u_err}), 400

    description, d_err = validate_description(raw_desc)
    if d_err:
        return jsonify({"error": d_err}), 400

    device_type = raw_device if raw_device in ALLOWED_DEVICE_TYPES else "synology"

    if raw_password:
        password, p_err = validate_password(raw_password)
        if p_err:
            return jsonify({"error": p_err}), 400
    else:
        password = generate_secure_password()

    pool_start, pool_end, local_ip, netmask = _get_pool_params()

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT assigned_ip FROM clients")
        allocated = [r[0] for r in cursor.fetchall()]

        if not raw_ip:
            assigned_ip = manager.get_next_available_ip(allocated, pool_start, pool_end, local_ip)
            if not assigned_ip:
                return jsonify({"error": "Пул IP-адресов исчерпан"}), 400
        else:
            assigned_ip, ip_err = validate_static_ip(raw_ip, pool_start, pool_end, local_ip, netmask)
            if ip_err:
                return jsonify({"error": ip_err}), 400
            if assigned_ip in allocated:
                return jsonify({"error": f"IP-адрес {assigned_ip} уже занят другим клиентом"}), 400

        cursor.execute(
            "INSERT INTO clients (username, password, assigned_ip, description, device_type, enabled) VALUES (?, ?, ?, ?, ?, 1)",
            (clean_username, password, assigned_ip, description, device_type),
        )
        conn.commit()

        cursor.execute("SELECT username, password, assigned_ip, description, enabled FROM clients")
        all_clients = [dict(r) for r in cursor.fetchall()]
    except sqlite3.IntegrityError:
        return jsonify({"error": "Клиент с таким логином или IP уже существует"}), 400
    except Exception:
        app.logger.exception("Error creating client")
        return jsonify({"error": "Внутренняя ошибка при создании клиента"}), 500
    finally:
        conn.close()

    try:
        manager.sync_chap_secrets(all_clients)
    except Exception:
        app.logger.exception("Failed syncing chap-secrets after client creation")
        return jsonify({"error": "Клиент добавлен в БД, но не удалось обновить chap-secrets"}), 500

    log_action(session.get("username"), "CLIENT_CREATE", f"Создан клиент {clean_username} ({assigned_ip})")

    return jsonify(
        {
            "success": True,
            "client": {
                "username": clean_username,
                "assigned_ip": assigned_ip,
                "description": description,
                "device_type": device_type,
            },
        }
    )


@app.route("/api/clients/update", methods=["POST"])
@admin_required
def update_client():
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный JSON-запрос"}), 400

    client_id = get_positive_int_field(data, "id")
    if not client_id:
        return jsonify({"error": "Некорректный ID клиента"}), 400

    raw_password = get_str_field(data, "password", default="", max_len=128, strip=False)
    raw_desc = get_str_field(data, "description", default="", max_len=200, strip=False)
    raw_ip = get_str_field(data, "assigned_ip", default="", max_len=64, strip=True)
    raw_device = get_str_field(data, "device_type", default="", max_len=32, strip=True)

    if any(v is None for v in (raw_password, raw_desc, raw_ip, raw_device)):
        return jsonify({"error": "Некорректный тип или длина одного из полей"}), 400

    description, d_err = validate_description(raw_desc)
    if d_err:
        return jsonify({"error": d_err}), 400

    password = ""
    if raw_password:
        password, p_err = validate_password(raw_password)
        if p_err:
            return jsonify({"error": p_err}), 400

    pool_start, pool_end, local_ip, netmask = _get_pool_params()

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT username, assigned_ip, device_type FROM clients WHERE id = ?", (client_id,))
        row = cursor.fetchone()
        if not row:
            return jsonify({"error": "Клиент не найден"}), 404

        username = row["username"]
        old_ip = row["assigned_ip"]
        device_type = raw_device if raw_device in ALLOWED_DEVICE_TYPES else (row["device_type"] or "synology")

        if raw_ip:
            assigned_ip, ip_err = validate_static_ip(raw_ip, pool_start, pool_end, local_ip, netmask)
            if ip_err:
                return jsonify({"error": ip_err}), 400
            cursor.execute("SELECT id FROM clients WHERE assigned_ip = ? AND id != ?", (assigned_ip, client_id))
            if cursor.fetchone():
                return jsonify({"error": f"IP-адрес {assigned_ip} уже занят другим клиентом"}), 400
        else:
            assigned_ip = old_ip

        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if password:
            cursor.execute(
                "UPDATE clients SET password = ?, description = ?, assigned_ip = ?, device_type = ?, updated_at = ? WHERE id = ?",
                (password, description, assigned_ip, device_type, now_str, client_id),
            )
        else:
            cursor.execute(
                "UPDATE clients SET description = ?, assigned_ip = ?, device_type = ?, updated_at = ? WHERE id = ?",
                (description, assigned_ip, device_type, now_str, client_id),
            )
        conn.commit()

        cursor.execute("SELECT username, password, assigned_ip, description, enabled FROM clients")
        all_clients = [dict(r) for r in cursor.fetchall()]
    except sqlite3.IntegrityError:
        return jsonify({"error": "Конфликт уникальности данных клиента"}), 400
    except Exception:
        app.logger.exception("Error updating client")
        return jsonify({"error": "Внутренняя ошибка при обновлении клиента"}), 500
    finally:
        conn.close()

    if old_ip != assigned_ip:
        manager.disconnect_peer(old_ip)

    try:
        manager.sync_chap_secrets(all_clients)
    except Exception:
        app.logger.exception("Failed syncing chap-secrets after client update")
        return jsonify({"error": "Не удалось обновить chap-secrets"}), 500

    log_action(session.get("username"), "CLIENT_UPDATE", f"Обновлен клиент {username}")
    return jsonify({"success": True})


@app.route("/api/clients/toggle", methods=["POST"])
@admin_required
def toggle_client():
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный JSON-запрос"}), 400

    client_id = get_positive_int_field(data, "id")
    if not client_id:
        return jsonify({"error": "Некорректный ID клиента"}), 400

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT username, assigned_ip, enabled FROM clients WHERE id = ?", (client_id,))
        row = cursor.fetchone()
        if not row:
            return jsonify({"error": "Клиент не найден"}), 404

        new_state = 0 if row["enabled"] else 1
        cursor.execute("UPDATE clients SET enabled = ? WHERE id = ?", (new_state, client_id))
        conn.commit()

        cursor.execute("SELECT username, password, assigned_ip, description, enabled FROM clients")
        all_clients = [dict(r) for r in cursor.fetchall()]
        username = row["username"]
        assigned_ip = row["assigned_ip"]
    except Exception:
        app.logger.exception("Error toggling client")
        return jsonify({"error": "Внутренняя ошибка сервера"}), 500
    finally:
        conn.close()

    if not new_state:
        manager.disconnect_peer(assigned_ip)

    try:
        manager.sync_chap_secrets(all_clients)
    except Exception:
        app.logger.exception("Failed syncing chap-secrets after client toggle")
        return jsonify({"error": "Не удалось обновить chap-secrets"}), 500

    state_str = "включен" if new_state else "отключен"
    log_action(session.get("username"), "CLIENT_TOGGLE", f"Клиент {username} {state_str}")
    return jsonify({"success": True, "enabled": bool(new_state)})


@app.route("/api/clients/delete", methods=["POST"])
@admin_required
def delete_client():
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный JSON-запрос"}), 400

    client_id = get_positive_int_field(data, "id")
    if not client_id:
        return jsonify({"error": "Некорректный ID клиента"}), 400

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT username, assigned_ip FROM clients WHERE id = ?", (client_id,))
        row = cursor.fetchone()
        if not row:
            return jsonify({"error": "Клиент не найден"}), 404

        username = row["username"]
        peer_ip = row["assigned_ip"]

        cursor.execute("DELETE FROM clients WHERE id = ?", (client_id,))
        conn.commit()

        cursor.execute("SELECT username, password, assigned_ip, description, enabled FROM clients")
        all_clients = [dict(r) for r in cursor.fetchall()]
    except Exception:
        app.logger.exception("Error deleting client")
        return jsonify({"error": "Внутренняя ошибка при удалении клиента"}), 500
    finally:
        conn.close()

    manager.disconnect_peer(peer_ip)

    try:
        manager.sync_chap_secrets(all_clients)
    except Exception:
        app.logger.exception("Failed syncing chap-secrets after client delete")
        return jsonify({"error": "Не удалось обновить chap-secrets"}), 500

    log_action(session.get("username"), "CLIENT_DELETE", f"Удален клиент {username}")
    return jsonify({"success": True})


@app.route("/api/clients/disconnect", methods=["POST"])
@admin_required
def disconnect_client():
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный JSON-запрос"}), 400

    raw_ip = get_str_field(data, "assigned_ip", default="", max_len=64, strip=True)
    raw_if = get_str_field(data, "interface", default="", max_len=32, strip=True)
    raw_pid = data.get("pid")

    if raw_ip is None or raw_if is None:
        return jsonify({"error": "Некорректный тип параметра"}), 400

    if raw_pid is not None and raw_pid != "":
        pid_int, pid_err = validate_pid(raw_pid)
        if pid_err:
            return jsonify({"error": pid_err}), 400
        if not is_pppd_process(pid_int):
            return jsonify({"error": "Указанный PID не принадлежит процессу pppd"}), 400
        ok, err = manager.terminate_pppd_pid(pid_int)
        if err:
            return jsonify({"error": err}), 400
        log_action(session.get("username"), "CLIENT_DISCONNECT", f"Сброс процесса pppd PID {pid_int}")
        return jsonify({"success": ok})

    if raw_if:
        valid_if, if_err = validate_interface_name(raw_if)
        if if_err:
            return jsonify({"error": if_err}), 400
        ok, err = manager.disconnect_interface(valid_if)
        if err:
            return jsonify({"error": err}), 400
        log_action(session.get("username"), "CLIENT_DISCONNECT", f"Принудительный сброс интерфейса {valid_if}")
        return jsonify({"success": ok})

    if not raw_ip:
        return jsonify({"error": "Не указан IP-адрес, интерфейс или PID"}), 400

    try:
        clean_ip = str(ipaddress.IPv4Address(raw_ip))
    except ValueError:
        return jsonify({"error": "Некорректный IPv4-адрес"}), 400

    success = manager.disconnect_peer(clean_ip)
    log_action(session.get("username"), "CLIENT_DISCONNECT", f"Принудительный сброс туннеля {clean_ip}")
    return jsonify({"success": success})


@app.route("/api/clients/import", methods=["POST"])
@admin_required
def import_clients():
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный JSON-запрос"}), 400

    raw_content = get_str_field(data, "content", default="", max_len=524288, strip=True)
    if raw_content is None:
        return jsonify({"error": "Содержимое импорта должно быть строкой"}), 400
    if not raw_content:
        return jsonify({"error": "Содержимое для импорта пусто"}), 400

    lines = raw_content.splitlines()
    pool_start, pool_end, local_ip, netmask = _get_pool_params()

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT username, assigned_ip FROM clients")
        existing_rows = cursor.fetchall()
        existing_users = {r[0].lower() for r in existing_rows}
        existing_ips = {r[1] for r in existing_rows}
        allocated = [r[1] for r in existing_rows]

        imported = 0
        skipped = 0
        invalid = 0
        last_comment = ""

        for line in lines:
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("#"):
                c = stripped.lstrip("#").strip()
                if not c.lower().startswith("secrets for") and not c.lower().startswith("client\tserver"):
                    last_comment = sanitize_log_text(c, max_len=200)
                continue

            parts = stripped.split()
            if len(parts) < 3:
                invalid += 1
                continue

            clean_user, u_err = validate_username(parts[0])
            raw_secret = parts[2].strip("'").strip('"')
            clean_secret, p_err = validate_password(raw_secret)
            raw_ip = parts[3].strip() if len(parts) >= 4 else ""

            if u_err or p_err or not clean_user or not clean_secret:
                invalid += 1
                continue

            if clean_user.lower() in existing_users:
                skipped += 1
                continue

            ip = ""
            if raw_ip and raw_ip != "*":
                valid_ip, ip_err = validate_static_ip(raw_ip, pool_start, pool_end, local_ip, netmask)
                if not ip_err and valid_ip and valid_ip not in existing_ips:
                    ip = valid_ip
                else:
                    ip = manager.get_next_available_ip(allocated, pool_start, pool_end, local_ip)
            else:
                ip = manager.get_next_available_ip(allocated, pool_start, pool_end, local_ip)

            if not ip:
                break

            lower_user = clean_user.lower()
            device_type = "synology" if any(k in lower_user for k in ("synology", "nas", "bkp")) else "generic"

            try:
                cursor.execute(
                    "INSERT INTO clients (username, password, assigned_ip, description, device_type, enabled) VALUES (?, ?, ?, ?, ?, 1)",
                    (clean_user, clean_secret, ip, last_comment or "Импортировано", device_type),
                )
                existing_users.add(clean_user.lower())
                existing_ips.add(ip)
                allocated.append(ip)
                imported += 1
                last_comment = ""
            except sqlite3.IntegrityError:
                skipped += 1

        conn.commit()
        cursor.execute("SELECT username, password, assigned_ip, description, enabled FROM clients")
        all_clients = [dict(r) for r in cursor.fetchall()]
    except Exception:
        app.logger.exception("Error during batch import")
        return jsonify({"error": "Внутренняя ошибка при импорте клиентов"}), 500
    finally:
        conn.close()

    try:
        manager.sync_chap_secrets(all_clients)
    except Exception:
        app.logger.exception("Failed syncing chap-secrets after import")
        return jsonify({"error": "Не удалось обновить chap-secrets после импорта"}), 500

    log_action(
        session.get("username"),
        "CLIENT_IMPORT",
        f"Пакетный импорт: добавлено {imported}, пропущено {skipped}, отклонено {invalid}",
    )

    return jsonify({"success": True, "imported": imported, "skipped": skipped, "invalid": invalid})


@app.route("/api/clients/<string:username>/credentials", methods=["GET"])
@admin_required
def get_credentials(username):
    clean_username, u_err = validate_username(username)
    if u_err or not clean_username:
        return jsonify({"error": "Некорректный логин клиента"}), 400

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT username, password, assigned_ip, description, device_type FROM clients WHERE username = ?",
            (clean_username,),
        )
        row = cursor.fetchone()
    finally:
        conn.close()

    if not row:
        return jsonify({"error": "Клиент не найден"}), 404

    psk = manager.get_ipsec_psk()
    pub_ip = config.get("public_ip") or ""

    return jsonify(
        {
            "server": pub_ip,
            "psk": psk,
            "username": row["username"],
            "password": row["password"],
            "assigned_ip": row["assigned_ip"],
            "description": row["description"] or "",
            "device_type": row["device_type"] or "synology",
            "auth_type": "MS-CHAP v2",
        }
    )


# ==============================================================================
# API Routes: Server Config Editor & Service Control
# ==============================================================================
@app.route("/api/server/config", methods=["GET"])
@admin_required
def get_server_config():
    key = request.args.get("key")
    if key:
        if key not in ("ipsec.conf", "l2tp.secrets", "xl2tpd.conf", "options.xl2tpd", "iptables_rules"):
            return jsonify({"error": "Недопустимый файл конфигурации"}), 400
        content = manager.read_config_file(key)
        return jsonify({"key": key, "content": content})

    try:
        cfg = {
            "server_host": config.get("server_host") or config.get("public_ip") or "",
            "ipsec_psk": manager.get_ipsec_psk(),
            "local_ip": config.get("local_ip", config.get("local_tunnel_ip", "10.18.12.1")),
            "ip_pool_start": config.get("ip_pool_start", "10.18.15.1"),
            "ip_pool_end": config.get("ip_pool_end", "10.18.15.254"),
            "netmask": config.get("netmask", "255.255.255.0"),
            "dns1": config.get("dns1", "10.18.8.90"),
            "dns2": config.get("dns2", "1.1.1.1"),
            "mtu": config.get("mtu", 1360),
            "mru": config.get("mru", 1360),
            "zabbix_subnet": config.get("zabbix_subnet", "10.18.8.0/22"),
            "tcp_mss": config.get("tcp_mss", 1300),
            "proxy_arp": config.get("proxy_arp", True),
        }
        return jsonify({"success": True, "config": cfg})
    except Exception:
        app.logger.exception("Failed reading server config")
        return jsonify({"success": False, "error": "Не удалось загрузить конфигурацию сервера"}), 500


@app.route("/api/server/config", methods=["POST"])
@admin_required
def save_server_config():
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный JSON-запрос"}), 400

    # Raw file mode
    if "key" in data or "content" in data:
        key = get_str_field(data, "key", default="", max_len=64, strip=True)
        content = get_str_field(data, "content", default=None, max_len=262144, strip=False)
        if not key or content is None:
            return jsonify({"error": "Параметры key и content должны быть строками"}), 400
        success, msg = manager.save_config_file(key, content)
        if success:
            log_action(session.get("username"), "CONFIG_UPDATE", f"Отредактирован файл {key}")
            return jsonify({"success": True, "message": msg})
        return jsonify({"error": msg}), 400

    # Structured parameters mode
    ok, err = manager.apply_structured_config(data, config, CONFIG_PATH)
    if not ok:
        return jsonify({"error": err or "Ошибка сохранения параметров"}), 400

    log_action(session.get("username"), "UPDATE_SERVER_CONFIG", "Обновлена конфигурация сервера L2TP/IPsec")
    return jsonify({"success": True, "message": "Конфигурация сервера успешно сохранена и службы обновлены"})


@app.route("/api/service/status", methods=["GET"])
@login_required
def service_status():
    status = manager.get_service_statuses()
    active_sessions = manager.get_active_sessions()
    return jsonify(
        {
            "services": status,
            "active_tunnels_count": len(active_sessions),
            "node_name": config["node_name"],
            "public_ip": config.get("public_ip") or "",
        }
    )


@app.route("/api/service/restart", methods=["POST"])
@admin_required
def restart_services():
    success, msg = manager.restart_services()
    log_action(session.get("username"), "SERVICE_RESTART", f"Перезапуск служб: {msg}")
    return jsonify({"success": success, "message": msg})


# ==============================================================================
# API Routes: Audit Logs & User RBAC
# ==============================================================================
@app.route("/api/audit", methods=["GET"])
@login_required
def get_audit():
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        if session.get("role") == "admin":
            cursor.execute(
                "SELECT id, username, action, details, ip_address, timestamp FROM audit_logs ORDER BY id DESC LIMIT 150"
            )
        else:
            cursor.execute(
                "SELECT id, username, action, details, ip_address, timestamp FROM audit_logs "
                "WHERE LOWER(username) = LOWER(?) ORDER BY id DESC LIMIT 150",
                (session.get("username", ""),),
            )
        logs = [dict(r) for r in cursor.fetchall()]
    finally:
        conn.close()
    return jsonify({"logs": logs})


@app.route("/api/users", methods=["GET"])
@admin_required
def get_users():
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, username, role, display_name, auth_source, last_login, created_at FROM users ORDER BY id ASC"
        )
        users = []
        for r in cursor.fetchall():
            u = dict(r)
            u["role"] = _normalize_role(u.get("role"))
            users.append(u)
    finally:
        conn.close()
    return jsonify({"users": users})


@app.route("/api/users/update-role/<int:user_id>", methods=["POST"])
@admin_required
def update_user_role(user_id):
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный JSON-запрос"}), 400

    new_role = get_str_field(data, "role", default="", max_len=32, strip=True)
    if new_role is None:
        return jsonify({"error": "Некорректный формат роли"}), 400
    new_role = new_role.lower()
    if new_role not in ALLOWED_ROLES:
        return jsonify({"error": "Недопустимая роль. Доступны: admin, employee"}), 400

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT id, username FROM users WHERE id = ?", (user_id,))
        target = cursor.fetchone()
        if not target:
            return jsonify({"error": "Пользователь не найден"}), 404
        if target["username"].lower() == (session.get("username") or "").lower() and new_role != "admin":
            return jsonify({"error": "Нельзя снять права администратора с самого себя"}), 400
        cursor.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
        conn.commit()
        target_username = target["username"]
    except Exception:
        app.logger.exception("Error updating user role")
        return jsonify({"error": "Внутренняя ошибка при обновлении роли"}), 500
    finally:
        conn.close()

    log_action(session.get("username"), "USER_ROLE_UPDATE", f"Пользователю {target_username} назначена роль {new_role}")
    return jsonify({"success": True})


if __name__ == "__main__":
    port = config.get("bind_port", 5000)
    host = config.get("bind_host", "0.0.0.0")
    print(f"Starting l2tp-web on {host}:{port} in {config['auth_mode'].upper()} mode...")
    app.run(host=host, port=port, debug=False)
