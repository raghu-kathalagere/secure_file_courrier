import logging
import os
import secrets
from datetime import timedelta
from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
load_dotenv(os.path.join(BASE_DIR, ".env"))

logger = logging.getLogger(__name__)


def _is_production() -> bool:
    env = (os.environ.get("APP_ENV") or os.environ.get("FLASK_ENV") or "development").lower()
    return env == "production"


def _resolve_secret(env_var: str, local_filename: str, byte_length: int = 32) -> str:
    """Resolve a cryptographic secret from env, local dev file, or CSPRNG."""
    env_val = os.environ.get(env_var)
    if env_val:
        return env_val

    if _is_production():
        raise RuntimeError(f"{env_var} environment variable must be set in production.")

    os.makedirs(INSTANCE_DIR, exist_ok=True)
    secret_path = os.path.join(INSTANCE_DIR, local_filename)
    if os.path.exists(secret_path):
        with open(secret_path, "r", encoding="utf-8") as f:
            stored = f.read().strip()
        if stored:
            return stored

    generated = secrets.token_hex(byte_length)
    with open(secret_path, "w", encoding="utf-8") as f:
        f.write(generated)
    os.chmod(secret_path, 0o600)
    logger.warning(
        "Generated local development %s in %s. Set %s in environment for production!",
        env_var,
        secret_path,
        env_var,
    )
    return generated


def _resolve_kek() -> bytes:
    """Resolve a 32-byte AES-256 key-encryption key for protecting private keys at rest."""
    raw = _resolve_secret("KEY_ENCRYPTION_KEY", ".kek_secret", byte_length=32)
    try:
        key_bytes = bytes.fromhex(raw)
        if len(key_bytes) == 32:
            return key_bytes
    except ValueError:
        pass
    from Crypto.Hash import SHA256

    return SHA256.new(raw.encode("utf-8")).digest()


class Config:
    SECRET_KEY = _resolve_secret("SECRET_KEY", ".flask_secret", byte_length=32)
    KEY_ENCRYPTION_KEY = _resolve_kek()

    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        "sqlite:///" + os.path.join(BASE_DIR, "secure_courier.db"),
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # File upload settings
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "data")
    MAX_CONTENT_LENGTH = 25 * 1024 * 1024  # 25 MB upload cap for DoS protection
    ALLOWED_EXTENSIONS = {
        "txt",
        "md",
        "csv",
        "json",
        "pdf",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "webp",
        "zip",
        "docx",
        "xlsx",
        "pptx",
    }

    # Session & cookie hardening
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    REMEMBER_COOKIE_DURATION = timedelta(days=7)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"

    # TODO(security): Set SESSION_COOKIE_SECURE=true in production over HTTPS so __Host-session cookies work.
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"
    REMEMBER_COOKIE_SECURE = SESSION_COOKIE_SECURE
    if SESSION_COOKIE_SECURE:
        SESSION_COOKIE_NAME = "__Host-session"
        REMEMBER_COOKIE_NAME = "__Host-remember"

    WTF_CSRF_TIME_LIMIT = 3600

    # Rate limits (requests per window_seconds)
    AUTH_RATE_LIMIT = (10, 60)
    API_RATE_LIMIT = (60, 60)
