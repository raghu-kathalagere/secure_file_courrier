# Secure File Courier

A Flask-based web application for encrypted file sharing with per-user RSA-2048 key wrapping, AES-256-GCM authenticated encryption, team isolation, expiring shares, and audit logging.

## Features

- **Hybrid Encryption**: Files are encrypted with a unique 256-bit AES-GCM key (`nonce | tag | ciphertext`), and each authorized recipient receives a copy of the AES key wrapped with their RSA-2048 public key (PKCS#1 OAEP).
- **Encrypted Keys at Rest**: User RSA private keys are encrypted with AES-256-GCM using `KEY_ENCRYPTION_KEY` before being stored in the database.
- **File Integrity & Content Validation**: Computes and stores a SHA-256 checksum on upload, verifies integrity on download, enforces an extension allow-list, validates file magic bytes/structure, and blocks ZIP/OOXML path traversal or XXE declarations.
- **Team-Isolated Sharing & Key Rotation**: Recipients are restricted to the owner's team. Owners can grant access after upload or remove a recipient (automatically rotating the file's AES-256 key and re-encrypting the stored blob).
- **Expiring & Download-Limited Shares**: Optional link expiration (`1h`, `24h`, `7d`, `30d`) and maximum download count (`1–1000`).
- **Instant Revocation & Audit Trail**: Owners can revoke a file to wipe the ciphertext from disk and delete all wrapped keys, and inspect `UPLOAD`, `DOWNLOAD`, `SHARE`, `UNSHARE`, and `REVOKE` events.
- **Dashboard Search & Account Security**: Filter files by filename and status, view your RSA public key SHA-256 fingerprint, and rotate your password.
- **Web Hardening**: Global CSRF protection (`Flask-WTF`), `POST`-only logout with session clearing, open-redirect validation, sliding-window rate limiting, SRI hashes on CDN assets, and strict security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).

## Technologies

- **Backend**: Flask, Flask-SQLAlchemy, Flask-Login, Flask-Bcrypt, Flask-WTF
- **Cryptography**: PyCryptodome (RSA-2048 OAEP, AES-256-GCM, SHA-256)
- **Database**: SQLite (configurable via `DATABASE_URL`)
- **Frontend**: Bootstrap 5.3.2, Bootstrap Icons 1.11.1, Vanilla JS

## Installation

### Prerequisites

- Python 3.10 or higher
- `pip`

### Setup

1. **Clone the repository**
   ```bash
   git clone https://github.com/raghu-kathalagere/secure_file_courrier.git
   cd secure_file_courrier
   ```

2. **Create a virtual environment**
   ```bash
   python3 -m venv .venv
   # macOS / Linux
   source .venv/bin/activate
   # Windows
   .venv\Scripts\activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure environment variables**
   ```bash
   cp .env.example .env
   ```
   Update `.env` with strong random values for `SECRET_KEY` and `KEY_ENCRYPTION_KEY` (64 hex characters for AES-256).
   In development, if they are omitted, local secrets are generated automatically in `instance/`. In production (`APP_ENV=production`), both variables are required.

5. **Run the application**
   ```bash
   python run.py
   ```
   Open `http://127.0.0.1:5000` in your browser.

## Running Tests

Run the automated test suite with Python's built-in `unittest`:

```bash
python -m unittest discover -s tests -v
```

## Project Structure

```
secure_file_courrier/
├── app/
│   ├── __init__.py              # Flask app factory, security headers, error handlers
│   ├── crypto_utils.py          # RSA-2048, AES-256-GCM, key-at-rest encryption, SHA-256
│   ├── extensions.py            # SQLAlchemy, LoginManager, Bcrypt, CSRFProtect
│   ├── models.py                # User, File, FileKey, FileEvent models
│   ├── security_utils.py        # Rate limiter, safe redirect, magic-byte & ZIP/XML validation
│   ├── storage_utils.py         # Path-safe encrypted file storage in UPLOAD_FOLDER
│   ├── auth/
│   │   ├── forms.py             # Register, Login, ChangePassword forms
│   │   └── routes.py            # Auth views, account page, and JSON auth APIs
│   ├── files/
│   │   ├── forms.py             # Upload and ShareRecipient forms
│   │   └── routes.py            # Dashboard, upload, download, share, unshare, revoke, logs, APIs
│   ├── static/
│   │   ├── css/style.css
│   │   └── js/main.js           # Password toggle, strength meter, Bootstrap confirm modal
│   └── templates/
│       ├── base.html
│       ├── error.html
│       ├── auth/ (login.html, register.html, account.html)
│       └── files/ (dashboard.html, upload.html, file_detail.html, logs.html)
├── tests/
│   └── test_app.py              # Unit & integration security tests
├── .env.example
├── .gitignore
├── config.py
├── requirements.txt
└── run.py
```

## Routes & API Endpoints

### Web Routes
- `GET, POST /register` — Create account and generate RSA-2048 keypair
- `GET, POST /login` — Authenticate with session cookie
- `POST /logout` — CSRF-protected logout and session clear
- `GET, POST /account` — View RSA key fingerprint and change password
- `GET /` — Dashboard with stats, search (`?q=`), and status filter (`?status=`)
- `GET, POST /upload` — Upload encrypted file with optional recipients, expiration, and download limit
- `GET /files/<file_id>` — File details, recipient management, and actions
- `GET /files/<file_id>/download` — Decrypt, verify SHA-256, and download attachment
- `POST /files/<file_id>/share` — Grant access to a teammate
- `POST /files/<file_id>/unshare/<user_id>` — Revoke recipient access and rotate AES-256 key
- `POST /files/<file_id>/revoke` — Wipe encrypted file and delete all keys
- `GET /files/<file_id>/logs` — View file audit trail

### JSON API
- `GET /api/csrf-token` — Obtain a CSRF token for `X-CSRFToken`
- `POST /api/register` — Register a user via JSON
- `POST /api/login` — Sign in via JSON
- `GET /api/files` — List owned and shared files with metadata
- `GET /api/files/<file_id>/logs` — Fetch audit events for an owned file

## Production Checklist

1. Set `APP_ENV=production`, a strong `SECRET_KEY`, and a 64-hex-character `KEY_ENCRYPTION_KEY`.
2. Set `SESSION_COOKIE_SECURE=true` and serve over HTTPS (`__Host-session` / `__Host-remember` cookies activate automatically).
3. Use a production database (`DATABASE_URL`) and WSGI server (e.g., Gunicorn) behind a reverse proxy.
4. Keep `debug=False` in production.

## License

This project is open source and available under the MIT License.

## Author

**Raghu Kathalagere**
