from datetime import datetime, timezone
from .extensions import db, login_manager
from flask_login import UserMixin


def utc_now():
    return datetime.now(timezone.utc)


class User(db.Model, UserMixin):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

    public_key = db.Column(db.Text, nullable=False)   # PEM format
    private_key = db.Column(db.Text, nullable=False)  # AES-256-GCM encrypted PEM at rest

    # Team / group name for isolation (only same team visible as recipients)
    team_name = db.Column(db.String(100), nullable=True)

    created_at = db.Column(db.DateTime(timezone=True), default=utc_now)

    owned_files = db.relationship("File", backref="owner", lazy=True)

    def __repr__(self):
        return f"<User {self.email}>"


class File(db.Model):
    __tablename__ = "files"

    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)

    filename = db.Column(db.String(255), nullable=False)     # sanitized original filename
    stored_path = db.Column(db.String(500), nullable=False)  # path in UPLOAD_FOLDER
    file_size = db.Column(db.Integer, nullable=False, default=0)
    mime_type = db.Column(db.String(120), nullable=False, default="application/octet-stream")
    sha256_hash = db.Column(db.String(64), nullable=False, default="")
    revoked = db.Column(db.Boolean, default=False)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=True)
    max_downloads = db.Column(db.Integer, nullable=True)
    download_count = db.Column(db.Integer, nullable=False, default=0)

    created_at = db.Column(db.DateTime(timezone=True), default=utc_now)

    keys = db.relationship("FileKey", backref="file", lazy=True, cascade="all, delete-orphan")
    events = db.relationship("FileEvent", backref="file", lazy=True, cascade="all, delete-orphan")

    @property
    def is_expired(self) -> bool:
        if not self.expires_at:
            return False
        exp = self.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return utc_now() >= exp

    @property
    def is_download_limit_reached(self) -> bool:
        return self.max_downloads is not None and (self.download_count or 0) >= self.max_downloads

    @property
    def is_accessible(self) -> bool:
        return not self.revoked and not self.is_expired and not self.is_download_limit_reached

    def __repr__(self):
        return f"<File {self.filename} (id={self.id})>"


class FileKey(db.Model):
    __tablename__ = "file_keys"

    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey("files.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)

    encrypted_file_key = db.Column(db.LargeBinary, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now)

    user = db.relationship("User", backref=db.backref("file_keys", lazy=True))

    def __repr__(self):
        return f"<FileKey file={self.file_id} user={self.user_id}>"


class FileEvent(db.Model):
    __tablename__ = "file_events"

    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey("files.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)

    action = db.Column(db.String(50), nullable=False)  # UPLOAD, DOWNLOAD, REVOKE, SHARE, UNSHARE
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now)

    user = db.relationship("User", backref=db.backref("events", lazy=True))

    def __repr__(self):
        return f"<FileEvent file={self.file_id} user={self.user_id} action={self.action}>"


@login_manager.user_loader
def load_user(user_id):
    try:
        return db.session.get(User, int(user_id))
    except (TypeError, ValueError):
        return None
