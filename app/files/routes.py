from io import BytesIO

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    send_file,
    url_for,
)
from flask_login import current_user, login_required

from ..crypto_utils import (
    aes_gcm_decrypt_from_blob,
    aes_gcm_encrypt_to_blob,
    decrypt_file_key_for_user,
    decrypt_private_key,
    encrypt_file_key_for_user,
    generate_aes_key,
    sha256_bytes,
)
from ..extensions import db
from ..models import File, FileEvent, FileKey, User
from ..security_utils import rate_limit, validate_uploaded_file
from ..storage_utils import (
    delete_file_if_exists,
    load_encrypted_file,
    sanitize_original_filename,
    save_encrypted_file,
)
from .forms import UploadFileForm

files_bp = Blueprint("files", __name__)

# TODO(security): Integrate external malware scanning (e.g. ClamAV sandbox) and CDR stripping for PDFs/Office docs before persistent storage.


def log_event(file_id: int, user_id: int, action: str):
    event = FileEvent(file_id=file_id, user_id=user_id, action=action)
    db.session.add(event)


def _get_same_team_users(exclude_user_id: int, team_name: str):
    if not team_name:
        return []
    return (
        User.query.filter(
            User.id != exclude_user_id,
            User.team_name == team_name,
        )
        .order_by(User.email.asc())
        .all()
    )


# ---------- HTML VIEWS ----------

@files_bp.route("/")
@login_required
def dashboard():
    """Dashboard showing owned files and files shared with the user."""
    owned_files = (
        File.query.filter_by(owner_id=current_user.id)
        .order_by(File.created_at.desc())
        .all()
    )

    shared_keys = FileKey.query.filter_by(user_id=current_user.id).all()
    shared_file_ids = {fk.file_id for fk in shared_keys}
    shared_files = []
    if shared_file_ids:
        shared_files = (
            File.query.filter(
                File.id.in_(shared_file_ids),
                File.owner_id != current_user.id,
                File.revoked.is_(False),
            )
            .order_by(File.created_at.desc())
            .all()
        )

    return render_template(
        "files/dashboard.html",
        owned_files=owned_files,
        shared_files=shared_files,
    )


@files_bp.route("/upload", methods=["GET", "POST"])
@login_required
@rate_limit("API_RATE_LIMIT")
def upload():
    """
    Encrypted file upload:
    - Validate extension allow-list & content signature
    - Enforce same-team recipient isolation
    - Encrypt file with AES-256-GCM and wrap key per recipient with RSA-OAEP
    """
    form = UploadFileForm()
    users = _get_same_team_users(current_user.id, current_user.team_name)
    form.recipients.choices = [(u.id, u.email) for u in users]

    if form.validate_on_submit():
        file_storage = form.file.data
        recipients_ids = form.recipients.data or []

        try:
            safe_filename = sanitize_original_filename(file_storage.filename)
        except ValueError as exc:
            flash(str(exc), "danger")
            return redirect(url_for("files.upload"))

        file_bytes = file_storage.read()
        max_bytes = current_app.config["MAX_CONTENT_LENGTH"]
        if len(file_bytes) > max_bytes:
            flash("File exceeds maximum allowed size.", "danger")
            return redirect(url_for("files.upload"))

        try:
            detected_mime = validate_uploaded_file(
                safe_filename,
                file_bytes,
                current_app.config["ALLOWED_EXTENSIONS"],
            )
        except ValueError as exc:
            flash(str(exc), "danger")
            return redirect(url_for("files.upload"))

        unique_recipient_ids = set(recipients_ids)
        unique_recipient_ids.add(current_user.id)

        authorized_users = []
        for uid in unique_recipient_ids:
            user = db.session.get(User, uid)
            if not user:
                flash("Invalid recipient selected.", "danger")
                return redirect(url_for("files.upload"))
            if user.id != current_user.id and (
                not current_user.team_name or user.team_name != current_user.team_name
            ):
                flash("Recipients must belong to your team.", "danger")
                return redirect(url_for("files.upload"))
            authorized_users.append(user)

        file_hash = sha256_bytes(file_bytes)
        aes_key = generate_aes_key()
        encrypted_blob = aes_gcm_encrypt_to_blob(file_bytes, aes_key)
        stored_path = save_encrypted_file(safe_filename, encrypted_blob)

        new_file = File(
            owner_id=current_user.id,
            filename=safe_filename,
            stored_path=stored_path,
            file_size=len(file_bytes),
            mime_type=detected_mime,
            sha256_hash=file_hash,
            revoked=False,
        )
        db.session.add(new_file)
        db.session.flush()

        for user in authorized_users:
            encrypted_file_key = encrypt_file_key_for_user(aes_key, user.public_key)
            db.session.add(
                FileKey(
                    file_id=new_file.id,
                    user_id=user.id,
                    encrypted_file_key=encrypted_file_key,
                )
            )

        log_event(file_id=new_file.id, user_id=current_user.id, action="UPLOAD")
        db.session.commit()
        flash("File uploaded and encrypted successfully.", "success")
        return redirect(url_for("files.dashboard"))

    return render_template("files/upload.html", form=form)


@files_bp.route("/files/<int:file_id>/download")
@login_required
@rate_limit("API_RATE_LIMIT")
def download(file_id):
    """Decrypt and serve an authorized file as an attachment."""
    file_obj = db.session.get(File, file_id)
    if not file_obj:
        abort(404)

    file_key_entry = FileKey.query.filter_by(
        file_id=file_id, user_id=current_user.id
    ).first()
    if not file_key_entry:
        abort(403)

    if file_obj.revoked:
        flash("This file has been revoked by the owner.", "danger")
        return redirect(url_for("files.dashboard"))

    try:
        private_pem = decrypt_private_key(
            current_user.private_key,
            current_app.config["KEY_ENCRYPTION_KEY"],
        )
        aes_key = decrypt_file_key_for_user(
            file_key_entry.encrypted_file_key,
            private_pem,
        )
        encrypted_blob = load_encrypted_file(file_obj.stored_path)
        plaintext = aes_gcm_decrypt_from_blob(encrypted_blob, aes_key)
        if file_obj.sha256_hash and sha256_bytes(plaintext) != file_obj.sha256_hash:
            raise ValueError("Integrity verification failed.")
    except Exception:
        flash("Failed to decrypt file. Access denied or data corrupted.", "danger")
        return redirect(url_for("files.dashboard"))

    log_event(file_id=file_obj.id, user_id=current_user.id, action="DOWNLOAD")
    db.session.commit()

    response = send_file(
        BytesIO(plaintext),
        as_attachment=True,
        download_name=sanitize_original_filename(file_obj.filename),
        mimetype="application/octet-stream",
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return response


@files_bp.route("/files/<int:file_id>/revoke", methods=["POST"])
@login_required
def revoke(file_id):
    """Owner-only revoke: mark revoked, wipe ciphertext from disk, delete keys."""
    file_obj = db.session.get(File, file_id)
    if not file_obj:
        abort(404)

    if file_obj.owner_id != current_user.id:
        abort(403)

    if file_obj.revoked:
        flash("File is already revoked.", "info")
        return redirect(url_for("files.dashboard"))

    file_obj.revoked = True
    delete_file_if_exists(file_obj.stored_path)
    file_obj.stored_path = ""
    FileKey.query.filter_by(file_id=file_obj.id).delete()

    log_event(file_id=file_obj.id, user_id=current_user.id, action="REVOKE")
    db.session.commit()
    flash("File access revoked and encryption keys wiped.", "warning")
    return redirect(url_for("files.dashboard"))


@files_bp.route("/files/<int:file_id>/logs")
@login_required
def logs(file_id):
    """Show access logs (UPLOAD, DOWNLOAD, REVOKE) for owner."""
    file_obj = db.session.get(File, file_id)
    if not file_obj:
        abort(404)
    if file_obj.owner_id != current_user.id:
        abort(403)

    events = (
        FileEvent.query.filter_by(file_id=file_id)
        .order_by(FileEvent.created_at.desc())
        .all()
    )

    return render_template("files/logs.html", file=file_obj, events=events)


@files_bp.route("/files/<int:file_id>")
@login_required
def file_detail(file_id):
    """Detailed view for owner or authorized recipient."""
    file_obj = db.session.get(File, file_id)
    if not file_obj:
        abort(404)

    is_owner = file_obj.owner_id == current_user.id
    has_access = (
        FileKey.query.filter_by(file_id=file_id, user_id=current_user.id).first()
        is not None
    )

    if not (is_owner or has_access):
        abort(403)

    authorized_keys = FileKey.query.filter_by(file_id=file_id).all()
    recipients = [fk.user for fk in authorized_keys] if is_owner else None

    return render_template(
        "files/file_detail.html",
        file=file_obj,
        is_owner=is_owner,
        recipients=recipients,
    )


# ---------- JSON API ----------

@files_bp.route("/api/files", methods=["GET"])
@login_required
@rate_limit("API_RATE_LIMIT")
def api_list_files():
    owned_files = (
        File.query.filter_by(owner_id=current_user.id)
        .order_by(File.created_at.desc())
        .all()
    )
    shared_keys = FileKey.query.filter_by(user_id=current_user.id).all()
    shared_file_ids = {fk.file_id for fk in shared_keys}
    shared_files = []
    if shared_file_ids:
        shared_files = (
            File.query.filter(
                File.id.in_(shared_file_ids),
                File.owner_id != current_user.id,
                File.revoked.is_(False),
            )
            .order_by(File.created_at.desc())
            .all()
        )

    def serialize_file(f: File, role: str):
        return {
            "id": f.id,
            "filename": f.filename,
            "file_size": f.file_size,
            "mime_type": f.mime_type,
            "sha256_hash": f.sha256_hash,
            "owner_id": f.owner_id,
            "revoked": f.revoked,
            "role": role,
            "created_at": f.created_at.isoformat() if f.created_at else None,
        }

    return jsonify(
        {
            "owned": [serialize_file(f, "owner") for f in owned_files],
            "shared": [serialize_file(f, "recipient") for f in shared_files],
        }
    )


@files_bp.route("/api/files/<int:file_id>/logs", methods=["GET"])
@login_required
@rate_limit("API_RATE_LIMIT")
def api_logs(file_id):
    file_obj = db.session.get(File, file_id)
    if not file_obj:
        return jsonify({"error": "Not found"}), 404
    if file_obj.owner_id != current_user.id:
        return jsonify({"error": "Forbidden"}), 403

    events = (
        FileEvent.query.filter_by(file_id=file_id)
        .order_by(FileEvent.created_at.desc())
        .all()
    )

    return jsonify(
        [
            {
                "id": e.id,
                "user_id": e.user_id,
                "user_email": e.user.email if e.user else None,
                "action": e.action,
                "created_at": e.created_at.isoformat() if e.created_at else None,
            }
            for e in events
        ]
    )
