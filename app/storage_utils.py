import os
import uuid
from flask import current_app
from werkzeug.utils import secure_filename


def sanitize_original_filename(original_filename: str) -> str:
    """Normalize a user-supplied filename to a safe basename."""
    cleaned = secure_filename((original_filename or "").strip())
    if not cleaned:
        raise ValueError("Invalid filename.")
    return cleaned[:255]


def _resolve_in_upload_dir(stored_path: str) -> str:
    """Ensure stored_path resolves strictly inside UPLOAD_FOLDER."""
    if not stored_path:
        raise ValueError("Missing storage path.")
    upload_root = os.path.realpath(current_app.config["UPLOAD_FOLDER"])
    resolved = os.path.realpath(stored_path)
    if not resolved.startswith(upload_root + os.sep):
        raise ValueError("Invalid storage path outside upload directory.")
    return resolved


def save_encrypted_file(original_filename: str, encrypted_bytes: bytes) -> str:
    """
    Save encrypted bytes to the data folder with restrictive permissions.
    Returns the absolute stored_path inside UPLOAD_FOLDER.
    """
    filename = sanitize_original_filename(original_filename)
    unique_name = f"{uuid.uuid4().hex}__{filename}.enc"

    upload_root = os.path.realpath(current_app.config["UPLOAD_FOLDER"])
    os.makedirs(upload_root, mode=0o700, exist_ok=True)
    storage_path = _resolve_in_upload_dir(os.path.join(upload_root, unique_name))

    with open(storage_path, "wb") as f:
        f.write(encrypted_bytes)
    os.chmod(storage_path, 0o600)

    return storage_path


def load_encrypted_file(stored_path: str) -> bytes:
    """Load encrypted bytes after verifying the path stays inside UPLOAD_FOLDER."""
    safe_path = _resolve_in_upload_dir(stored_path)
    with open(safe_path, "rb") as f:
        return f.read()


def delete_file_if_exists(stored_path: str):
    """Safely delete an encrypted file inside UPLOAD_FOLDER if it exists."""
    if not stored_path:
        return
    safe_path = _resolve_in_upload_dir(stored_path)
    if os.path.exists(safe_path):
        os.remove(safe_path)
