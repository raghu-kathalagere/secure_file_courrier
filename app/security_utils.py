import functools
import io
import time
import zipfile
from collections import defaultdict, deque
from urllib.parse import urljoin, urlparse
import xml.etree.ElementTree as ET

from flask import current_app, jsonify, request, abort


_RATE_LIMIT_BUCKETS: dict[str, deque] = defaultdict(deque)


def clear_rate_limits():
    """Reset in-memory rate limit buckets (useful for tests)."""
    _RATE_LIMIT_BUCKETS.clear()


def rate_limit(limit_config_key: str):
    """Simple sliding-window rate limiter keyed by endpoint and client IP."""
    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            max_requests, window_seconds = current_app.config.get(limit_config_key, (60, 60))
            client_ip = request.remote_addr or "unknown"
            bucket_key = f"{request.endpoint}:{client_ip}"
            now = time.monotonic()
            bucket = _RATE_LIMIT_BUCKETS[bucket_key]

            while bucket and now - bucket[0] > window_seconds:
                bucket.popleft()

            if len(bucket) >= max_requests:
                if request.path.startswith("/api/"):
                    return jsonify({"error": "Too many requests. Please try again later."}), 429
                abort(429)

            bucket.append(now)
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def is_safe_redirect_url(target: str) -> bool:
    """Allow relative same-host redirects only to prevent open redirects."""
    if not target:
        return False
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return (
        test_url.scheme in ("http", "https")
        and ref_url.netloc == test_url.netloc
        and not target.startswith("//")
        and "\\" not in target
    )


_TEXT_EXTENSIONS = {"txt", "md", "csv", "json"}
_OOXML_EXTENSIONS = {"docx", "xlsx", "pptx"}

_EXTENSION_MIME_MAP = {
    "txt": "text/plain; charset=utf-8",
    "md": "text/markdown; charset=utf-8",
    "csv": "text/csv; charset=utf-8",
    "json": "application/json",
    "pdf": "application/pdf",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "gif": "image/gif",
    "webp": "image/webp",
    "zip": "application/zip",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
}


def _validate_zip_archive(file_bytes: bytes, check_ooxml_xml: bool = False):
    """Validate ZIP structure, reject path traversal entries, and check XML safety."""
    max_uncompressed = 100 * 1024 * 1024
    try:
        with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
            total_uncompressed = sum(info.file_size for info in zf.infolist())
            if total_uncompressed > max_uncompressed:
                raise ValueError("Archive uncompressed size exceeds allowed safety limit.")
            for info in zf.infolist():
                member = info.filename.replace("\\", "/")
                if member.startswith("/") or ".." in member.split("/"):
                    raise ValueError("Archive contains unsafe path traversal entries.")
                if check_ooxml_xml and member.lower().endswith(".xml"):
                    xml_bytes = zf.read(info.filename)
                    # Reject DTD / DOCTYPE / ENTITY declarations to block XXE
                    upper_head = xml_bytes[:4096].upper()
                    if b"<!DOCTYPE" in upper_head or b"<!ENTITY" in upper_head:
                        raise ValueError("Unsafe XML DTD/ENTITY declaration detected.")
                    ET.fromstring(xml_bytes)
    except zipfile.BadZipFile as exc:
        raise ValueError("Invalid ZIP/Office archive content.") from exc
    except ET.ParseError as exc:
        raise ValueError("Malformed XML inside Office document.") from exc


def validate_uploaded_file(filename: str, file_bytes: bytes, allowed_extensions: set[str]) -> str:
    """
    Validate filename extension against allow-list and verify magic bytes / structure.
    Returns detected MIME type string.
    """
    if not file_bytes:
        raise ValueError("Uploaded file cannot be empty.")

    if "." not in filename:
        raise ValueError("Uploaded file must include a valid extension.")

    ext = filename.rsplit(".", 1)[1].lower()
    if ext not in allowed_extensions:
        allowed_list = ", ".join(sorted(allowed_extensions))
        raise ValueError(f"Unsupported file type '.{ext}'. Allowed types: {allowed_list}.")

    if ext == "pdf":
        if not file_bytes.startswith(b"%PDF-"):
            raise ValueError("File content does not match PDF signature.")
    elif ext == "png":
        if not file_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("File content does not match PNG signature.")
    elif ext in {"jpg", "jpeg"}:
        if not file_bytes.startswith(b"\xff\xd8\xff"):
            raise ValueError("File content does not match JPEG signature.")
    elif ext == "gif":
        if not (file_bytes.startswith(b"GIF87a") or file_bytes.startswith(b"GIF89a")):
            raise ValueError("File content does not match GIF signature.")
    elif ext == "webp":
        if not (len(file_bytes) >= 12 and file_bytes[:4] == b"RIFF" and file_bytes[8:12] == b"WEBP"):
            raise ValueError("File content does not match WEBP signature.")
    elif ext == "zip":
        if not file_bytes.startswith(b"PK\x03\x04") and not file_bytes.startswith(b"PK\x05\x06"):
            raise ValueError("File content does not match ZIP signature.")
        _validate_zip_archive(file_bytes, check_ooxml_xml=False)
    elif ext in _OOXML_EXTENSIONS:
        if not file_bytes.startswith(b"PK\x03\x04"):
            raise ValueError(f"File content does not match {ext.upper()} archive signature.")
        _validate_zip_archive(file_bytes, check_ooxml_xml=True)
    elif ext in _TEXT_EXTENSIONS:
        if b"\x00" in file_bytes:
            raise ValueError("Binary null bytes detected in text file.")
        try:
            file_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Text file must be valid UTF-8.") from exc

    return _EXTENSION_MIME_MAP.get(ext, "application/octet-stream")
