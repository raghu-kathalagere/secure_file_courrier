import os
from flask import Flask, jsonify, render_template, request
from flask_login import current_user
from flask_wtf.csrf import CSRFError
from .extensions import db, login_manager, bcrypt, csrf


def create_app(config_class="config.Config", config_overrides=None):
    app = Flask(__name__)
    app.config.from_object(config_class)
    if config_overrides:
        app.config.from_mapping(config_overrides)

    # Initialize extensions
    db.init_app(app)
    login_manager.init_app(app)
    bcrypt.init_app(app)
    csrf.init_app(app)

    # Create upload folder outside web static root with restrictive permissions
    os.makedirs(app.config["UPLOAD_FOLDER"], mode=0o700, exist_ok=True)

    @app.template_filter("filesize")
    def format_filesize(num_bytes):
        size = float(num_bytes or 0)
        for unit in ("B", "KB", "MB", "GB"):
            if size < 1024.0 or unit == "GB":
                return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
            size /= 1024.0
        return f"{int(num_bytes or 0)} B"

    # Register blueprints
    from .auth.routes import auth_bp
    from .files.routes import files_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(files_bp)

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            (
                "default-src 'self'; "
                "script-src 'self' https://cdn.jsdelivr.net; "
                "style-src 'self' https://cdn.jsdelivr.net; "
                "font-src 'self' https://cdn.jsdelivr.net; "
                "img-src 'self' data:; "
                "object-src 'none'; "
                "base-uri 'self'; "
                "form-action 'self'; "
                "frame-ancestors 'none'"
            ),
        )
        if current_user.is_authenticated or request.endpoint in {"auth.login", "auth.register"}:
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response

    @app.errorhandler(CSRFError)
    def handle_csrf_error(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "CSRF validation failed."}), 400
        return render_template("error.html", code=400, message="Session expired or invalid CSRF token. Please refresh and try again."), 400

    @app.errorhandler(403)
    def handle_forbidden(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Forbidden"}), 403
        return render_template("error.html", code=403, message="You do not have permission to access this resource."), 403

    @app.errorhandler(404)
    def handle_not_found(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Not found"}), 404
        return render_template("error.html", code=404, message="The requested resource was not found."), 404

    @app.errorhandler(413)
    def handle_too_large(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "File exceeds maximum allowed upload size."}), 413
        return render_template("error.html", code=413, message="Uploaded file exceeds the maximum allowed size."), 413

    @app.errorhandler(429)
    def handle_rate_limit(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Too many requests. Please slow down."}), 429
        return render_template("error.html", code=429, message="Too many requests. Please wait a moment and try again."), 429

    @app.errorhandler(500)
    def handle_server_error(err):
        db.session.rollback()
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error."}), 500
        return render_template("error.html", code=500, message="An unexpected error occurred."), 500

    # Create tables
    with app.app_context():
        db.create_all()

    return app
