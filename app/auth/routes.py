from email_validator import EmailNotValidError, validate_email
from flask import Blueprint, current_app, flash, jsonify, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from flask_wtf.csrf import generate_csrf

from ..crypto_utils import encrypt_private_key, generate_rsa_keypair, public_key_fingerprint
from ..extensions import bcrypt, db
from ..models import User
from ..security_utils import is_safe_redirect_url, rate_limit
from .forms import ChangePasswordForm, LoginForm, RegisterForm

auth_bp = Blueprint("auth", __name__)

# TODO(security): Consider adding OAuth2/OIDC SSO, MFA (TOTP), and leaked-password checking (e.g. HaveIBeenPwned k-anonymity).


def _create_user_account(email: str, password: str, team_name: str) -> User:
    """Create a user with bcrypt password hash and AES-GCM encrypted RSA private key."""
    password_hash = bcrypt.generate_password_hash(password).decode("utf-8")
    public_pem, private_pem = generate_rsa_keypair(bits=2048)
    encrypted_private_pem = encrypt_private_key(
        private_pem,
        current_app.config["KEY_ENCRYPTION_KEY"],
    )

    user = User(
        email=email,
        password_hash=password_hash,
        public_key=public_pem,
        private_key=encrypted_private_pem,
        team_name=team_name,
    )
    db.session.add(user)
    db.session.commit()
    return user


# ========== HTML VIEWS ==========

@auth_bp.route("/register", methods=["GET", "POST"])
@rate_limit("AUTH_RATE_LIMIT")
def register():
    if current_user.is_authenticated:
        return redirect(url_for("files.dashboard"))

    form = RegisterForm()
    if form.validate_on_submit():
        email = form.email.data.lower().strip()
        password = form.password.data
        team_name = form.team_name.data.strip()

        existing = User.query.filter_by(email=email).first()
        if existing:
            flash("Email is already registered. Please login instead.", "warning")
            return redirect(url_for("auth.login"))

        _create_user_account(email=email, password=password, team_name=team_name)
        flash("Account created successfully. You can now login.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html", form=form)


@auth_bp.route("/login", methods=["GET", "POST"])
@rate_limit("AUTH_RATE_LIMIT")
def login():
    if current_user.is_authenticated:
        return redirect(url_for("files.dashboard"))

    form = LoginForm()
    if form.validate_on_submit():
        email = form.email.data.lower().strip()
        password = form.password.data

        user = User.query.filter_by(email=email).first()
        if user and bcrypt.check_password_hash(user.password_hash, password):
            session.clear()
            login_user(user, remember=form.remember.data)
            session.permanent = True
            flash("Login successful. Welcome back.", "success")

            next_page = request.args.get("next")
            if next_page and is_safe_redirect_url(next_page):
                return redirect(next_page)
            return redirect(url_for("files.dashboard"))

        flash("Invalid email or password.", "danger")

    return render_template("auth/login.html", form=form)


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/account", methods=["GET", "POST"])
@login_required
@rate_limit("AUTH_RATE_LIMIT")
def account():
    """Display account security info and handle password updates."""
    form = ChangePasswordForm()
    if form.validate_on_submit():
        if not bcrypt.check_password_hash(current_user.password_hash, form.current_password.data):
            flash("Current password is incorrect.", "danger")
        elif form.current_password.data == form.new_password.data:
            flash("New password must differ from current password.", "warning")
        else:
            current_user.password_hash = bcrypt.generate_password_hash(
                form.new_password.data
            ).decode("utf-8")
            db.session.commit()
            logout_user()
            session.clear()
            flash("Password updated. Please sign in with your new password.", "success")
            return redirect(url_for("auth.login"))

    fingerprint = public_key_fingerprint(current_user.public_key)
    return render_template("auth/account.html", form=form, fingerprint=fingerprint)


# ========== API ENDPOINTS (JSON) ==========

@auth_bp.route("/api/csrf-token", methods=["GET"])
@rate_limit("API_RATE_LIMIT")
def api_csrf_token():
    """Provide a CSRF token for authenticated or cookie-based API clients."""
    return jsonify({"csrf_token": generate_csrf()}), 200


@auth_bp.route("/api/register", methods=["POST"])
@rate_limit("AUTH_RATE_LIMIT")
def api_register():
    data = request.get_json(silent=True) or {}
    raw_email = (data.get("email") or "").strip()
    password = data.get("password") or ""
    team_name = (data.get("team_name") or "").strip()

    if not raw_email or not password or not team_name:
        return jsonify({"error": "Email, password, and team_name are required."}), 400

    try:
        validated = validate_email(raw_email, check_deliverability=False)
        email = validated.normalized.lower()
    except EmailNotValidError:
        return jsonify({"error": "Invalid email address."}), 400

    if len(team_name) < 2 or len(team_name) > 100:
        return jsonify({"error": "team_name must be between 2 and 100 characters."}), 400

    if len(password) < 10 or len(password) > 128:
        return jsonify({"error": "Password must be between 10 and 128 characters."}), 400

    existing = User.query.filter_by(email=email).first()
    if existing:
        return jsonify({"error": "Email already registered."}), 400

    _create_user_account(email=email, password=password, team_name=team_name)
    return jsonify({"message": "User registered successfully."}), 201


@auth_bp.route("/api/login", methods=["POST"])
@rate_limit("AUTH_RATE_LIMIT")
def api_login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").lower().strip()
    password = data.get("password") or ""

    if not email or not password:
        return jsonify({"error": "Email and password are required."}), 400

    user = User.query.filter_by(email=email).first()
    if user and bcrypt.check_password_hash(user.password_hash, password):
        session.clear()
        login_user(user)
        session.permanent = True
        return jsonify({"message": "Login successful."}), 200

    return jsonify({"error": "Invalid credentials."}), 401
