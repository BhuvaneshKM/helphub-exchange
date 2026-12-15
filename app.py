"""HelpHub – Neighbourhood Help Exchange
Flask + PostgreSQL community platform application.
"""

from __future__ import annotations

import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Any, Callable
from urllib.parse import urlparse

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    def load_dotenv() -> bool:
        return False
from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from db import get_db_connection, init_db

load_dotenv()

CATEGORIES = ["Grocery", "Medicine", "Elderly Help", "Carry Items", "Emergency"]
STATUSES = ["Pending", "Accepted", "Completed", "Cancelled"]
AVATAR_STYLES = ["cyan", "blue", "emerald", "violet", "amber"]


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Application factory for HelpHub."""
    app = Flask(__name__, static_folder="public/static", static_url_path="/static")
    app.secret_key = os.environ.get("FLASK_SECRET_KEY", "helphub-dev-secret-change-in-prod")
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        CSRF_ENABLED=True,
    )
    if test_config:
        app.config.update(test_config)

    # Ensure database schema exists at startup when DB is reachable
    if not app.config.get("SKIP_DB_INIT"):
        try:
            init_db()
            if os.environ.get("VERCEL") and not (
                os.environ.get("DATABASE_URL") or os.environ.get("POSTGRES_URL") or os.environ.get("PGHOST")
            ):
                from seed import seed_data

                seed_data()
        except Exception as exc:
            app.logger.warning("Database initialization deferred: %s", exc)

    # ------------------------------------------------------------------
    # Request Lifecycle & Helpers
    # ------------------------------------------------------------------
    @app.before_request
    def load_logged_in_user() -> None:
        g.user = None
        g.volunteer = None
        user_id = session.get("user_id")
        if user_id is None:
            return
        db = get_db_connection()
        try:
            user = db.fetchone(
                "SELECT id, name, email, aadhaar_number, aadhaar_verified, avatar_style, location, bio, created_at "
                "FROM Users WHERE id = %s",
                (user_id,),
            )
            if user is None:
                session.clear()
                return
            g.user = user
            g.volunteer = db.fetchone(
                "SELECT id, user_id, availability, service_area, skills, completed_count, joined_at "
                "FROM Volunteers WHERE user_id = %s",
                (user_id,),
            )
        finally:
            db.close()

    @app.before_request
    def verify_csrf_token() -> None:
        if not app.config.get("CSRF_ENABLED", True):
            return
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            session_token = session.get("_csrf_token")
            form_token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
            if not session_token or not form_token or not secrets.compare_digest(session_token, form_token):
                abort(403, description="Invalid or missing CSRF token. Please refresh and try again.")

    def get_csrf_token() -> str:
        token = session.get("_csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["_csrf_token"] = token
        return token

    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        return {
            "current_user": getattr(g, "user", None),
            "current_volunteer": getattr(g, "volunteer", None),
            "categories": CATEGORIES,
            "statuses": STATUSES,
            "avatar_styles": AVATAR_STYLES,
            "csrf_token": get_csrf_token,
            "celebrate": session.pop("celebrate", None),
        }

    @app.template_filter("initials")
    def initials_filter(name: str | None) -> str:
        if not name:
            return "HH"
        parts = [p for p in name.strip().split() if p]
        if len(parts) == 1:
            return parts[0][:2].upper()
        return (parts[0][0] + parts[-1][0]).upper()

    @app.template_filter("mask_aadhaar")
    def mask_aadhaar_filter(aadhaar: str | None) -> str:
        if not aadhaar or len(aadhaar) != 12:
            return ""
        return f"XXXX-XXXX-{aadhaar[-4:]}"

    def _normalize_aadhaar(raw: str | None) -> str:
        return re.sub(r"[\s-]+", "", raw or "")

    def _create_otp(db: Any, user_id: int, purpose: str, target: str) -> str:
        """Invalidate prior active OTPs for (user_id, purpose) and issue a new 6-digit OTP valid for 5 min."""
        db.execute(
            "UPDATE OTPVerifications SET consumed = TRUE WHERE user_id = %s AND purpose = %s AND consumed = FALSE",
            (user_id, purpose),
        )
        otp_code = f"{secrets.randbelow(900000) + 100000}"
        expires_at = (datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(minutes=5)).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        db.execute(
            """
            INSERT INTO OTPVerifications (user_id, purpose, target, otp_code, expires_at)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (user_id, purpose, target, otp_code, expires_at),
        )
        return otp_code

    def _verify_otp(db: Any, user_id: int, purpose: str, otp_input: str) -> tuple[bool, str]:
        """Validate a 6-digit OTP against expiry, attempt limit (5), and single-use consumption."""
        row = db.fetchone(
            """
            SELECT id, otp_code, attempts, expires_at
            FROM OTPVerifications
            WHERE user_id = %s AND purpose = %s AND consumed = FALSE
            ORDER BY id DESC
            LIMIT 1
            """,
            (user_id, purpose),
        )
        if row is None:
            return False, "No active OTP found. Please request a new code."

        raw_exp = row["expires_at"]
        if isinstance(raw_exp, str):
            exp_dt = datetime.fromisoformat(raw_exp)
        else:
            exp_dt = raw_exp.replace(tzinfo=None) if getattr(raw_exp, "tzinfo", None) else raw_exp

        now_utc = datetime.now(timezone.utc).replace(tzinfo=None)
        if now_utc > exp_dt:
            db.execute("UPDATE OTPVerifications SET consumed = TRUE WHERE id = %s", (row["id"],))
            return False, "OTP has expired. Please request a new 6-digit code."

        if row["attempts"] >= 5:
            db.execute("UPDATE OTPVerifications SET consumed = TRUE WHERE id = %s", (row["id"],))
            return False, "Too many invalid OTP attempts. Please request a new code."

        cleaned = re.sub(r"\s+", "", otp_input or "")
        if not re.fullmatch(r"\d{6}", cleaned) or not secrets.compare_digest(row["otp_code"], cleaned):
            new_attempts = row["attempts"] + 1
            if new_attempts >= 5:
                db.execute(
                    "UPDATE OTPVerifications SET attempts = %s, consumed = TRUE WHERE id = %s",
                    (new_attempts, row["id"]),
                )
                return False, "Too many invalid OTP attempts. Please request a new code."
            db.execute("UPDATE OTPVerifications SET attempts = %s WHERE id = %s", (new_attempts, row["id"]))
            return False, f"Invalid OTP code. {5 - new_attempts} attempt(s) remaining."

        db.execute("UPDATE OTPVerifications SET consumed = TRUE WHERE id = %s", (row["id"],))
        return True, "OTP verified successfully!"

    def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view)
        def wrapped_view(*args: Any, **kwargs: Any) -> Any:
            if g.user is None:
                flash("Please sign in to access that page.", "warning")
                return redirect(url_for("login", next=request.path))
            return view(*args, **kwargs)

        return wrapped_view

    def _is_safe_next_url(target: str | None) -> bool:
        if not target:
            return False
        parsed = urlparse(target)
        return not parsed.scheme and not parsed.netloc and target.startswith("/")

    def _ensure_volunteer_profile(db: Any, user: dict[str, Any]) -> int:
        existing = db.fetchone("SELECT id FROM Volunteers WHERE user_id = %s", (user["id"],))
        if existing:
            return existing["id"]
        created = db.execute(
            """
            INSERT INTO Volunteers (user_id, availability, service_area, skills)
            VALUES (%s, %s, %s, %s)
            RETURNING id
            """,
            (user["id"], "Available", user.get("location") or "Local Neighbourhood", "Community Support"),
        )
        return created["id"]

    # ------------------------------------------------------------------
    # Public Routes
    # ------------------------------------------------------------------
    @app.route("/")
    def index() -> str:
        db = get_db_connection()
        try:
            stats = db.fetchone(
                """
                SELECT
                    COUNT(*) AS total_requests,
                    COALESCE(SUM(CASE WHEN status = 'Pending' THEN 1 ELSE 0 END), 0) AS pending_requests,
                    COALESCE(SUM(CASE WHEN status = 'Accepted' THEN 1 ELSE 0 END), 0) AS accepted_requests,
                    COALESCE(SUM(CASE WHEN status = 'Completed' THEN 1 ELSE 0 END), 0) AS completed_requests
                FROM HelpRequests
                """
            ) or {"total_requests": 0, "pending_requests": 0, "accepted_requests": 0, "completed_requests": 0}

            vol_row = db.fetchone("SELECT COUNT(*) AS cnt FROM Volunteers")
            user_row = db.fetchone("SELECT COUNT(*) AS cnt FROM Users")
            stats["volunteer_count"] = vol_row["cnt"] if vol_row else 0
            stats["user_count"] = user_row["cnt"] if user_row else 0

            recent_requests = db.fetchall(
                """
                SELECT r.id, r.title, r.category, r.description, r.location, r.status, r.created_at,
                       u.name AS requester_name, u.avatar_style AS requester_avatar
                FROM HelpRequests r
                JOIN Users u ON r.user_id = u.id
                WHERE r.status != 'Cancelled'
                ORDER BY r.created_at DESC, r.id DESC
                LIMIT 6
                """
            )
        finally:
            db.close()

        return render_template("index.html", stats=stats, recent_requests=recent_requests)

    @app.route("/about")
    def about() -> str:
        db = get_db_connection()
        try:
            impact = db.fetchone(
                """
                SELECT
                    (SELECT COUNT(*) FROM Users) AS total_users,
                    (SELECT COUNT(*) FROM Volunteers) AS total_volunteers,
                    (SELECT COUNT(*) FROM HelpRequests WHERE status = 'Completed') AS completed_helps
                """
            ) or {"total_users": 0, "total_volunteers": 0, "completed_helps": 0}
        finally:
            db.close()
        return render_template("about.html", impact=impact)

    @app.route("/contact", methods=["GET", "POST"])
    def contact() -> Any:
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip()
            message = request.form.get("message", "").strip()

            if not name or not email or not message:
                flash("Please fill in your name, email, and message.", "danger")
                return render_template("contact.html", form_data={"name": name, "email": email, "message": message})
            if "@" not in email or "." not in email:
                flash("Please enter a valid email address.", "danger")
                return render_template("contact.html", form_data={"name": name, "email": email, "message": message})

            db = get_db_connection()
            try:
                db.execute(
                    "INSERT INTO ContactMessages (name, email, message) VALUES (%s, %s, %s)",
                    (name, email, message),
                )
                db.commit()
            finally:
                db.close()

            session["celebrate"] = "Message Sent! Our community team will respond shortly."
            flash("Thank you for reaching out! Your message has been received.", "success")
            return redirect(url_for("contact"))

        return render_template("contact.html", form_data={})

    @app.route("/privacy")
    def privacy() -> str:
        return render_template("legal.html", doc_type="privacy")

    @app.route("/terms")
    def terms() -> str:
        return render_template("legal.html", doc_type="terms")

    # ------------------------------------------------------------------
    # Authentication Routes
    # ------------------------------------------------------------------
    @app.route("/register", methods=["GET", "POST"])
    def register() -> Any:
        if g.user is not None:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            aadhaar_raw = request.form.get("aadhaar_number", "").strip()
            aadhaar = _normalize_aadhaar(aadhaar_raw)
            location = request.form.get("location", "").strip()
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")

            form_data = {
                "name": name,
                "email": email,
                "aadhaar_number": aadhaar_raw,
                "location": location,
            }

            if not name or not email or not password:
                flash("Name, email, and password are required.", "danger")
                return render_template("register.html", form_data=form_data)
            if aadhaar and not re.fullmatch(r"\d{12}", aadhaar):
                flash("Aadhaar number must be exactly 12 digits.", "danger")
                return render_template("register.html", form_data=form_data)
            if len(password) < 6:
                flash("Password must be at least 6 characters long.", "danger")
                return render_template("register.html", form_data=form_data)
            if password != confirm_password:
                flash("Passwords do not match.", "danger")
                return render_template("register.html", form_data=form_data)

            db = get_db_connection()
            try:
                existing = db.fetchone("SELECT id FROM Users WHERE LOWER(email) = LOWER(%s)", (email,))
                if existing:
                    flash("An account with this email already exists. Please log in.", "warning")
                    return render_template("register.html", form_data=form_data)

                if aadhaar:
                    existing_aadhaar = db.fetchone(
                        "SELECT id FROM Users WHERE aadhaar_number = %s",
                        (aadhaar,),
                    )
                    if existing_aadhaar:
                        flash("An account with this Aadhaar number already exists. Please log in.", "warning")
                        return render_template("register.html", form_data=form_data)

                pw_hash = generate_password_hash(password)
                created = db.execute(
                    """
                    INSERT INTO Users (name, email, aadhaar_number, password_hash, location)
                    VALUES (%s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (name, email, aadhaar or None, pw_hash, location),
                )
                db.commit()
                session["user_id"] = created["id"]
                session["celebrate"] = f"Welcome to HelpHub, {name}!"
                flash("Account created successfully! Welcome to HelpHub.", "success")
                return redirect(url_for("dashboard"))
            finally:
                db.close()

        return render_template("register.html", form_data={})

    @app.route("/login", methods=["GET", "POST"])
    def login() -> Any:
        if g.user is not None:
            return redirect(url_for("dashboard"))

        next_url = request.args.get("next") or request.form.get("next")
        login_method = request.args.get("method", "email").strip().lower()
        if login_method not in ("email", "aadhaar", "otp"):
            login_method = "email"

        if request.method == "POST":
            login_method = request.form.get("login_method", "email").strip().lower()
            identifier = (request.form.get("identifier") or request.form.get("email") or "").strip()
            password = request.form.get("password", "")

            # Auto-detect 12-digit Aadhaar if submitted via legacy 'email' field without method toggle
            normalized = _normalize_aadhaar(identifier)
            if login_method != "aadhaar" and not request.form.get("login_method") and re.fullmatch(r"\d{12}", normalized):
                login_method = "aadhaar"

            if login_method == "aadhaar":
                if not re.fullmatch(r"\d{12}", normalized):
                    flash("Please enter a valid 12-digit Aadhaar number.", "danger")
                    return render_template(
                        "login.html", identifier=identifier, login_method="aadhaar", next_url=next_url
                    )
                db = get_db_connection()
                try:
                    user = db.fetchone(
                        "SELECT id, name, email, aadhaar_number, password_hash FROM Users WHERE aadhaar_number = %s",
                        (normalized,),
                    )
                finally:
                    db.close()
            else:
                login_method = "email"
                email_val = identifier.lower()
                db = get_db_connection()
                try:
                    user = db.fetchone(
                        "SELECT id, name, email, aadhaar_number, password_hash FROM Users WHERE LOWER(email) = LOWER(%s)",
                        (email_val,),
                    )
                finally:
                    db.close()

            if user is None or not check_password_hash(user["password_hash"], password):
                flash("Invalid credentials. Please check your details and password.", "danger")
                return render_template(
                    "login.html", identifier=identifier, login_method=login_method, next_url=next_url
                )

            session.pop("pending_otp", None)
            session["user_id"] = user["id"]
            flash(f"Welcome back, {user['name']}!", "success")
            if _is_safe_next_url(next_url):
                return redirect(next_url)  # type: ignore[arg-type]
            return redirect(url_for("dashboard"))

        return render_template(
            "login.html",
            identifier="",
            login_method=login_method,
            next_url=next_url,
            pending_otp=session.get("pending_otp"),
        )

    @app.route("/login/otp/send", methods=["POST"])
    def login_otp_send() -> Any:
        if g.user is not None:
            return redirect(url_for("dashboard"))

        next_url = request.form.get("next")
        identifier = request.form.get("identifier", "").strip()
        aadhaar = _normalize_aadhaar(identifier)

        if not re.fullmatch(r"\d{12}", aadhaar):
            flash("Please enter a valid 12-digit Aadhaar number to receive an OTP.", "danger")
            return render_template("login.html", identifier=identifier, login_method="otp", next_url=next_url)

        db = get_db_connection()
        try:
            user = db.fetchone(
                "SELECT id, name, aadhaar_number FROM Users WHERE aadhaar_number = %s",
                (aadhaar,),
            )
            if user is None:
                flash("No HelpHub account is linked to this Aadhaar number.", "danger")
                return render_template("login.html", identifier=identifier, login_method="otp", next_url=next_url)

            otp_code = _create_otp(db, user["id"], "login", aadhaar)
            db.commit()
        finally:
            db.close()

        session["pending_otp"] = {
            "user_id": user["id"],
            "name": user["name"],
            "aadhaar": aadhaar,
            "demo_code": otp_code,
        }
        flash(f"6-digit OTP sent! (Demo OTP: {otp_code} — valid for 5 minutes)", "info")
        return redirect(url_for("login", method="otp", next=next_url) if next_url else url_for("login", method="otp"))

    @app.route("/login/otp/verify", methods=["POST"])
    def login_otp_verify() -> Any:
        if g.user is not None:
            return redirect(url_for("dashboard"))

        next_url = request.form.get("next")
        pending = session.get("pending_otp")
        if not pending or "user_id" not in pending:
            flash("Your OTP session expired. Please request a new OTP.", "warning")
            return redirect(url_for("login", method="otp"))

        otp_input = request.form.get("otp_code", "")
        db = get_db_connection()
        try:
            ok, msg = _verify_otp(db, pending["user_id"], "login", otp_input)
            if ok:
                db.execute("UPDATE Users SET aadhaar_verified = TRUE WHERE id = %s", (pending["user_id"],))
            db.commit()
        finally:
            db.close()

        if not ok:
            flash(msg, "danger")
            return redirect(url_for("login", method="otp"))

        session.pop("pending_otp", None)
        session["user_id"] = pending["user_id"]
        session["celebrate"] = f"OTP Verified! Welcome back, {pending['name']}."
        flash(f"OTP verified! Welcome back, {pending['name']}.", "success")
        if _is_safe_next_url(next_url):
            return redirect(next_url)  # type: ignore[arg-type]
        return redirect(url_for("dashboard"))

    @app.route("/login/otp/reset", methods=["POST"])
    def login_otp_reset() -> Any:
        session.pop("pending_otp", None)
        return redirect(url_for("login", method="otp"))

    @app.route("/logout", methods=["GET", "POST"])
    def logout() -> Any:
        session.pop("user_id", None)
        flash("You have been safely logged out.", "info")
        return redirect(url_for("index"))

    # ------------------------------------------------------------------
    # Dashboard & User Request Management
    # ------------------------------------------------------------------
    @app.route("/dashboard")
    @login_required
    def dashboard() -> str:
        db = get_db_connection()
        try:
            community_stats = db.fetchone(
                """
                SELECT
                    COUNT(*) AS total,
                    COALESCE(SUM(CASE WHEN status = 'Pending' THEN 1 ELSE 0 END), 0) AS pending,
                    COALESCE(SUM(CASE WHEN status = 'Accepted' THEN 1 ELSE 0 END), 0) AS accepted,
                    COALESCE(SUM(CASE WHEN status = 'Completed' THEN 1 ELSE 0 END), 0) AS completed,
                    COALESCE(SUM(CASE WHEN status = 'Cancelled' THEN 1 ELSE 0 END), 0) AS cancelled
                FROM HelpRequests
                """
            ) or {"total": 0, "pending": 0, "accepted": 0, "completed": 0, "cancelled": 0}

            personal_stats = db.fetchone(
                """
                SELECT
                    COUNT(*) AS total,
                    COALESCE(SUM(CASE WHEN status = 'Pending' THEN 1 ELSE 0 END), 0) AS pending,
                    COALESCE(SUM(CASE WHEN status = 'Accepted' THEN 1 ELSE 0 END), 0) AS accepted,
                    COALESCE(SUM(CASE WHEN status = 'Completed' THEN 1 ELSE 0 END), 0) AS completed
                FROM HelpRequests
                WHERE user_id = %s
                """,
                (g.user["id"],),
            ) or {"total": 0, "pending": 0, "accepted": 0, "completed": 0}

            recent_mine = db.fetchall(
                """
                SELECT r.*, vu.name AS volunteer_name
                FROM HelpRequests r
                LEFT JOIN Volunteers v ON r.volunteer_id = v.id
                LEFT JOIN Users vu ON v.user_id = vu.id
                WHERE r.user_id = %s
                ORDER BY r.updated_at DESC, r.id DESC
                LIMIT 4
                """,
                (g.user["id"],),
            )

            nearby_open = db.fetchall(
                """
                SELECT r.*, u.name AS requester_name, u.avatar_style AS requester_avatar
                FROM HelpRequests r
                JOIN Users u ON r.user_id = u.id
                WHERE r.status = 'Pending' AND r.user_id != %s
                ORDER BY r.created_at DESC, r.id DESC
                LIMIT 4
                """,
                (g.user["id"],),
            )
        finally:
            db.close()

        total_active = max(community_stats["total"] - community_stats["cancelled"], 0)
        completion_rate = round((community_stats["completed"] / total_active) * 100) if total_active > 0 else 0

        return render_template(
            "dashboard.html",
            stats=community_stats,
            personal_stats=personal_stats,
            completion_rate=completion_rate,
            recent_mine=recent_mine,
            nearby_open=nearby_open,
        )

    @app.route("/requests/new", methods=["GET", "POST"])
    @app.route("/create-request", methods=["GET", "POST"])
    @login_required
    def create_request() -> Any:
        if request.method == "POST":
            title = request.form.get("title", "").strip()
            category = request.form.get("category", "").strip()
            description = request.form.get("description", "").strip()
            location = request.form.get("location", "").strip()

            form_data = {
                "title": title,
                "category": category,
                "description": description,
                "location": location,
            }

            if not title or not category or not description or not location:
                flash("All fields (Title, Category, Description, Location) are required.", "danger")
                return render_template("create_request.html", form_data=form_data)
            if category not in CATEGORIES:
                flash("Please select a valid help category.", "danger")
                return render_template("create_request.html", form_data=form_data)

            db = get_db_connection()
            try:
                db.execute(
                    """
                    INSERT INTO HelpRequests (user_id, title, category, description, location, status)
                    VALUES (%s, %s, %s, %s, %s, 'Pending')
                    """,
                    (g.user["id"], title, category, description, location),
                )
                db.commit()
            finally:
                db.close()

            session["celebrate"] = "Help Request Published! Nearby volunteers can now see it."
            flash("Your help request has been published!", "success")
            return redirect(url_for("my_requests"))

        default_location = g.user.get("location", "")
        return render_template("create_request.html", form_data={"location": default_location})

    @app.route("/my-requests")
    @login_required
    def my_requests() -> str:
        q = request.args.get("q", "").strip()
        status_filter = request.args.get("status", "").strip()
        category_filter = request.args.get("category", "").strip()

        conditions = ["r.user_id = %s"]
        params: list[Any] = [g.user["id"]]

        if q:
            conditions.append("(r.title ILIKE %s OR r.description ILIKE %s OR r.location ILIKE %s)")
            like_q = f"%{q}%"
            params.extend([like_q, like_q, like_q])
        if status_filter in STATUSES:
            conditions.append("r.status = %s")
            params.append(status_filter)
        if category_filter in CATEGORIES:
            conditions.append("r.category = %s")
            params.append(category_filter)

        where_sql = " AND ".join(conditions)

        db = get_db_connection()
        try:
            requests_list = db.fetchall(
                f"""
                SELECT r.*, vu.name AS volunteer_name, vu.email AS volunteer_email, v.availability AS volunteer_availability
                FROM HelpRequests r
                LEFT JOIN Volunteers v ON r.volunteer_id = v.id
                LEFT JOIN Users vu ON v.user_id = vu.id
                WHERE {where_sql}
                ORDER BY r.created_at DESC, r.id DESC
                """,
                tuple(params),
            )
        finally:
            db.close()

        return render_template(
            "my_requests.html",
            requests_list=requests_list,
            filters={"q": q, "status": status_filter, "category": category_filter},
        )

    @app.route("/requests/<int:req_id>/edit", methods=["GET", "POST"])
    @login_required
    def edit_request(req_id: int) -> Any:
        db = get_db_connection()
        try:
            help_req = db.fetchone("SELECT * FROM HelpRequests WHERE id = %s", (req_id,))
            if help_req is None:
                abort(404)
            if help_req["user_id"] != g.user["id"]:
                flash("You can only edit your own help requests.", "danger")
                return redirect(url_for("my_requests"))

            if request.method == "POST":
                title = request.form.get("title", "").strip()
                category = request.form.get("category", "").strip()
                description = request.form.get("description", "").strip()
                location = request.form.get("location", "").strip()
                status = request.form.get("status", help_req["status"]).strip()

                if not title or not category or not description or not location:
                    flash("All fields are required.", "danger")
                    return render_template("edit_request.html", req=help_req)
                if category not in CATEGORIES:
                    flash("Invalid category selected.", "danger")
                    return render_template("edit_request.html", req=help_req)
                if status not in STATUSES:
                    status = help_req["status"]

                db.execute(
                    """
                    UPDATE HelpRequests
                    SET title = %s, category = %s, description = %s, location = %s, status = %s,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = %s AND user_id = %s
                    """,
                    (title, category, description, location, status, req_id, g.user["id"]),
                )
                db.commit()
                flash("Help request updated successfully.", "success")
                return redirect(url_for("my_requests"))
        finally:
            db.close()

        return render_template("edit_request.html", req=help_req)

    @app.route("/requests/<int:req_id>/cancel", methods=["POST"])
    @login_required
    def cancel_request(req_id: int) -> Any:
        db = get_db_connection()
        try:
            help_req = db.fetchone("SELECT * FROM HelpRequests WHERE id = %s", (req_id,))
            if help_req is None:
                abort(404)
            if help_req["user_id"] != g.user["id"]:
                flash("You can only cancel your own requests.", "danger")
                return redirect(url_for("my_requests"))
            if help_req["status"] == "Completed":
                flash("Completed requests cannot be cancelled.", "warning")
                return redirect(url_for("my_requests"))

            db.execute(
                "UPDATE HelpRequests SET status = 'Cancelled', updated_at = CURRENT_TIMESTAMP WHERE id = %s",
                (req_id,),
            )
            db.commit()
            flash("Request marked as cancelled.", "info")
        finally:
            db.close()
        return redirect(url_for("my_requests"))

    @app.route("/requests/<int:req_id>/delete", methods=["POST"])
    @login_required
    def delete_request(req_id: int) -> Any:
        db = get_db_connection()
        try:
            help_req = db.fetchone("SELECT id, user_id FROM HelpRequests WHERE id = %s", (req_id,))
            if help_req is None:
                abort(404)
            if help_req["user_id"] != g.user["id"]:
                flash("You can only delete your own requests.", "danger")
                return redirect(url_for("my_requests"))

            db.execute("DELETE FROM HelpRequests WHERE id = %s AND user_id = %s", (req_id, g.user["id"]))
            db.commit()
            flash("Help request deleted.", "info")
        finally:
            db.close()
        return redirect(url_for("my_requests"))

    # ------------------------------------------------------------------
    # Volunteer Dashboard & Actions
    # ------------------------------------------------------------------
    @app.route("/volunteer")
    @login_required
    def volunteer_dashboard() -> str:
        q = request.args.get("q", "").strip()
        category_filter = request.args.get("category", "").strip()
        location_filter = request.args.get("location", "").strip()
        status_filter = request.args.get("status", "").strip()
        view_mode = request.args.get("view", "all").strip()

        conditions = ["r.status != 'Cancelled'"]
        params: list[Any] = []

        if view_mode == "mine" and g.volunteer:
            conditions.append("r.volunteer_id = %s")
            params.append(g.volunteer["id"])
        elif view_mode == "mine":
            conditions.append("1 = 0")

        if q:
            conditions.append("(r.title ILIKE %s OR r.description ILIKE %s OR r.location ILIKE %s)")
            like_q = f"%{q}%"
            params.extend([like_q, like_q, like_q])
        if category_filter in CATEGORIES:
            conditions.append("r.category = %s")
            params.append(category_filter)
        if location_filter:
            conditions.append("r.location ILIKE %s")
            params.append(f"%{location_filter}%")
        if status_filter in ("Pending", "Accepted", "Completed"):
            conditions.append("r.status = %s")
            params.append(status_filter)

        where_sql = " AND ".join(conditions)

        db = get_db_connection()
        try:
            requests_list = db.fetchall(
                f"""
                SELECT r.*,
                       u.name AS requester_name,
                       u.avatar_style AS requester_avatar,
                       v.user_id AS volunteer_user_id,
                       vu.name AS volunteer_name
                FROM HelpRequests r
                JOIN Users u ON r.user_id = u.id
                LEFT JOIN Volunteers v ON r.volunteer_id = v.id
                LEFT JOIN Users vu ON v.user_id = vu.id
                WHERE {where_sql}
                ORDER BY
                    CASE r.status WHEN 'Pending' THEN 1 WHEN 'Accepted' THEN 2 ELSE 3 END,
                    CASE r.category WHEN 'Emergency' THEN 0 ELSE 1 END,
                    r.created_at DESC,
                    r.id DESC
                """,
                tuple(params),
            )

            loc_rows = db.fetchall(
                "SELECT DISTINCT location FROM HelpRequests WHERE status != 'Cancelled' ORDER BY location ASC"
            )
            locations = [row["location"] for row in loc_rows]
        finally:
            db.close()

        return render_template(
            "volunteer.html",
            requests_list=requests_list,
            locations=locations,
            filters={
                "q": q,
                "category": category_filter,
                "location": location_filter,
                "status": status_filter,
                "view": view_mode,
            },
        )

    @app.route("/volunteer/register", methods=["POST"])
    @login_required
    def volunteer_register() -> Any:
        availability = request.form.get("availability", "Available").strip() or "Available"
        service_area = request.form.get("service_area", "").strip()
        skills = request.form.get("skills", "").strip()

        db = get_db_connection()
        try:
            existing = db.fetchone("SELECT id FROM Volunteers WHERE user_id = %s", (g.user["id"],))
            if existing:
                db.execute(
                    """
                    UPDATE Volunteers
                    SET availability = %s, service_area = %s, skills = %s
                    WHERE user_id = %s
                    """,
                    (availability, service_area, skills, g.user["id"]),
                )
                flash("Volunteer availability updated!", "success")
            else:
                db.execute(
                    """
                    INSERT INTO Volunteers (user_id, availability, service_area, skills)
                    VALUES (%s, %s, %s, %s)
                    """,
                    (g.user["id"], availability, service_area, skills),
                )
                session["celebrate"] = "You're now registered as a HelpHub Volunteer!"
                flash("Welcome to the Volunteer Network!", "success")
            db.commit()
        finally:
            db.close()

        return redirect(url_for("volunteer_dashboard"))

    @app.route("/volunteer/accept/<int:req_id>", methods=["POST"])
    @login_required
    def accept_request(req_id: int) -> Any:
        db = get_db_connection()
        try:
            help_req = db.fetchone("SELECT * FROM HelpRequests WHERE id = %s", (req_id,))
            if help_req is None:
                abort(404)
            if help_req["user_id"] == g.user["id"]:
                flash("You cannot accept your own help request.", "warning")
                return redirect(url_for("volunteer_dashboard"))
            if help_req["status"] != "Pending":
                flash("This request has already been accepted or closed.", "warning")
                return redirect(url_for("volunteer_dashboard"))

            volunteer_id = _ensure_volunteer_profile(db, g.user)
            db.execute(
                """
                UPDATE HelpRequests
                SET volunteer_id = %s, status = 'Accepted', updated_at = CURRENT_TIMESTAMP
                WHERE id = %s
                """,
                (volunteer_id, req_id),
            )
            db.commit()
            session["celebrate"] = f"Thank you for stepping up! You accepted \"{help_req['title']}\"."
            flash("Request accepted! You can mark it completed once finished.", "success")
        finally:
            db.close()

        return redirect(url_for("volunteer_dashboard"))

    @app.route("/volunteer/complete/<int:req_id>", methods=["POST"])
    @login_required
    def complete_request(req_id: int) -> Any:
        db = get_db_connection()
        try:
            help_req = db.fetchone(
                """
                SELECT r.*, v.user_id AS volunteer_user_id
                FROM HelpRequests r
                LEFT JOIN Volunteers v ON r.volunteer_id = v.id
                WHERE r.id = %s
                """,
                (req_id,),
            )
            if help_req is None:
                abort(404)
            if help_req["status"] != "Accepted":
                flash("Only accepted requests can be marked completed.", "warning")
                return redirect(url_for("volunteer_dashboard"))

            is_assigned_volunteer = help_req["volunteer_user_id"] == g.user["id"]
            is_requester = help_req["user_id"] == g.user["id"]
            if not (is_assigned_volunteer or is_requester):
                flash("Only the assigned volunteer or requester can complete this task.", "danger")
                return redirect(url_for("volunteer_dashboard"))

            db.execute(
                "UPDATE HelpRequests SET status = 'Completed', updated_at = CURRENT_TIMESTAMP WHERE id = %s",
                (req_id,),
            )
            if help_req["volunteer_id"]:
                db.execute(
                    "UPDATE Volunteers SET completed_count = completed_count + 1 WHERE id = %s",
                    (help_req["volunteer_id"],),
                )
            db.commit()
            session["celebrate"] = "Kindness Delivered! Request marked as Completed."
            flash("Awesome work! Request marked as completed.", "success")
        finally:
            db.close()

        next_target = request.form.get("next")
        if _is_safe_next_url(next_target):
            return redirect(next_target)  # type: ignore[arg-type]
        return redirect(url_for("volunteer_dashboard"))

    # ------------------------------------------------------------------
    # Profile Page
    # ------------------------------------------------------------------
    @app.route("/profile", methods=["GET", "POST"])
    @login_required
    def profile() -> Any:
        db = get_db_connection()
        try:
            user_stats = db.fetchone(
                """
                SELECT
                    COUNT(*) AS requests_created,
                    COALESCE(SUM(CASE WHEN status = 'Completed' THEN 1 ELSE 0 END), 0) AS requests_resolved
                FROM HelpRequests
                WHERE user_id = %s
                """,
                (g.user["id"],),
            ) or {"requests_created": 0, "requests_resolved": 0}

            if request.method == "POST":
                name = request.form.get("name", "").strip()
                email = request.form.get("email", "").strip().lower()
                aadhaar = _normalize_aadhaar(request.form.get("aadhaar_number", ""))
                location = request.form.get("location", "").strip()
                bio = request.form.get("bio", "").strip()
                avatar_style = request.form.get("avatar_style", g.user["avatar_style"]).strip()
                current_password = request.form.get("current_password", "")
                new_password = request.form.get("new_password", "")
                confirm_password = request.form.get("confirm_password", "")

                if avatar_style not in AVATAR_STYLES:
                    avatar_style = "cyan"

                if not name or not email:
                    flash("Name and email cannot be empty.", "danger")
                    return redirect(url_for("profile"))

                if aadhaar and not re.fullmatch(r"\d{12}", aadhaar):
                    flash("Aadhaar number must be exactly 12 digits.", "danger")
                    return redirect(url_for("profile"))

                conflict = db.fetchone(
                    "SELECT id FROM Users WHERE LOWER(email) = LOWER(%s) AND id != %s",
                    (email, g.user["id"]),
                )
                if conflict:
                    flash("That email address is already in use by another account.", "danger")
                    return redirect(url_for("profile"))

                if aadhaar:
                    aadhaar_conflict = db.fetchone(
                        "SELECT id FROM Users WHERE aadhaar_number = %s AND id != %s",
                        (aadhaar, g.user["id"]),
                    )
                    if aadhaar_conflict:
                        flash("That Aadhaar number is already linked to another account.", "danger")
                        return redirect(url_for("profile"))

                aadhaar_changed = (aadhaar or None) != g.user.get("aadhaar_number")
                verified_val = False if aadhaar_changed else bool(g.user.get("aadhaar_verified"))

                if new_password:
                    user_pw = db.fetchone("SELECT password_hash FROM Users WHERE id = %s", (g.user["id"],))
                    if not current_password or not user_pw or not check_password_hash(
                        user_pw["password_hash"], current_password
                    ):
                        flash("Current password is incorrect.", "danger")
                        return redirect(url_for("profile"))
                    if len(new_password) < 6:
                        flash("New password must be at least 6 characters long.", "danger")
                        return redirect(url_for("profile"))
                    if new_password != confirm_password:
                        flash("New passwords do not match.", "danger")
                        return redirect(url_for("profile"))
                    db.execute(
                        """
                        UPDATE Users
                        SET name = %s, email = %s, aadhaar_number = %s, aadhaar_verified = %s,
                            location = %s, bio = %s, avatar_style = %s, password_hash = %s
                        WHERE id = %s
                        """,
                        (
                            name,
                            email,
                            aadhaar or None,
                            verified_val,
                            location,
                            bio,
                            avatar_style,
                            generate_password_hash(new_password),
                            g.user["id"],
                        ),
                    )
                else:
                    db.execute(
                        """
                        UPDATE Users
                        SET name = %s, email = %s, aadhaar_number = %s, aadhaar_verified = %s,
                            location = %s, bio = %s, avatar_style = %s
                        WHERE id = %s
                        """,
                        (name, email, aadhaar or None, verified_val, location, bio, avatar_style, g.user["id"]),
                    )

                if aadhaar_changed:
                    session.pop("profile_otp_code", None)
                db.commit()
                flash("Profile updated successfully!", "success")
                return redirect(url_for("profile"))
        finally:
            db.close()

        return render_template("profile.html", user_stats=user_stats, profile_otp_code=session.get("profile_otp_code"))

    @app.route("/profile/otp/send", methods=["POST"])
    @login_required
    def profile_otp_send() -> Any:
        aadhaar = g.user.get("aadhaar_number")
        if not aadhaar:
            flash("Please save your 12-digit Aadhaar number in your profile first.", "warning")
            return redirect(url_for("profile"))

        db = get_db_connection()
        try:
            otp_code = _create_otp(db, g.user["id"], "verify_aadhaar", aadhaar)
            db.commit()
        finally:
            db.close()

        session["profile_otp_code"] = otp_code
        flash(f"Verification OTP generated! (Demo OTP: {otp_code} — valid for 5 minutes)", "info")
        return redirect(url_for("profile"))

    @app.route("/profile/otp/verify", methods=["POST"])
    @login_required
    def profile_otp_verify() -> Any:
        otp_input = request.form.get("otp_code", "")
        db = get_db_connection()
        try:
            ok, msg = _verify_otp(db, g.user["id"], "verify_aadhaar", otp_input)
            if ok:
                db.execute("UPDATE Users SET aadhaar_verified = TRUE WHERE id = %s", (g.user["id"],))
            db.commit()
        finally:
            db.close()

        if not ok:
            flash(msg, "danger")
            return redirect(url_for("profile"))

        session.pop("profile_otp_code", None)
        session["celebrate"] = "Your Aadhaar number is now OTP-verified!"
        flash("Aadhaar verified successfully!", "success")
        return redirect(url_for("profile"))

    # ------------------------------------------------------------------
    # Error Handlers
    # ------------------------------------------------------------------
    @app.errorhandler(404)
    def not_found(error: Any) -> tuple[str, int]:
        return render_template("errors/404.html"), 404

    @app.errorhandler(403)
    def forbidden(error: Any) -> tuple[str, int]:
        return render_template("errors/500.html", error_title="403 – Action Blocked", error_message=str(error)), 403

    @app.errorhandler(500)
    def internal_error(error: Any) -> tuple[str, int]:
        return (
            render_template(
                "errors/500.html",
                error_title="500 – Something Went Wrong",
                error_message="An unexpected error occurred. Please try again shortly.",
            ),
            500,
        )

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG", "1") == "1", host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
