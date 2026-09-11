"""
Oakwood Life Center - Booking System
=====================================
A small Flask web app that lets a member create an account (collecting
personal, education and work details), log in, and book / view / edit /
delete class sessions (Spinning, Swimming, Weight Room).

Security highlights
--------------------
* Passwords are never stored in plain text. Each password is hashed with
  PBKDF2-HMAC-SHA256 using a unique random salt per user (see
  security.py). Only the salt + hash are stored in the database.
* All data lives in a real SQLite database (oakwood.db) accessed only
  through parameterised queries (db.py) - never a CSV/text file, and
  never raw string-built SQL.
* Every state-changing form (register, login, book, edit, delete)
  carries a per-session CSRF token that is validated on submit.
* Login state is kept in Flask's signed session cookie (itsdangerous),
  and every page that touches personal data or bookings is protected by
  a `login_required` decorator plus an ownership check (a user can only
  view/edit/delete their own bookings).
* The Flask secret key (used to sign session cookies) is read from the
  FLASK_SECRET_KEY environment variable in production; a random key is
  generated on each run otherwise (fine for local/dev use - see README).

Run locally:
    python app.py
Then open http://127.0.0.1:5000
"""

import os
import secrets
from datetime import date, datetime
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for, session, flash, abort
)

import db
from security import hash_password, verify_password, new_csrf_token

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)

db.init_db()


# --------------------------------------------------------------- helpers --

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def current_user():
    user_id = session.get("user_id")
    return db.get_user_by_id(user_id) if user_id else None


@app.context_processor
def inject_globals():
    return {
        "current_user": current_user(),
        "csrf_token": session.get("csrf_token", ""),
        "class_types": db.CLASS_TYPES,
        "time_slots": db.TIME_SLOTS,
    }


def ensure_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = new_csrf_token()
    return session["csrf_token"]


def check_csrf():
    submitted = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    if not expected or not secrets.compare_digest(submitted, expected):
        abort(400, description="Invalid or missing CSRF token.")


@app.before_request
def _prepare_request():
    ensure_csrf_token()


# ------------------------------------------------------------------ home --

@app.route("/")
def index():
    if current_user():
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


# ------------------------------------------------------------ auth: reg --

@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user():
        return redirect(url_for("dashboard"))

    form = {}
    if request.method == "POST":
        check_csrf()
        form = request.form.to_dict()

        username = form.get("username", "").strip()
        email = form.get("email", "").strip().lower()
        password = form.get("password", "")
        confirm_password = form.get("confirm_password", "")
        full_name = form.get("full_name", "").strip()

        errors = []
        if len(username) < 3:
            errors.append("Username must be at least 3 characters.")
        if "@" not in email or "." not in email.split("@")[-1]:
            errors.append("Please enter a valid email address.")
        if len(password) < 8:
            errors.append("Password must be at least 8 characters.")
        if password != confirm_password:
            errors.append("Passwords do not match.")
        if not full_name:
            errors.append("Full name is required.")
        if db.get_user_by_username(username):
            errors.append("That username is already taken.")
        if db.get_user_by_email(email):
            errors.append("An account with that email already exists.")

        years_experience = form.get("years_experience", "").strip()
        years_experience = int(years_experience) if years_experience.isdigit() else None

        if errors:
            for e in errors:
                flash(e, "danger")
        else:
            salt_hex, hash_hex = hash_password(password)
            user_id = db.create_user(
                username=username,
                email=email,
                password_hash=hash_hex,
                password_salt=salt_hex,
                full_name=full_name,
                date_of_birth=form.get("date_of_birth") or None,
                phone=form.get("phone", "").strip() or None,
                address=form.get("address", "").strip() or None,
                education_level=form.get("education_level", "").strip() or None,
                institution=form.get("institution", "").strip() or None,
                field_of_study=form.get("field_of_study", "").strip() or None,
                occupation=form.get("occupation", "").strip() or None,
                employer=form.get("employer", "").strip() or None,
                years_experience=years_experience,
            )
            session.clear()
            session["user_id"] = user_id
            flash("Account created successfully. Welcome to Oakwood Life Center!", "success")
            return redirect(url_for("dashboard"))

    return render_template("register.html", form=form)


# ------------------------------------------------------------ auth: log --

@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        check_csrf()
        identifier = request.form.get("identifier", "").strip()
        password = request.form.get("password", "")

        user = db.get_user_by_username(identifier) or db.get_user_by_email(identifier.lower())

        if user and verify_password(password, user["password_salt"], user["password_hash"]):
            session.clear()
            session["user_id"] = user["id"]
            flash(f"Welcome back, {user['full_name']}.", "success")
            next_url = request.args.get("next")
            return redirect(next_url or url_for("dashboard"))

        flash("Invalid username/email or password.", "danger")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


# ----------------------------------------------------------- dashboard --

@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    bookings = db.get_bookings_for_user(user["id"])
    today = date.today().isoformat()
    upcoming = [b for b in bookings if b["session_date"] >= today]
    return render_template("dashboard.html", user=user, upcoming=upcoming[:5],
                            total_bookings=len(bookings))


# -------------------------------------------------------------- booking --

@app.route("/book", methods=["GET", "POST"])
@login_required
def book_class():
    user = current_user()
    form = {}
    if request.method == "POST":
        check_csrf()
        form = request.form.to_dict()
        class_type = form.get("class_type", "")
        session_date = form.get("session_date", "")
        session_time = form.get("session_time", "")

        errors = []
        if class_type not in db.CLASS_TYPES:
            errors.append("Please choose a valid class.")
        if session_time not in db.TIME_SLOTS:
            errors.append("Please choose a valid time slot.")
        try:
            parsed_date = datetime.strptime(session_date, "%Y-%m-%d").date()
            if parsed_date < date.today():
                errors.append("You cannot book a session in the past.")
        except ValueError:
            errors.append("Please choose a valid date.")

        if not errors and db.count_bookings_for_slot(class_type, session_date, session_time) >= 12:
            errors.append("That session is fully booked - please choose another time.")

        if errors:
            for e in errors:
                flash(e, "danger")
        else:
            db.create_booking(
                user_id=user["id"],
                class_type=class_type,
                session_date=session_date,
                session_time=session_time,
            )
            flash(f"{class_type} booked for {session_date} at {session_time}.", "success")
            return redirect(url_for("my_bookings"))

    return render_template("book_class.html", form=form, today=date.today().isoformat())


@app.route("/bookings")
@login_required
def my_bookings():
    user = current_user()
    bookings = db.get_bookings_for_user(user["id"])
    today = date.today().isoformat()
    return render_template("my_bookings.html", bookings=bookings, today=today)


def _owned_booking_or_404(booking_id, user_id):
    booking = db.get_booking(booking_id)
    if not booking or booking["user_id"] != user_id:
        abort(404)
    return booking


@app.route("/bookings/<int:booking_id>/edit", methods=["GET", "POST"])
@login_required
def edit_booking(booking_id):
    user = current_user()
    booking = _owned_booking_or_404(booking_id, user["id"])

    if request.method == "POST":
        check_csrf()
        class_type = request.form.get("class_type", "")
        session_date = request.form.get("session_date", "")
        session_time = request.form.get("session_time", "")

        errors = []
        if class_type not in db.CLASS_TYPES:
            errors.append("Please choose a valid class.")
        if session_time not in db.TIME_SLOTS:
            errors.append("Please choose a valid time slot.")
        try:
            parsed_date = datetime.strptime(session_date, "%Y-%m-%d").date()
            if parsed_date < date.today():
                errors.append("You cannot move a session into the past.")
        except ValueError:
            errors.append("Please choose a valid date.")

        if errors:
            for e in errors:
                flash(e, "danger")
        else:
            db.update_booking(
                booking_id,
                class_type=class_type,
                session_date=session_date,
                session_time=session_time,
            )
            flash("Booking updated.", "success")
            return redirect(url_for("my_bookings"))
        booking = {**booking, "class_type": class_type,
                   "session_date": session_date, "session_time": session_time}

    return render_template("edit_booking.html", booking=booking)


@app.route("/bookings/<int:booking_id>/delete", methods=["POST"])
@login_required
def delete_booking(booking_id):
    user = current_user()
    _owned_booking_or_404(booking_id, user["id"])
    check_csrf()
    db.delete_booking(booking_id)
    flash("Booking cancelled.", "info")
    return redirect(url_for("my_bookings"))


if __name__ == "__main__":
    app.run(debug=True)
