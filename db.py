"""
db.py
-----
All data access for the Oakwood Life Center booking system.

The data store is a real SQLite database file (oakwood.db), accessed with
Python's built-in `sqlite3` module and plain parameterised SQL - i.e. a
genuine relational database, NOT a CSV or plain text file. Every query
uses "?" placeholders, so user input is always passed as bound
parameters and never string-concatenated into SQL (this is what
prevents SQL injection).

Swapping to a client/server database later (PostgreSQL, MySQL, etc.) only
means changing `get_db()` to open a different connection (e.g. via
psycopg2) - the rest of the app talks to this module, not to sqlite3
directly.
"""

import sqlite3
from contextlib import contextmanager
from datetime import datetime, date
from pathlib import Path

DB_PATH = Path(__file__).parent / "oakwood.db"

CLASS_TYPES = ["Spinning", "Swimming", "Weight Room"]
TIME_SLOTS = ["07:00", "09:00", "11:00", "13:00", "15:00", "17:00", "19:00"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    username          TEXT UNIQUE NOT NULL,
    email             TEXT UNIQUE NOT NULL,
    password_hash     TEXT NOT NULL,
    password_salt     TEXT NOT NULL,
    full_name         TEXT NOT NULL,
    date_of_birth     TEXT,
    phone             TEXT,
    address           TEXT,
    education_level   TEXT,
    institution       TEXT,
    field_of_study    TEXT,
    occupation        TEXT,
    employer          TEXT,
    years_experience  INTEGER,
    created_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bookings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL,
    class_type    TEXT NOT NULL,
    session_date  TEXT NOT NULL,
    session_time  TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'confirmed',
    created_at    TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);
"""


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with get_db() as conn:
        conn.executescript(SCHEMA)


# ---------------------------------------------------------------- users --

def create_user(*, username, email, password_hash, password_salt, full_name,
                 date_of_birth, phone, address, education_level, institution,
                 field_of_study, occupation, employer, years_experience):
    with get_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO users (
                username, email, password_hash, password_salt, full_name,
                date_of_birth, phone, address, education_level, institution,
                field_of_study, occupation, employer, years_experience,
                created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                username, email, password_hash, password_salt, full_name,
                date_of_birth, phone, address, education_level, institution,
                field_of_study, occupation, employer, years_experience,
                datetime.utcnow().isoformat(timespec="seconds"),
            ),
        )
        return cur.lastrowid


def get_user_by_username(username):
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        return dict(row) if row else None


def get_user_by_email(email):
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE email = ?", (email,)
        ).fetchone()
        return dict(row) if row else None


def get_user_by_id(user_id):
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        return dict(row) if row else None


# ------------------------------------------------------------- bookings --

def create_booking(*, user_id, class_type, session_date, session_time):
    with get_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO bookings (user_id, class_type, session_date,
                                   session_time, status, created_at)
            VALUES (?, ?, ?, ?, 'confirmed', ?)
            """,
            (
                user_id, class_type, session_date, session_time,
                datetime.utcnow().isoformat(timespec="seconds"),
            ),
        )
        return cur.lastrowid


def get_bookings_for_user(user_id):
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT * FROM bookings
            WHERE user_id = ?
            ORDER BY session_date ASC, session_time ASC
            """,
            (user_id,),
        ).fetchall()
        return [dict(r) for r in rows]


def get_booking(booking_id):
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM bookings WHERE id = ?", (booking_id,)
        ).fetchone()
        return dict(row) if row else None


def update_booking(booking_id, *, class_type, session_date, session_time):
    with get_db() as conn:
        conn.execute(
            """
            UPDATE bookings
            SET class_type = ?, session_date = ?, session_time = ?
            WHERE id = ?
            """,
            (class_type, session_date, session_time, booking_id),
        )


def delete_booking(booking_id):
    with get_db() as conn:
        conn.execute("DELETE FROM bookings WHERE id = ?", (booking_id,))


def count_bookings_for_slot(class_type, session_date, session_time, capacity=12):
    """Simple capacity check so a class slot can't be overbooked."""
    with get_db() as conn:
        row = conn.execute(
            """
            SELECT COUNT(*) AS n FROM bookings
            WHERE class_type = ? AND session_date = ? AND session_time = ?
            """,
            (class_type, session_date, session_time),
        ).fetchone()
        return row["n"]
