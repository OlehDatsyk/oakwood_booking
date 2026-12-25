# Oakwood Life Center - Booking System

> **Live demo:** [oakwood-booking.onrender.com](https://oakwood-booking.onrender.com) · **Repository:** [OlehDatsyk/oakwood_booking](https://github.com/OlehDatsyk/oakwood_booking)
>
> Hosted on Render's free plan, so the first visit after a quiet spell can take up to a minute while the service wakes up.

A Python/Flask web app for the Oakwood Life Center. Members create an
account (with personal, education and work details), log in, and then
book, view, edit and delete class sessions - **Spinning**, **Swimming**,
and **Weight Room**.

## Why this satisfies the brief

- **User interface**: a full web UI (Flask + Jinja2 templates + Bootstrap),
  not a command-line script.
- **External database, not a CSV/text file**: all data (accounts and
  bookings) is stored in a genuine relational database - SQLite,
  accessed only through parameterised SQL in `db.py` (never string-built
  queries, so it's also safe from SQL injection). Point `db.py` at
  PostgreSQL/MySQL instead by swapping `get_db()` for a real
  client/server connection - the rest of the app is unaffected.
- **Hash/salt security on data access**: passwords are never stored in
  plain text. `security.py` generates a unique random 16-byte salt per
  user and derives the stored value with PBKDF2-HMAC-SHA256 (200,000
  iterations). Login re-derives the hash from the entered password and
  the stored salt and compares it in constant time
  (`secrets.compare_digest`), so timing attacks and rainbow-table /
  plain hash-lookup attacks don't work even if the database leaks.
- **Accounts, date-based session booking, and multi-session edit/delete/
  view** are all implemented (see *Features* below).

## Requirements

- Python 3.10+
- Flask (the only third-party dependency - everything else, including
  the database layer and the password hashing, uses only the Python
  standard library: `sqlite3`, `hashlib`, `secrets`)

```bash
pip install -r requirements.txt
```

## Run it

```bash
python app.py
```

Then open **http://127.0.0.1:5000** in a browser. A local SQLite file,
`oakwood.db`, is created automatically on first run in the project
folder - no separate database server to install.

Optional: set a fixed session-signing key for restarts to keep users
logged in (otherwise a random key is generated each run, which is fine
for local testing but logs everyone out when the app restarts):

```bash
export FLASK_SECRET_KEY="a-long-random-string"
python app.py
```

## Features

- **Create an account** - collects account credentials plus personal
  info (full name, date of birth, phone, address), education (highest
  qualification, institution, field of study) and work info
  (occupation, employer, years of experience).
- **Log in / log out** - session-cookie based login, with a
  `login_required` guard on every page that shows personal data or
  bookings.
- **Book a class** - pick Spinning, Swimming or Weight Room, a date
  (today or later), and a time slot; a simple 12-person capacity check
  stops a slot being overbooked.
- **View all sessions** - `My Sessions` lists every booking a member
  has made, past and upcoming, with status badges.
- **Edit a session** - change the class, date or time of any of your
  own bookings.
- **Delete a session** - cancel a booking with a confirmation prompt.
- **Ownership checks** - a member can only view/edit/delete their own
  bookings (attempting another user's booking ID returns 404).
- **CSRF protection** - every form carries a per-session token that is
  validated on submit.

## Project structure

```
oakwood_booking/
├── app.py Flask routes (auth, dashboard, booking CRUD)
├── db.py SQLite access layer (schema + parameterised queries)
├── security.py Password hashing/salting (PBKDF2-HMAC-SHA256)
├── requirements.txt
├── templates/
│   ├── base.html Shared layout/navigation
│   ├── register.html Account creation form
│   ├── login.html
│   ├── dashboard.html Member home page
│   ├── book_class.html Book a new session
│   ├── my_bookings.html View/edit/delete all sessions
│   └── edit_booking.html
└── static/ (empty - reserved for custom CSS/JS/images)
```

## Data model

**users** - id, username (unique), email (unique), password_hash,
password_salt, full_name, date_of_birth, phone, address,
education_level, institution, field_of_study, occupation, employer,
years_experience, created_at.

**bookings** - id, user_id (FK -> users), class_type
(Spinning/Swimming/Weight Room), session_date, session_time, status,
created_at.

## Testing it yourself

1. Go to `/register`, create an account - you'll be logged in
   automatically.
2. From the dashboard, click **Book a Class**, pick Spinning/Swimming/
   Weight Room, a date and a time.
3. Go to **My Sessions** to see all your bookings; try **Edit** to move
   a session, and **Delete** to cancel one.
4. To confirm the password security: open `oakwood.db` with any SQLite
   browser (or `sqlite3 oakwood.db "select username, password_hash,
   password_salt from users;"`) - you'll see only a random hex salt and
   a PBKDF2 hash, never the original password.

## Notes on scaling this up

This project intentionally uses only Flask + the Python standard
library (no Flask-SQLAlchemy/Flask-Login/Flask-WTF) so it has zero
extra dependencies and every security mechanism (hashing, salting,
sessions, CSRF) is visible in plain Python rather than hidden inside a
framework. For a larger production system you'd likely swap:

- SQLite -> PostgreSQL/MySQL (change `db.py`'s connection only),
- the hand-rolled session/CSRF logic -> Flask-Login + Flask-WTF,
- PBKDF2 -> bcrypt/argon2 (via the `passlib` or `argon2-cffi` packages),
  which are purpose-built password-hashing algorithms.

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Oleh Datsyk.
