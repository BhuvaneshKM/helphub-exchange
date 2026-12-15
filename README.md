# HelpHub – Neighbourhood Help Exchange

A futuristic, responsive community platform built with **Python Flask**, **PostgreSQL**, **Jinja2**, **HTML5**, **CSS3**, and lightweight vanilla **JavaScript**.

## Features

- **Authentication**: Secure user registration, login, salted password hashing (`werkzeug.security`), CSRF protection, and logout.
- **Dashboard**: Animated statistics cards (Total, Pending, Accepted, Completed requests), community fulfillment progress bar, and quick action feeds.
- **Help Requests**: Create requests across 5 categories (`Grocery`, `Medicine`, `Elderly Help`, `Carry Items`, `Emergency`), edit, cancel, delete (with glass confirmation modal), and track live status badges (`🟡 Pending`, `🔵 Accepted`, `🟢 Completed`, `🔴 Cancelled`).
- **Volunteer Dashboard**: Volunteer availability registration, keyword search, category pills, location & status filters, one-click Accept & Mark Completed workflows.
- **Profile, About & Contact**: Update name/email/location/bio/avatar gradient/password, read Purpose/Vision/Mission, and submit contact messages stored in PostgreSQL.

## PostgreSQL Setup

1. Create a PostgreSQL database:
   ```bash
   createdb helphub
   ```
2. Copy `.env.example` to `.env` and configure your PostgreSQL credentials (`DATABASE_URL` or `PGHOST`/`PGDATABASE`/`PGUSER`/`PGPASSWORD`).
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Initialize schema and seed sample neighbourhood data:
   ```bash
   python3 seed.py
   ```
5. Run the Flask server:
   ```bash
   python3 app.py
   ```
   Open `http://localhost:5000`.

### Instant Local Demo Mode (Optional)
If PostgreSQL is not running yet during a quick preview, you can launch with SQLite demo mode:
```bash
HELPHUB_DB_MODE=sqlite python3 seed.py
HELPHUB_DB_MODE=sqlite python3 app.py
```

## Demo Accounts (after running `seed.py`)
- `aarav@helphub.local` (Aadhaar: `111122223333`) / `HelpHub@2027`
- `elena@helphub.local` (Aadhaar: `222233334444`) / `HelpHub@2027`
- `marcus@helphub.local` (Aadhaar: `333344445555`) / `HelpHub@2027`
- `priya@helphub.local` (Aadhaar: `444455556666`) / `HelpHub@2027`
