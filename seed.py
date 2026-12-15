"""Seed HelpHub with realistic neighbourhood sample data for demonstrations."""

from __future__ import annotations

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    def load_dotenv() -> bool:
        return False
from werkzeug.security import generate_password_hash

from db import get_db_connection, init_db

load_dotenv()


def seed_data() -> None:
    """Insert demo users, volunteer profiles, and help requests if empty."""
    init_db()
    db = get_db_connection()
    try:
        existing = db.fetchone("SELECT COUNT(*) AS cnt FROM Users")
        if existing and existing["cnt"] > 0:
            print("Database already contains data. Skipping seed.")
            return

        users = [
            (
                "Aarav Mehta",
                "aarav@helphub.local",
                "111122223333",
                generate_password_hash("HelpHub@2027"),
                "cyan",
                "Maple Street, Sector 4",
                "Happy to help neighbours with groceries and tech errands.",
            ),
            (
                "Elena Vance",
                "elena@helphub.local",
                "222233334444",
                generate_password_hash("HelpHub@2027"),
                "emerald",
                "Oakwood Avenue, West End",
                "Pharmacist & weekend community volunteer.",
            ),
            (
                "Marcus Sterling",
                "marcus@helphub.local",
                "333344445555",
                generate_password_hash("HelpHub@2027"),
                "blue",
                "Riverside Park, Block B",
                "Retired teacher who loves lending a hand nearby.",
            ),
            (
                "Priya Nair",
                "priya@helphub.local",
                "444455556666",
                generate_password_hash("HelpHub@2027"),
                "violet",
                "Cedar Lane, Downtown",
                "Community organizer and emergency response volunteer.",
            ),
        ]

        user_ids: dict[str, int] = {}
        for name, email, aadhaar_number, pw_hash, avatar_style, location, bio in users:
            res = db.execute(
                """
                INSERT INTO Users (name, email, aadhaar_number, password_hash, avatar_style, location, bio)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (name, email, aadhaar_number, pw_hash, avatar_style, location, bio),
            )
            user_ids[email] = res["id"]

        vol_elena = db.execute(
            """
            INSERT INTO Volunteers (user_id, availability, service_area, skills, completed_count)
            VALUES (%s, %s, %s, %s, %s)
            RETURNING id
            """,
            (
                user_ids["elena@helphub.local"],
                "Available",
                "Oakwood Avenue & Downtown",
                "Medicine pickup, Elderly check-ins",
                6,
            ),
        )["id"]

        vol_priya = db.execute(
            """
            INSERT INTO Volunteers (user_id, availability, service_area, skills, completed_count)
            VALUES (%s, %s, %s, %s, %s)
            RETURNING id
            """,
            (
                user_ids["priya@helphub.local"],
                "Available",
                "Cedar Lane & Maple Street",
                "Emergency response, Heavy lifting, Groceries",
                9,
            ),
        )["id"]

        requests_data = [
            (
                user_ids["marcus@helphub.local"],
                None,
                "Weekly fresh produce & dairy pickup",
                "Grocery",
                "Need someone heading past GreenMarket to pick up milk, oats, bananas, and wholemeal bread. Reimbursement ready via UPI or cash.",
                "Riverside Park, Block B",
                "Pending",
            ),
            (
                user_ids["aarav@helphub.local"],
                vol_elena,
                "Evening pharmacy prescription collection",
                "Medicine",
                "My grandmother's blood pressure refill is ready at CityCare Pharmacy before 7 PM. Prescription slip photo will be shared once accepted.",
                "Maple Street, Sector 4",
                "Accepted",
            ),
            (
                user_ids["marcus@helphub.local"],
                vol_priya,
                "Accompany senior neighbour to eye clinic",
                "Elderly Help",
                "Looking for a kind neighbour to help Mr. Sharma walk two blocks to Sunrise Eye Clinic tomorrow at 10 AM and return safely.",
                "Oakwood Avenue, West End",
                "Completed",
            ),
            (
                user_ids["aarav@helphub.local"],
                None,
                "Carry two 15kg rice sacks up 3rd floor",
                "Carry Items",
                "Elevator is under maintenance today; need an extra pair of hands for 10 minutes to carry grocery sacks upstairs.",
                "Maple Street, Sector 4",
                "Pending",
            ),
            (
                user_ids["elena@helphub.local"],
                None,
                "Urgent power outage torch & backup batteries",
                "Emergency",
                "Transformer tripped on Cedar Lane and an elderly neighbour needs AA batteries and a rechargeable lantern tonight.",
                "Cedar Lane, Downtown",
                "Pending",
            ),
            (
                user_ids["priya@helphub.local"],
                vol_elena,
                "Deliver warm soup & OTC cold relief",
                "Medicine",
                "Recovering from seasonal flu and cannot step out. Need paracetamol, lozenges, and ginger tea from the corner store.",
                "Cedar Lane, Downtown",
                "Completed",
            ),
        ]

        for uid, vid, title, category, description, location, status in requests_data:
            db.execute(
                """
                INSERT INTO HelpRequests (user_id, volunteer_id, title, category, description, location, status)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (uid, vid, title, category, description, location, status),
            )

        db.commit()
        print("Seeded HelpHub demo data successfully.")
    finally:
        db.close()


if __name__ == "__main__":
    seed_data()
