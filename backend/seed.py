#!/usr/bin/env python3
"""Seed script — creates a demo organization and user for local development.

Usage:
    python seed.py              # Uses DATABASE_URL from .env / environment
    python seed.py --reset      # Drop and recreate all tables first

Default credentials:
    Email:    admin@infrasure.local
    Password: admin123
"""

import argparse
import sys

from app.core.database import Base, SessionLocal, engine
from app.core.security import hash_password
from app.models.models import Organization, User  # noqa: F401 — registers models


def seed(reset: bool = False):
    if reset:
        print("Dropping all tables...")
        Base.metadata.drop_all(bind=engine)

    print("Creating tables...")
    Base.metadata.create_all(bind=engine)

    db = SessionLocal()
    try:
        # Check if demo user already exists
        existing = db.query(User).filter(User.email == "admin@infrasure.local").first()
        if existing:
            print("Demo user already exists — skipping seed.")
            return

        # Create demo organization
        org = Organization(name="Infrasure Demo", tier="enterprise", max_assessments_per_year=10000)
        db.add(org)
        db.flush()

        # Create admin user
        admin = User(
            email="admin@infrasure.local",
            hashed_password=hash_password("admin123"),
            full_name="Demo Admin",
            role="admin",
            organization_id=org.id,
        )
        db.add(admin)

        # Create underwriter user
        underwriter = User(
            email="underwriter@infrasure.local",
            hashed_password=hash_password("underwriter123"),
            full_name="Demo Underwriter",
            role="underwriter",
            organization_id=org.id,
        )
        db.add(underwriter)

        db.commit()
        print("Seed complete.")
        print()
        print("  Admin login:")
        print("    Email:    admin@infrasure.local")
        print("    Password: admin123")
        print()
        print("  Underwriter login:")
        print("    Email:    underwriter@infrasure.local")
        print("    Password: underwriter123")
    except Exception as e:
        db.rollback()
        print(f"Error seeding database: {e}", file=sys.stderr)
        sys.exit(1)
    finally:
        db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Seed the Infrasure database")
    parser.add_argument("--reset", action="store_true", help="Drop and recreate all tables")
    args = parser.parse_args()
    seed(reset=args.reset)
