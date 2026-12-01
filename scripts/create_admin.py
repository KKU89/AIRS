import argparse
import getpass
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from database import db
from models import AuditLog, User
from utils.validators import validate_email


def main() -> int:
    parser = argparse.ArgumentParser(description="Create an initial AIRS administrator account.")
    parser.add_argument("--username", required=False, help="Admin username")
    parser.add_argument("--email", required=False, help="Admin email")
    parser.add_argument("--full-name", default="SOC Administrator", help="Admin full name")
    parser.add_argument("--password", required=False, help="Admin password (omit to prompt)")
    args = parser.parse_args()

    username = (args.username or input("Admin username: ")).strip()
    email = (args.email or input("Admin email: ")).strip().lower()
    full_name = args.full_name.strip()
    password = args.password or getpass.getpass("Admin password (min 8 chars): ")

    if len(username) < 3:
        print("Error: Username must be at least 3 characters.", file=sys.stderr)
        return 1
    if not validate_email(email):
        print("Error: Invalid email format.", file=sys.stderr)
        return 1
    if len(password) < 8:
        print("Error: Password must be at least 8 characters.", file=sys.stderr)
        return 1

    app = create_app()
    with app.app_context():
        existing = User.query.filter((User.username == username) | (User.email == email)).first()
        if existing:
            print(f"User '{existing.username}' ({existing.email}) already exists.", file=sys.stderr)
            return 1

        admin = User(
            username=username,
            email=email,
            full_name=full_name,
            role="admin",
            is_active=True,
        )
        admin.set_password(password)
        db.session.add(admin)
        db.session.flush()

        db.session.add(
            AuditLog(
                event_type="admin_created",
                actor_id=admin.id,
                actor_username=admin.username,
                actor_role=admin.role,
                target_type="user",
                target_id=str(admin.id),
                action=f"Initial administrator '{admin.username}' created via CLI script.",
                status="success",
            )
        )
        db.session.commit()
        print(f"Administrator '{admin.username}' created successfully (id={admin.id}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
