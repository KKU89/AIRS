import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from database.seed import seed_defaults


def main() -> int:
    app = create_app()
    with app.app_context():
        result = seed_defaults()
        print(f"Database seed completed: {result}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
