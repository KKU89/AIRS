import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from database import db
from database.seed import seed_defaults
from models import User


@pytest.fixture
def app():
    test_app = create_app("testing")
    with test_app.app_context():
        db.create_all()
        seed_defaults()
        yield test_app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def admin_user(app):
    user = User(
        username="soc_admin",
        email="admin@airs.local",
        full_name="SOC Admin",
        role="admin",
        is_active=True,
    )
    user.set_password("AdminPass123!")
    db.session.add(user)
    db.session.commit()
    return user


@pytest.fixture
def analyst_user(app):
    user = User(
        username="soc_analyst",
        email="analyst@airs.local",
        full_name="SOC Analyst",
        role="analyst",
        is_active=True,
    )
    user.set_password("AnalystPass123!")
    db.session.add(user)
    db.session.commit()
    return user
