import os

# Tes otomatis selalu menguji baseline Patched menggunakan SQLite lokal.
os.environ["APP_MODE"] = "patched"
os.environ["DATABASE_URL"] = "sqlite:///./test_ruang_harmoni.db"
os.environ["SECRET_KEY"] = "test-secret-key-for-ruang-harmoni-minimum-32"
os.environ["DEBUG"] = "false"
os.environ["COOKIE_SECURE"] = "false"
os.environ["COOKIE_SAMESITE"] = "strict"

import pytest
from fastapi.testclient import TestClient
from app.models import Base

from app.database import engine
from app.main import app
from app.security import clear_login_attempts


@pytest.fixture
def client():
    Base.metadata.drop_all(engine)
    clear_login_attempts("testclient")
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client
    Base.metadata.drop_all(engine)


def extract_csrf(html: str) -> str:
    import re
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, "CSRF token tidak ditemukan pada form"
    return match.group(1)


@pytest.fixture
def csrf_extractor():
    return extract_csrf
