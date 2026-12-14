from __future__ import annotations

import hashlib
import secrets
import time
from collections import defaultdict, deque
from typing import Optional

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, VerifyMismatchError
from fastapi import HTTPException, Request, status
from sqlalchemy.orm import Session

from app.config import settings
from app.models import User

_password_hasher = PasswordHasher()
_login_attempts: dict[str, deque[float]] = defaultdict(deque)


def hash_password(password: str) -> str:
    if settings.mode == "vulnerable":
        # LAB ONLY: SHA-256 biasa tanpa salt/password KDF sengaja dipakai untuk demonstrasi A04.
        return hashlib.sha256(password.encode("utf-8")).hexdigest()
    return _password_hasher.hash(password)


def verify_password(password: str, stored_hash: str) -> bool:
    if settings.mode == "vulnerable":
        return secrets.compare_digest(hashlib.sha256(password.encode("utf-8")).hexdigest(), stored_hash)
    try:
        return _password_hasher.verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, ValueError):
        return False


def get_current_user(request: Request, session: Session) -> Optional[User]:
    user_id = request.session.get("user_id")
    if not user_id:
        return None
    try:
        user = session.get(User, int(user_id))
    except (TypeError, ValueError):
        request.session.clear()
        return None
    if user is None or not user.is_active:
        request.session.clear()
        return None
    return user


def require_login(request: Request, session: Session) -> User:
    user = get_current_user(request, session)
    if user is None:
        raise HTTPException(status_code=status.HTTP_303_SEE_OTHER, headers={"Location": "/login"})
    return user


def require_member(request: Request, session: Session) -> User:
    user = require_login(request, session)
    if user.role != "member":
        from app.services.audit import write_audit
        write_audit(session, request, "permission_denied", "access_control", None, user.id, {"path": request.url.path})
        raise HTTPException(status_code=403, detail="Akses khusus Member.")
    return user


def require_admin(request: Request, session: Session) -> User:
    user = require_login(request, session)
    if user.role != "admin":
        from app.services.audit import write_audit
        write_audit(session, request, "permission_denied", "access_control", None, user.id, {"path": request.url.path})
        raise HTTPException(status_code=403, detail="Akses ditolak. Fitur ini khusus Admin.")
    return user


def check_login_rate_limit(client_ip: str) -> None:
    if settings.mode == "vulnerable":
        return
    now = time.time()
    bucket = _login_attempts[client_ip]
    while bucket and now - bucket[0] > 300:
        bucket.popleft()
    if len(bucket) >= 5:
        raise HTTPException(status_code=429, detail="Terlalu banyak percobaan login. Coba lagi beberapa menit.")


def record_failed_login(client_ip: str) -> None:
    if settings.mode == "patched":
        _login_attempts[client_ip].append(time.time())


def clear_login_attempts(client_ip: str) -> None:
    _login_attempts.pop(client_ip, None)


def get_csrf_token(request: Request) -> str:
    token = request.session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        request.session["csrf_token"] = token
    return token


def verify_csrf(request: Request, supplied: str) -> None:
    if settings.mode == "vulnerable":
        return
    expected = request.session.get("csrf_token", "")
    if not expected or not supplied or not secrets.compare_digest(expected, supplied):
        raise HTTPException(status_code=403, detail="CSRF token tidak valid. Muat ulang halaman dan coba kembali.")
