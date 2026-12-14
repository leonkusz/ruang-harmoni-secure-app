from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    mode: str
    database_url: str
    secret_key: str
    debug: bool
    cookie_secure: bool
    cookie_samesite: str
    session_max_age: int
    app_name: str = "Ruang Harmoni"


def _bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def load_settings() -> Settings:
    mode = os.getenv("APP_MODE", "patched").strip().lower()
    if mode not in {"vulnerable", "patched"}:
        raise RuntimeError("APP_MODE harus 'vulnerable' atau 'patched'.")

    default_db = "sqlite:///./ruang_harmoni_{}.db".format(mode)
    secret = os.getenv("SECRET_KEY", "dev-only-change-this-secret")
    if mode == "patched" and (len(secret) < 32 or secret.startswith("REPLACE_")):
        raise RuntimeError(
            "SECRET_KEY untuk mode patched minimal 32 karakter. "
            "Atur nilainya di .env.patched."
        )

    return Settings(
        mode=mode,
        database_url=os.getenv("DATABASE_URL", default_db),
        secret_key=secret,
        debug=_bool("DEBUG", mode == "vulnerable"),
        cookie_secure=_bool("COOKIE_SECURE", False),
        cookie_samesite=os.getenv(
            "COOKIE_SAMESITE", "lax" if mode == "vulnerable" else "strict"
        ).lower(),
        session_max_age=int(os.getenv("SESSION_MAX_AGE", "3600")),
    )


settings = load_settings()
