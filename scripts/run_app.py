from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path

from dotenv import load_dotenv
import uvicorn

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main() -> None:
    parser = argparse.ArgumentParser(description="Jalankan satu instance lokal Ruang Harmoni.")
    parser.add_argument("mode", choices=["vulnerable", "patched"])
    args = parser.parse_args()
    env_file = ROOT / f".env.{args.mode}"
    if not env_file.exists():
        raise SystemExit(f"File konfigurasi tidak ditemukan: {env_file}")
    load_dotenv(env_file, override=True)
    os.environ["APP_MODE"] = args.mode
    if args.mode == "patched" and os.getenv("SECRET_KEY", "").startswith("REPLACE_"):
        os.environ["SECRET_KEY"] = secrets.token_urlsafe(48)
        print("SECRET_KEY Patched dibuat acak untuk sesi lokal ini.")
    port = 8001 if args.mode == "vulnerable" else 8002
    print(f"\nRuang Harmoni {args.mode.upper()} berjalan di http://127.0.0.1:{port}")
    print("Hanya untuk lab localhost. Tekan CTRL+C untuk berhenti.\n")
    uvicorn.run("app.main:app", host="127.0.0.1", port=port, reload=False, log_level="info")


if __name__ == "__main__":
    main()
