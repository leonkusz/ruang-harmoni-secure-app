from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main() -> None:
    parser = argparse.ArgumentParser(description="Reset database demo lokal (menghapus seluruh data pada database aktif).")
    parser.add_argument("mode", choices=["vulnerable", "patched"])
    parser.add_argument("--yes", action="store_true", help="Konfirmasi penghapusan tanpa prompt.")
    args = parser.parse_args()
    if not args.yes:
        answer = input(f"Ketik RESET-{args.mode.upper()} untuk menghapus seluruh isi database demo: ")
        if answer != f"RESET-{args.mode.upper()}":
            print("Dibatalkan.")
            return
    load_dotenv(ROOT / f".env.{args.mode}", override=True)
    os.environ["APP_MODE"] = args.mode
    from app.models import Base
    from app.database import engine, init_db
    Base.metadata.drop_all(engine)
    init_db()
    print("Database demo berhasil di-reset dan data contoh dibuat ulang.")


if __name__ == "__main__":
    main()
