from datetime import datetime, timezone


def utcnow() -> datetime:
    """UTC timestamp stored as a timezone-naive value for consistent DB comparisons."""
    return datetime.now(timezone.utc).replace(tzinfo=None)
