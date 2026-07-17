import csv
import io
from collections.abc import Iterable

DANGEROUS_CSV_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def safe_csv_value(value: object) -> str:
    """Protect CSV exports from formula injection."""
    text = "" if value is None else str(value)
    return f"'{text}" if text.startswith(DANGEROUS_CSV_PREFIXES) else text


def rows_to_csv(headers: list[str], rows: Iterable[Iterable[object]]) -> str:
    """Serialize rows to CSV with formula injection protection."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(headers)
    for row in rows:
        writer.writerow([safe_csv_value(value) for value in row])
    return buffer.getvalue()

