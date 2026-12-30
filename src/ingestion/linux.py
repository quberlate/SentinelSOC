from io import BytesIO, StringIO
from pathlib import Path

from .normalizer import normalize_csv, normalize_linux


def ingest_linux(uploaded_file):
    suffix = Path(uploaded_file.name).suffix.lower()
    if suffix == ".csv":
        return normalize_csv(BytesIO(uploaded_file.getvalue()), "linux")
    if suffix in {".log", ".txt"}:
        text = uploaded_file.getvalue().decode("utf-8", errors="replace")
        return normalize_linux(StringIO(text))
    raise ValueError("Linux logs must be LOG, TXT or CSV.")
