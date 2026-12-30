from io import BytesIO
from pathlib import Path
from tempfile import NamedTemporaryFile

from .normalizer import normalize_csv, normalize_windows_evtx


def ingest_windows(uploaded_file):
    suffix = Path(uploaded_file.name).suffix.lower()
    if suffix == ".evtx":
        with NamedTemporaryFile(suffix=".evtx") as temp:
            temp.write(uploaded_file.getvalue())
            temp.flush()
            return normalize_windows_evtx(temp.name)
    if suffix == ".csv":
        return normalize_csv(BytesIO(uploaded_file.getvalue()), "windows")
    raise ValueError("Windows logs must be EVTX or CSV.")
