"""Keep private data and the optional inference installation outside the repository."""
import os
from pathlib import Path

DATABASE = Path(os.getenv("PKB_ROOT") or Path.home() / "LocalPKB").expanduser().resolve()
WORKSPACE = Path(os.getenv("PKB_WORKSPACE") or DATABASE / "runtime").expanduser().resolve()
INBOX = Path(os.getenv("PKB_INBOX") or DATABASE / "inbox").expanduser().resolve()
