import os
from pathlib import Path


def load_env(path=None):
    """Load KEY=VALUE pairs from runner/.env into the environment (existing vars win)."""
    env_path = Path(path) if path else Path(__file__).parent / ".env"
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


load_env()

OMNIROUTE_BASE_URL = os.getenv("OMNIROUTE_BASE_URL", "http://localhost:20128/v1")
OMNIROUTE_API_KEY = os.getenv("OMNIROUTE_API_KEY")

if not OMNIROUTE_API_KEY or OMNIROUTE_API_KEY == "PASTE_YOUR_ENDPOINT_KEY_HERE":
    raise RuntimeError("Set OMNIROUTE_API_KEY in runner/.env before running the runner.")
