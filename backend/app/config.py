import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent
DB_PATH = os.environ.get("SENTINELX_DB_PATH", str(BASE_DIR / "sentinelx.db"))
SKILLS_DIR = BASE_DIR / ".agent" / "skills"
HOST = os.environ.get("SENTINELX_HOST", "0.0.0.0")
PORT = int(os.environ.get("SENTINELX_PORT", "8000"))
ENVIRONMENT = os.environ.get("SENTINELX_ENV", "production")  # production | cyber-range
DEBUG = os.environ.get("SENTINELX_DEBUG", "false").lower() == "true"
JWT_SECRET = os.environ.get("SENTINELX_JWT_SECRET", "sentinelx-secops-defense-in-depth-enterprise-secret-key-2026")
JWT_ALGORITHM = "HS256"
JWT_EXPIRATION_HOURS = int(os.environ.get("SENTINELX_JWT_EXPIRATION_HOURS", "24"))
ALLOWED_ORIGINS = [
    "http://localhost:8000",
    "http://127.0.0.1:8000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "https://sentinelx-nine-sand.vercel.app",
]
