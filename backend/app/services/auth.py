import os
import hmac
import hashlib
import secrets
import jwt
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any, List
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer

from app.config import JWT_SECRET, JWT_ALGORITHM, JWT_EXPIRATION_HOURS
from app.database import get_db_connection

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login", auto_error=False)

def hash_password(password: str, salt: Optional[bytes] = None) -> tuple[str, str]:
    if salt is None:
        salt = os.urandom(16)
    hashed = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100000)
    return hashed.hex(), salt.hex()

def verify_password(password: str, stored_hash: str, salt_hex: str) -> bool:
    salt = bytes.fromhex(salt_hex)
    computed_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100000).hex()
    return hmac.compare_digest(stored_hash, computed_hash)

def create_access_token(data: Dict[str, Any], expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    now = datetime.now(timezone.utc)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(hours=JWT_EXPIRATION_HOURS)
    if "jti" not in to_encode:
        to_encode["jti"] = secrets.token_hex(16)
    to_encode.update({"exp": expire, "iat": now})
    encoded_jwt = jwt.encode(to_encode, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return encoded_jwt

def is_token_revoked(jti: str) -> bool:
    if not jti:
        return False
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM revoked_tokens WHERE token_jti = ?", (jti,))
        revoked = cursor.fetchone()[0] > 0
        conn.close()
        return revoked
    except Exception:
        return False

def revoke_token(token: str, reason: str = "User session terminated / logged out") -> bool:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        jti = payload.get("jti")
        if not jti:
            return False
        conn = get_db_connection()
        cursor = conn.cursor()
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute("INSERT OR REPLACE INTO revoked_tokens (token_jti, revoked_at, reason) VALUES (?, ?, ?)", (jti, now_str, reason))
        conn.commit()
        conn.close()
        return True
    except Exception:
        return False

def decode_access_token(token: str) -> Dict[str, Any]:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        jti = payload.get("jti")
        if jti and is_token_revoked(jti):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication token has been revoked. Please log in again.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has expired. Please log in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token signature.",
            headers={"WWW-Authenticate": "Bearer"},
        )

def init_auth_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        password_hash TEXT NOT NULL,
        salt TEXT NOT NULL,
        role TEXT NOT NULL,
        full_name TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS revoked_tokens (
        token_jti TEXT PRIMARY KEY,
        revoked_at TEXT NOT NULL,
        reason TEXT
    );
    """)

    # Check if baseline users exist
    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        default_users = [
            ("admin", "SentinelX@Admin2026!", "admin", "SecOps Director (Tier-3 Authorized)"),
            ("analyst", "SentinelX@Analyst2026!", "analyst", "Senior SOC Threat Analyst"),
            ("viewer", "SentinelX@Viewer2026!", "viewer", "Compliance & Audit Viewer"),
        ]
        for uname, pwd, role, fname in default_users:
            pwd_hash, salt = hash_password(pwd)
            cursor.execute(
                "INSERT INTO users (username, password_hash, salt, role, full_name, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (uname, pwd_hash, salt, role, fname, now_str)
            )
        conn.commit()
    conn.close()

def get_current_user(token: Optional[str] = Depends(oauth2_scheme)) -> Dict[str, Any]:
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    payload = decode_access_token(token)
    username: str = payload.get("sub")
    role: str = payload.get("role")
    if not username or not role:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token missing subject or role claims.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return {
        "username": username,
        "role": role,
        "full_name": payload.get("full_name", username),
    }

def get_optional_user(token: Optional[str] = Depends(oauth2_scheme)) -> Optional[Dict[str, Any]]:
    if not token:
        return None
    try:
        return get_current_user(token)
    except HTTPException:
        return None

def require_role(allowed_roles: List[str]):
    def role_checker(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
        if current_user["role"] not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied: User role '{current_user['role']}' is not authorized. Required: {allowed_roles}",
            )
        return current_user
    return role_checker

require_admin = require_role(["admin"])
require_analyst = require_role(["admin", "analyst"])
