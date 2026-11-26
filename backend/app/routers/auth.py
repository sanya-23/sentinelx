from fastapi import APIRouter, HTTPException, Depends, status
from pydantic import BaseModel
from typing import Optional

from app.database import get_db_connection
from app.services.auth import (
    verify_password,
    create_access_token,
    get_current_user,
    hash_password,
    revoke_token,
    oauth2_scheme
)

router = APIRouter(prefix="/api/auth", tags=["Authentication & RBAC"])

class LoginRequest(BaseModel):
    username: str
    password: str

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    role: str
    full_name: str

@router.post("/login", response_model=TokenResponse)
def login(req: LoginRequest):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (req.username.strip(),))
    user = cursor.fetchone()
    conn.close()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not verify_password(req.password, user["password_hash"], user["salt"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = create_access_token(
        data={
            "sub": user["username"],
            "role": user["role"],
            "full_name": user["full_name"],
        }
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "username": user["username"],
        "role": user["role"],
        "full_name": user["full_name"],
    }

@router.get("/me")
def get_current_user_profile(user: dict = Depends(get_current_user)):
    return {
        "authenticated": True,
        "user": user,
    }

@router.get("/demo-tokens")
def get_demo_tokens():
    """Provides pre-signed convenience tokens for test execution across all 3 RBAC tiers."""
    admin_token = create_access_token({"sub": "admin", "role": "admin", "full_name": "SecOps Director"})
    analyst_token = create_access_token({"sub": "analyst", "role": "analyst", "full_name": "Senior SOC Analyst"})
    viewer_token = create_access_token({"sub": "viewer", "role": "viewer", "full_name": "Compliance Auditor"})

    return {
        "admin": admin_token,
        "analyst": analyst_token,
        "viewer": viewer_token,
        "note": "Tokens valid for 24 hours. Use in 'Authorization: Bearer <token>' header."
    }

@router.post("/logout")
def logout(token: Optional[str] = Depends(oauth2_scheme)):
    if not token:
        raise HTTPException(status_code=400, detail="Missing authorization token to revoke.")
    success = revoke_token(token, reason="User initiated logout")
    return {"success": success, "message": "Session token successfully revoked."}
