from fastapi import APIRouter, HTTPException, Depends
from typing import Optional
from pydantic import BaseModel
from app.services.tarpit_service import tarpit_service
from app.services.auth import get_optional_user, require_analyst

router = APIRouter(prefix="/api/adaptive-deception/tarpit", tags=["Adaptive Deception Tarpit"])

class TarpitConfigRequest(BaseModel):
    enabled: Optional[bool] = None
    delay_ms: Optional[int] = None
    port: Optional[int] = None

class TarpitTrapRequest(BaseModel):
    client_ip: Optional[str] = "198.51.100.24"
    duration_sec: Optional[float] = 42.5

@router.get("/status")
def get_tarpit_status(current_user: Optional[dict] = Depends(get_optional_user)):
    return {
        "success": True,
        "tarpit": tarpit_service.get_status()
    }

@router.post("/configure")
def configure_tarpit(
    req: TarpitConfigRequest,
    current_user: Optional[dict] = Depends(get_optional_user)
):
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required to configure tarpit.")
    if current_user.get("role") not in ["admin", "analyst"]:
        raise HTTPException(status_code=403, detail=f"Role '{current_user.get('role')}' unauthorized to configure tarpit.")
    status = tarpit_service.configure(enabled=req.enabled, delay_ms=req.delay_ms, port=req.port)
    return {
        "success": True,
        "message": "Software Tarpit configuration updated.",
        "tarpit": status
    }

@router.post("/simulate-trap")
def simulate_tarpit_trap(
    req: TarpitTrapRequest,
    current_user: Optional[dict] = Depends(get_optional_user)
):
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required to simulate tarpit traps.")
    if current_user.get("role") not in ["admin", "analyst"]:
        raise HTTPException(status_code=403, detail=f"Role '{current_user.get('role')}' unauthorized to simulate traps.")
    res = tarpit_service.simulate_tarpit_engagement(client_ip=req.client_ip, duration_sec=req.duration_sec)
    return {
        "success": True,
        "message": f"Adversary {req.client_ip} engaged in Tarpit for {req.duration_sec}s.",
        "details": res
    }
