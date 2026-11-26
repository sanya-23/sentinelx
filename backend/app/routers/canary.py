from fastapi import APIRouter, HTTPException, Depends, Request, Response
from typing import Optional, List, Dict, Any
from pydantic import BaseModel
from app.services.canary_service import canary_service
from app.services.auth import get_optional_user, require_analyst

router = APIRouter(prefix="/api/canary", tags=["Canary Tokens"])

class CanaryCreateRequest(BaseModel):
    name: str
    token_type: str = "web_beacon" # "web_beacon", "aws_key", "db_credential", "decoy_file"
    location: str = "/var/www/html/.env"
    description: Optional[str] = None

class CanaryTestTriggerRequest(BaseModel):
    token_identifier: str
    source_ip: Optional[str] = "198.51.100.99"

# 1x1 transparent GIF image bytes
TRANSPARENT_GIF_BYTES = (
    b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00!\xf9\x04"
    b"\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
)

@router.get("/tokens")
def list_canary_tokens(current_user: Optional[dict] = Depends(get_optional_user)):
    return {
        "success": True,
        "count": len(canary_service.get_tokens()),
        "tokens": canary_service.get_tokens()
    }

@router.post("/tokens")
def create_canary_token(
    req: CanaryCreateRequest,
    current_user: Optional[dict] = Depends(get_optional_user)
):
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required to manage canary tokens.")
    if current_user.get("role") not in ["admin", "analyst"]:
        raise HTTPException(status_code=403, detail=f"Role '{current_user.get('role')}' unauthorized to manage canary tokens.")
    token = canary_service.create_token(
        name=req.name,
        token_type=req.token_type,
        location=req.location,
        description=req.description
    )
    return {
        "success": True,
        "message": f"Canary honeytoken '{token['name']}' deployed successfully.",
        "token": token
    }

@router.get("/alerts")
def list_canary_alerts(
    limit: int = 50,
    current_user: Optional[dict] = Depends(get_optional_user)
):
    alerts = canary_service.get_alerts(limit=limit)
    return {
        "success": True,
        "count": len(alerts),
        "alerts": alerts
    }

@router.get("/beacon/{token_id}")
def trigger_canary_beacon(token_id: str, request: Request):
    """
    Publicly accessible canary beacon endpoint.
    When visited or fetched by an attacker or script, this trips the canary tripwire.
    """
    client_ip = request.client.host if request.client else "127.0.0.1"
    # Check X-Forwarded-For if behind reverse proxy
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        client_ip = forwarded_for.split(",")[0].strip()

    user_agent = request.headers.get("user-agent", "Unknown HTTP Client")
    headers = dict(request.headers)

    res = canary_service.trigger_beacon(
        token_identifier=token_id,
        client_ip=client_ip,
        user_agent=user_agent,
        headers=headers
    )

    # Return transparent 1x1 GIF so browser/email decodes silently without error
    return Response(content=TRANSPARENT_GIF_BYTES, media_type="image/gif")

@router.post("/test-tripwire")
def test_canary_tripwire(
    req: CanaryTestTriggerRequest,
    current_user: Optional[dict] = Depends(require_analyst)
):
    res = canary_service.trigger_beacon(
        token_identifier=req.token_identifier,
        client_ip=req.source_ip,
        user_agent="SentinelX-Canary-Test-Agent/2.5.0",
        headers={"X-Test-Probe": "True"}
    )
    if res.get("status") == "not_found":
        raise HTTPException(status_code=404, detail="Canary token identifier not found.")
    return {
        "success": True,
        "message": f"Canary tripwire '{res.get('token_name')}' triggered successfully.",
        "alert": res
    }
