from fastapi import APIRouter, HTTPException, Depends
from typing import Optional, Dict, Any
from pydantic import BaseModel

from app.services.auth import get_optional_user
from app.services.live_honeynet_service import live_honeynet

router = APIRouter(prefix="/api/honeypots/live-sensor", tags=["Live Honeynet Sensor"])

class LiveSensorConfig(BaseModel):
    host: Optional[str] = "127.0.0.1"
    ssh_port: Optional[int] = 2222
    http_port: Optional[int] = 8088
    ftp_port: Optional[int] = 2121

@router.get("/status")
def get_sensor_status():
    """Retrieve operational status, listening ports, and captured connection statistics."""
    return live_honeynet.get_status()

@router.post("/start")
def start_sensor(
    config: Optional[LiveSensorConfig] = None,
    current_user: Optional[dict] = Depends(get_optional_user)
):
    """Binds host-level raw sockets on decoy ports (SSH: 2222, HTTP: 8088, FTP: 2121)."""
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required to manage decoy sensors.")
    if current_user.get("role") not in ["admin", "analyst"]:
        raise HTTPException(status_code=403, detail="Unauthorized role.")

    cfg = config or LiveSensorConfig()
    status = live_honeynet.start(
        host=cfg.host or "127.0.0.1",
        ssh_port=cfg.ssh_port or 2222,
        http_port=cfg.http_port or 8088,
        ftp_port=cfg.ftp_port or 2121
    )
    return {"message": "Live honeynet socket sensors active.", "status": status}

@router.post("/stop")
def stop_sensor(current_user: Optional[dict] = Depends(get_optional_user)):
    """Stops all running host-level raw decoy socket listeners."""
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required to manage decoy sensors.")
    if current_user.get("role") not in ["admin", "analyst"]:
        raise HTTPException(status_code=403, detail="Unauthorized role.")

    status = live_honeynet.stop()
    return {"message": "Live honeynet socket sensors stopped.", "status": status}
