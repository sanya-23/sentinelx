from fastapi import APIRouter, HTTPException, Depends
from typing import Optional
from app.schemas import CyberRangeRequest
from app.services.simulator import simulator
from app.services.auth import get_optional_user

router = APIRouter(prefix="/api/cyber-range", tags=["Cyber Range"])

@router.post("/simulate")
def launch_simulation(
    req: CyberRangeRequest,
    current_user: Optional[dict] = Depends(get_optional_user)
):
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required to launch cyber range attack simulations.")
    if current_user.get("role") not in ["admin", "analyst"]:
        raise HTTPException(status_code=403, detail=f"Role '{current_user.get('role')}' unauthorized to launch cyber range simulations.")
    return simulator.simulate_scenario(req.scenario_id)
