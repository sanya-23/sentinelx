import asyncio
import json
import os
from pathlib import Path
from typing import Optional
from contextlib import asynccontextmanager
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

from app.config import ENVIRONMENT, DEBUG, BASE_DIR, ALLOWED_ORIGINS
from app.database import init_db
from app.seed_data import seed_initial_data
from app.services.auth import init_auth_db, decode_access_token
from app.services.event_broadcaster import register_ws_manager

from app.routers.auth import router as auth_router
from app.routers.overview import router as overview_router
from app.routers.events import router as events_router
from app.routers.threat_intel import router as threat_intel_router
from app.routers.honeypots import router as honeypots_router
from app.routers.attackers import router as attackers_router
from app.routers.detection import router as detection_router
from app.routers.adaptive_deception import router as adaptive_deception_router
from app.routers.attack_journey import router as attack_journey_router
from app.routers.incidents import router as incidents_router
from app.routers.cyber_range import router as cyber_range_router
from app.routers.skills import router as skills_router
from app.routers.system import router as system_router
from app.routers.canary import router as canary_router
from app.routers.honeypot_collector import router as honeypot_collector_router
from app.routers.stix import router as stix_router
from app.routers.tarpit import router as tarpit_router
from app.routers.live_honeynet import router as live_honeynet_router
from app.services.canary_service import canary_service
from app.services.live_honeynet_service import live_honeynet
from app.middleware.rate_limiter import RateLimitMiddleware

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Initialize DB, seed baseline data & users, register broadcaster
    init_db()
    init_auth_db()
    seed_initial_data()
    canary_service.init_default_tokens()
    register_ws_manager(ws_manager)
    yield
    # Shutdown: Stop live socket sensors
    live_honeynet.stop()

app = FastAPI(
    title="SENTINELX SOC & Adaptive Deception Platform",
    description="Autonomous AI-Driven Adaptive Cyber Deception, Threat Intelligence & SOC Operations",
    version="2.4.0",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"],
    allow_headers=["*"],
)

app.add_middleware(RateLimitMiddleware)

# Include All Routers
app.include_router(auth_router)
app.include_router(overview_router)
app.include_router(events_router)
app.include_router(threat_intel_router)
app.include_router(honeypots_router)
app.include_router(attackers_router)
app.include_router(detection_router)
app.include_router(adaptive_deception_router)
app.include_router(attack_journey_router)
app.include_router(incidents_router)
app.include_router(cyber_range_router)
app.include_router(skills_router)
app.include_router(system_router)
app.include_router(canary_router)
app.include_router(honeypot_collector_router)
app.include_router(stix_router)
app.include_router(tarpit_router)
app.include_router(live_honeynet_router)

# WebSocket Real-Time Event Stream
class ConnectionManager:
    def __init__(self):
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        disconnected = []
        text = json.dumps(message)
        for connection in list(self.active_connections):
            try:
                await connection.send_text(text)
            except Exception:
                disconnected.append(connection)
        for conn in disconnected:
            self.disconnect(conn)

    def broadcast_sync(self, message: dict):
        """Synchronous dispatch helper for background and simulator tasks."""
        if not self.active_connections:
            return
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self.broadcast(message))
        except RuntimeError:
            # In purely synchronous execution environments without a running event loop, dispatch to sync handlers
            text = json.dumps(message)
            for connection in list(self.active_connections):
                try:
                    if hasattr(connection, "send_text_sync"):
                        connection.send_text_sync(text)
                except Exception:
                    pass

ws_manager = ConnectionManager()

def validate_ws_token(token: Optional[str]) -> tuple[bool, Optional[str]]:
    """
    Validates authentication token for incoming WebSocket connections.
    Returns (is_valid, rejection_reason).
    """
    require_auth = os.environ.get("SENTINELX_REQUIRE_WS_AUTH", "false").lower() == "true"
    if token:
        try:
            decode_access_token(token)
            return True, None
        except Exception:
            return False, "Invalid or expired authentication token."
    elif require_auth:
        return False, "Authorization token required for live SOC stream."
    return True, None

async def handle_websocket_events(websocket: WebSocket, token: Optional[str] = None):
    is_valid, reason = validate_ws_token(token)
    if not is_valid:
        await websocket.close(code=1008, reason=reason)
        return

    await ws_manager.connect(websocket)
    try:
        while True:
            # Keep-alive heartbeat
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)

@app.websocket("/ws/events")
async def websocket_events_endpoint(websocket: WebSocket, token: Optional[str] = None):
    await handle_websocket_events(websocket, token)

# Static Frontend Mount
frontend_dist = BASE_DIR / "frontend" / "dist"
if frontend_dist.exists():
    app.mount("/assets", StaticFiles(directory=str(frontend_dist / "assets")), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str):
        file_path = frontend_dist / full_path
        if file_path.exists() and file_path.is_file():
            return FileResponse(file_path)
        return FileResponse(frontend_dist / "index.html")
else:
    @app.get("/")
    def index_fallback():
        return {
            "status": "SentinelX Backend Running",
            "frontend": "Run 'npm run build' inside frontend directory to compile SOC UI."
        }
