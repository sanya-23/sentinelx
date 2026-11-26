import json
import asyncio
from typing import Dict, Any, Optional

class EventBroadcaster:
    def __init__(self):
        self._ws_manager = None
        self._event_history: list[dict] = []

    def register_manager(self, ws_manager):
        self._ws_manager = ws_manager

    def broadcast_event(self, event_data: Dict[str, Any]):
        """Synchronously dispatch a newly persisted event to all active WebSocket clients."""
        if not self._ws_manager:
            return

        # Keep last 50 in memory buffer for instant catch-up
        self._event_history.append(event_data)
        if len(self._event_history) > 100:
            self._event_history.pop(0)

        payload = {
            "type": "NEW_EVENT",
            "event": event_data
        }

        # Dispatch via ws_manager
        if hasattr(self._ws_manager, "broadcast_sync"):
            self._ws_manager.broadcast_sync(payload)

broadcaster = EventBroadcaster()

def register_ws_manager(manager):
    broadcaster.register_manager(manager)

def broadcast_event(event_data: Dict[str, Any]):
    broadcaster.broadcast_event(event_data)
