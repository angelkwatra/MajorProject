import asyncio
from collections import deque
from typing import Dict, List, Optional, Set


class EventStreamManager:
    """In-memory real-time event broker for SSE subscribers and recent alert state."""

    def __init__(self, max_history: int = 200):
        self.history: deque = deque(maxlen=max_history)
        self.subscribers: Set[asyncio.Queue] = set()
        self.total_events: int = 0
        self.total_anomalies: int = 0
        self.active_users: Set[str] = set()
        self.monitored_resources: Set[str] = set()

    def subscribe(self) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue(maxsize=100)
        self.subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue) -> None:
        self.subscribers.discard(queue)

    def publish(self, event_result: dict) -> dict:
        """Record an analyzed event and push it instantly to all connected SSE clients."""
        self.total_events += 1
        if event_result.get("isAnomaly"):
            self.total_anomalies += 1

        user_id = event_result.get("userId")
        if user_id:
            self.active_users.add(user_id)

        resource_id = event_result.get("resourceId")
        if resource_id:
            self.monitored_resources.add(resource_id)

        self.history.appendleft(event_result)

        for queue in list(self.subscribers):
            try:
                queue.put_nowait(event_result)
            except asyncio.QueueFull:
                # Drop oldest message for slow consumer rather than blocking live pipeline
                try:
                    queue.get_nowait()
                    queue.put_nowait(event_result)
                except asyncio.QueueEmpty:
                    pass

        return event_result

    def get_recent(self, limit: int = 50) -> List[dict]:
        return list(self.history)[:limit]

    def find_event(self, event_id: str) -> Optional[dict]:
        for item in self.history:
            if item.get("eventId") == event_id:
                return item
        return None

    def clear(self) -> None:
        self.history.clear()
        self.total_events = 0
        self.total_anomalies = 0
        self.active_users.clear()
        self.monitored_resources.clear()

    def get_stats(self, frozen_users: Optional[Set[str]] = None) -> dict:
        return {
            "totalEvents": self.total_events,
            "totalAnomalies": self.total_anomalies,
            "activeUsers": len(self.active_users),
            "monitoredResources": len(self.monitored_resources),
            "connectedSubscribers": len(self.subscribers),
            "frozenUsers": sorted(list(frozen_users or set())),
        }
