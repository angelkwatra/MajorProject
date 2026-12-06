import asyncio
from collections import deque
from typing import List, Optional, Set
from app.services.storage_service import StorageService


class EventStreamManager:
    """Real-time SSE event broker backed by SQLite so state survives restarts."""

    def __init__(self, storage: Optional[StorageService] = None, max_history: int = 200):
        self.storage = storage or StorageService()
        self.max_history = max_history
        self.history: deque = deque(maxlen=max_history)
        self.subscribers: Set[asyncio.Queue] = set()
        self.reload_from_storage()

    def reload_from_storage(self) -> None:
        self.history.clear()
        for ev in self.storage.get_recent_events(limit=self.max_history):
            self.history.append(ev)

    def subscribe(self) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue(maxsize=100)
        self.subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue) -> None:
        self.subscribers.discard(queue)

    def publish(self, event_result: dict) -> dict:
        """Pushes an analyzed event instantly to all connected SSE clients."""
        self.history.appendleft(event_result)
        for queue in list(self.subscribers):
            try:
                queue.put_nowait(event_result)
            except asyncio.QueueFull:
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
        return self.storage.get_event_by_id(event_id)

    def clear(self) -> None:
        self.history.clear()
        self.storage.clear_runtime_history()

    def get_stats(self, frozen_users: Optional[Set[str]] = None) -> dict:
        db_stats = self.storage.get_event_stats()
        return {
            **db_stats,
            "connectedSubscribers": len(self.subscribers),
            "frozenUsers": sorted(list(frozen_users or set())),
        }
