"""Bounded in-memory storage for offline investigations."""
from secrets import token_urlsafe
from threading import Lock
from time import monotonic


class InvestigationStore:
    """Store investigation metadata temporarily in memory."""
    def __init__(
        self,
        max_entries: int = 8,
        ttl_seconds: int = 1800,
        clock=monotonic,
    ):
        self._entries = {}
        self._max_entries = max_entries
        self._ttl_seconds = ttl_seconds
        self._clock = clock
        self._lock = Lock()

    def _purge_expired(self):
        """Remove expired investigations."""

        now = self._clock()

        expired = [
            investigation_id
            for investigation_id, (expires_at, _) 
            in self._entries.items()
            if expires_at <= now
        ]

        for investigation_id in expired:
            self._entries.pop(investigation_id, None)

    def put(self, result: dict) -> str:
        """Store metadata and return a random identifier."""

        with self._lock:
            self._purge_expired()

            if len(self._entries) >= self._max_entries:
                oldest = next(iter(self._entries))
                self._entries.pop(oldest)

            investigation_id = token_urlsafe(32)

            self._entries[investigation_id] = (
                self._clock() + self._ttl_seconds,
                result,
            )

            return investigation_id

    def get(self, investigation_id: str) -> dict | None:
        """Retrieve an active investigation."""

        with self._lock:
            self._purge_expired()

            entry = self._entries.get(investigation_id)

            if entry is None:
                return None

            return entry[1]

    def remove(self, investigation_id: str):
        """Remove an investigation from memory."""

        with self._lock:
            self._purge_expired()
            self._entries.pop(investigation_id, None)