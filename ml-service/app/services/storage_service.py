import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


DEFAULT_DB_PATH = str(Path(__file__).resolve().parents[2] / "data" / "cloudsentinel.db")


class StorageService:
    """SQLite (WAL) persistence layer for events, incidents, baselines, freezes, and ingestion state."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or os.getenv("CLOUDSENTINEL_DB_PATH") or DEFAULT_DB_PATH
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS user_baselines (
                    user_id TEXT PRIMARY KEY,
                    avg_bytes REAL NOT NULL,
                    avg_objects REAL NOT NULL,
                    normal_start INTEGER NOT NULL,
                    normal_end INTEGER NOT NULL,
                    known_ips_json TEXT NOT NULL,
                    common_resources_json TEXT NOT NULL,
                    normal_event_count INTEGER NOT NULL DEFAULT 10,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS frozen_users (
                    user_id TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    frozen_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS step_up_grants (
                    user_id TEXT PRIMARY KEY,
                    source_ip TEXT NOT NULL,
                    granted_until TEXT NOT NULL,
                    granted_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    attack_stage TEXT NOT NULL,
                    max_score INTEGER NOT NULL,
                    event_count INTEGER NOT NULL,
                    affected_resources_json TEXT NOT NULL,
                    recommended_actions_json TEXT NOT NULL,
                    containment_json TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    incident_id TEXT,
                    timestamp TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    bytes_transferred INTEGER NOT NULL,
                    objects_accessed INTEGER NOT NULL,
                    source TEXT NOT NULL,
                    data_classification TEXT NOT NULL,
                    anomaly_score INTEGER NOT NULL,
                    is_anomaly INTEGER NOT NULL,
                    policy_action TEXT NOT NULL,
                    analyst_verdict TEXT,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS analyst_feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ingested_events (
                    event_id TEXT PRIMARY KEY,
                    source TEXT NOT NULL,
                    ingested_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_events_user_ts ON events(user_id, created_at);
                CREATE INDEX IF NOT EXISTS idx_events_incident ON events(incident_id);
                CREATE INDEX IF NOT EXISTS idx_incidents_user ON incidents(user_id, status);
                """
            )

    # ---- Baselines ----
    def load_all_baselines(self) -> Dict[str, dict]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM user_baselines").fetchall()
        result: Dict[str, dict] = {}
        for row in rows:
            result[row["user_id"]] = {
                "average_bytes_transferred": float(row["avg_bytes"]),
                "average_objects_accessed": float(row["avg_objects"]),
                "normal_hours": (int(row["normal_start"]), int(row["normal_end"])),
                "known_ips": set(json.loads(row["known_ips_json"])),
                "common_resources": set(json.loads(row["common_resources_json"])),
                "normal_event_count": int(row["normal_event_count"]),
                "average_requests_per_hour": 20,
            }
        return result

    def upsert_baseline(self, user_id: str, baseline: dict) -> None:
        now = datetime.now(timezone.utc).isoformat()
        normal_start, normal_end = baseline.get("normal_hours", (9, 18))
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO user_baselines (
                    user_id, avg_bytes, avg_objects, normal_start, normal_end,
                    known_ips_json, common_resources_json, normal_event_count, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    avg_bytes = excluded.avg_bytes,
                    avg_objects = excluded.avg_objects,
                    normal_start = excluded.normal_start,
                    normal_end = excluded.normal_end,
                    known_ips_json = excluded.known_ips_json,
                    common_resources_json = excluded.common_resources_json,
                    normal_event_count = excluded.normal_event_count,
                    updated_at = excluded.updated_at
                """,
                (
                    user_id,
                    float(baseline.get("average_bytes_transferred", 1000)),
                    float(baseline.get("average_objects_accessed", 1)),
                    int(normal_start),
                    int(normal_end),
                    json.dumps(sorted(list(baseline.get("known_ips", set())))),
                    json.dumps(sorted(list(baseline.get("common_resources", set())))),
                    int(baseline.get("normal_event_count", 10)),
                    now,
                ),
            )

    # ---- Frozen Users & Step-Up Grants ----
    def load_frozen_users(self) -> Set[str]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT user_id FROM frozen_users").fetchall()
        return {row["user_id"] for row in rows}

    def set_user_frozen(self, user_id: str, reason: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO frozen_users (user_id, reason, frozen_at)
                VALUES (?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET reason = excluded.reason, frozen_at = excluded.frozen_at
                """,
                (user_id, reason, now),
            )

    def clear_user_frozen(self, user_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM frozen_users WHERE user_id = ?", (user_id,))

    def get_frozen_details(self, user_id: str) -> Optional[dict]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM frozen_users WHERE user_id = ?", (user_id,)).fetchone()
        return dict(row) if row else None

    def grant_step_up(self, user_id: str, source_ip: str, granted_until: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO step_up_grants (user_id, source_ip, granted_until, granted_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    source_ip = excluded.source_ip,
                    granted_until = excluded.granted_until,
                    granted_at = excluded.granted_at
                """,
                (user_id, source_ip, granted_until, now),
            )

    def has_valid_step_up(self, user_id: str, source_ip: str) -> bool:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM step_up_grants WHERE user_id = ?", (user_id,)).fetchone()
        if not row:
            return False
        if row["source_ip"] and source_ip and row["source_ip"] != source_ip:
            return False
        try:
            until = datetime.fromisoformat(row["granted_until"])
            if until.tzinfo is None:
                until = until.replace(tzinfo=timezone.utc)
            return datetime.now(timezone.utc) <= until
        except Exception:
            return False

    def clear_step_up(self, user_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM step_up_grants WHERE user_id = ?", (user_id,))

    # ---- Events & Stats ----
    def save_event(self, event_result: dict) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO events (
                    event_id, incident_id, timestamp, user_id, resource_id, action, source_ip,
                    bytes_transferred, objects_accessed, source, data_classification,
                    anomaly_score, is_anomaly, policy_action, analyst_verdict, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_result["eventId"],
                    event_result.get("incidentId"),
                    event_result.get("timestamp") or now,
                    event_result["userId"],
                    event_result.get("resourceId", "unknown"),
                    event_result.get("action", "unknown"),
                    event_result.get("sourceIp", "unknown"),
                    int(event_result.get("bytesTransferred", 0)),
                    int(event_result.get("objectsAccessed", 1)),
                    event_result.get("source", "api"),
                    event_result.get("dataClassification", "INTERNAL"),
                    int(event_result.get("anomalyScore", 0)),
                    1 if event_result.get("isAnomaly") else 0,
                    event_result.get("policyAction", "ALLOW"),
                    event_result.get("analystVerdict"),
                    json.dumps(event_result),
                    now,
                ),
            )

    def get_recent_events(self, limit: int = 50) -> List[dict]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM events ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def get_event_by_id(self, event_id: str) -> Optional[dict]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT payload_json FROM events WHERE event_id = ?", (event_id,)).fetchone()
        return json.loads(row["payload_json"]) if row else None

    def get_event_stats(self) -> dict:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_events,
                    COALESCE(SUM(is_anomaly), 0) AS total_anomalies,
                    COUNT(DISTINCT user_id) AS active_users,
                    COUNT(DISTINCT resource_id) AS monitored_resources
                FROM events
                """
            ).fetchone()
            inc_row = conn.execute(
                "SELECT COUNT(*) AS open_incidents FROM incidents WHERE status != 'RESOLVED'"
            ).fetchone()
        return {
            "totalEvents": int(row["total_events"]),
            "totalAnomalies": int(row["total_anomalies"]),
            "activeUsers": int(row["active_users"]),
            "monitoredResources": int(row["monitored_resources"]),
            "openIncidents": int(inc_row["open_incidents"]),
        }

    # ---- Incidents ----
    def save_incident(self, incident: dict) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    incident_id, user_id, severity, status, attack_stage, max_score,
                    event_count, affected_resources_json, recommended_actions_json,
                    containment_json, first_seen, last_seen, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    severity = excluded.severity,
                    status = excluded.status,
                    attack_stage = excluded.attack_stage,
                    max_score = excluded.max_score,
                    event_count = excluded.event_count,
                    affected_resources_json = excluded.affected_resources_json,
                    recommended_actions_json = excluded.recommended_actions_json,
                    containment_json = excluded.containment_json,
                    last_seen = excluded.last_seen,
                    updated_at = excluded.updated_at
                """,
                (
                    incident["incidentId"],
                    incident["userId"],
                    incident["severity"],
                    incident["status"],
                    incident["attackStage"],
                    int(incident["maxRiskScore"]),
                    int(incident["eventCount"]),
                    json.dumps(incident["affectedResources"]),
                    json.dumps(incident["recommendedActions"]),
                    json.dumps(incident.get("containment", {})),
                    incident["firstSeen"],
                    incident["lastSeen"],
                    now,
                ),
            )

    def get_open_incident_for_user(self, user_id: str) -> Optional[dict]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM incidents
                WHERE user_id = ? AND status != 'RESOLVED'
                ORDER BY updated_at DESC LIMIT 1
                """,
                (user_id,),
            ).fetchone()
        return self._row_to_incident(row) if row else None

    def get_incident(self, incident_id: str) -> Optional[dict]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
            if not row:
                return None
            ev_rows = conn.execute(
                "SELECT payload_json FROM events WHERE incident_id = ? ORDER BY timestamp ASC, created_at ASC",
                (incident_id,),
            ).fetchall()
        inc = self._row_to_incident(row)
        inc["timeline"] = [json.loads(r["payload_json"]) for r in ev_rows]
        return inc

    def list_incidents(self, limit: int = 30) -> List[dict]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM incidents ORDER BY updated_at DESC LIMIT ?", (limit,)
            ).fetchall()
            incidents = []
            for row in rows:
                inc = self._row_to_incident(row)
                ev_rows = conn.execute(
                    "SELECT payload_json FROM events WHERE incident_id = ? ORDER BY timestamp ASC, created_at ASC",
                    (inc["incidentId"],),
                ).fetchall()
                inc["timeline"] = [json.loads(r["payload_json"]) for r in ev_rows]
                incidents.append(inc)
        return incidents

    def update_incident_status(self, incident_id: str, status: str) -> Optional[dict]:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE incidents SET status = ?, updated_at = ? WHERE incident_id = ?",
                (status, now, incident_id),
            )
        return self.get_incident(incident_id)

    def _row_to_incident(self, row: sqlite3.Row) -> dict:
        return {
            "incidentId": row["incident_id"],
            "userId": row["user_id"],
            "severity": row["severity"],
            "status": row["status"],
            "attackStage": row["attack_stage"],
            "maxRiskScore": int(row["max_score"]),
            "eventCount": int(row["event_count"]),
            "affectedResources": json.loads(row["affected_resources_json"]),
            "recommendedActions": json.loads(row["recommended_actions_json"]),
            "containment": json.loads(row["containment_json"]),
            "firstSeen": row["first_seen"],
            "lastSeen": row["last_seen"],
            "updatedAt": row["updated_at"],
        }

    # ---- Feedback & CloudTrail Dedup ----
    def save_feedback(self, event_id: str, user_id: str, verdict: str) -> dict:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO analyst_feedback (event_id, user_id, verdict, created_at) VALUES (?, ?, ?, ?)",
                (event_id, user_id, verdict, now),
            )
        return {"eventId": event_id, "userId": user_id, "verdict": verdict, "recordedAt": now}

    def is_ingested(self, event_id: str) -> bool:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT 1 FROM ingested_events WHERE event_id = ?", (event_id,)).fetchone()
        return row is not None

    def mark_ingested(self, event_id: str, source: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO ingested_events (event_id, source, ingested_at) VALUES (?, ?, ?)",
                (event_id, source, now),
            )

    def clear_runtime_history(self) -> None:
        """Clears streamed events, incidents, frozen states, and replay tracking while preserving learned baselines."""
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM events")
            conn.execute("DELETE FROM incidents")
            conn.execute("DELETE FROM frozen_users")
            conn.execute("DELETE FROM step_up_grants")
            conn.execute("DELETE FROM ingested_events")
