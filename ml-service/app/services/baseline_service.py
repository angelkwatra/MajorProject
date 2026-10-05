class BaselineService:
    def __init__(self):
        # In a real system, this would fetch from a database or cache (e.g. Redis/PostgreSQL).
        # We pre-populate some data based on our generated test dataset to demonstrate it works.
        self.baselines = {
            "user-001": {
                "average_bytes_transferred": 2048,
                "average_objects_accessed": 1,
                "normal_hours": (9, 18),
                "known_ips": {"10.0.0.10", "10.0.0.11"},
                "average_requests_per_hour": 15,
                "common_resources": {"bucket-dev", "bucket-logs"}
            }
        }

    def get_user_baseline(self, user_id: str) -> dict:
        # Fallback to a default baseline for completely new users
        return self.baselines.get(user_id, {
            "average_bytes_transferred": 1000,
            "average_objects_accessed": 5,
            "normal_hours": (9, 18),
            "known_ips": set(),
            "average_requests_per_hour": 10,
            "common_resources": set()
        })
