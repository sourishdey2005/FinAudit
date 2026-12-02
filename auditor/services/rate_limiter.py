import logging
import threading
import time
from collections import deque
from django.conf import settings

try:
    import redis
except ImportError:
    redis = None

logger = logging.getLogger(__name__)


class NimGlobalRateLimiter:
    """
    Enforces a strict global RPM budget across all NVIDIA NIM endpoints
    (GLiNER2-PII, Embed-1B, Rerank-1B, Lightning-30B, Super-VL-120B).
    Configured at 36 RPM soft ceiling to protect against the 40 RPM hard limit.
    """

    def __init__(self, rpm_limit: int = None):
        self.rpm_limit = rpm_limit or getattr(settings, "NIM_GLOBAL_RPM_LIMIT", 36)
        self.min_interval = 60.0 / float(self.rpm_limit)  # ~1.67s minimum spacing
        self._local_lock = threading.Lock()
        self._local_timestamps = deque()
        self._redis_client = None

        redis_url = getattr(settings, "REDIS_URL", None)
        if redis and redis_url:
            try:
                client = redis.Redis.from_url(redis_url, socket_connect_timeout=1)
                client.ping()
                self._redis_client = client
            except Exception:
                logger.info("Redis unavailable; using thread-safe in-process 40-RPM sliding window limiter.")

    def acquire(self, endpoint_name: str = "nim_api") -> None:
        if self._redis_client is not None:
            self._acquire_redis(endpoint_name)
        else:
            self._acquire_local(endpoint_name)

    def _acquire_redis(self, endpoint_name: str) -> None:
        key = "finaudit:nim:global_rpm_window"
        window_seconds = 60.0
        while True:
            now = time.time()
            pipe = self._redis_client.pipeline()
            pipe.zremrangebyscore(key, 0, now - window_seconds)
            pipe.zcard(key)
            pipe.zrange(key, 0, 0, withscores=True)
            _, current_count, oldest_entries = pipe.execute()

            if current_count < self.rpm_limit:
                member = f"{now}:{endpoint_name}:{threading.get_ident()}"
                self._redis_client.zadd(key, {member: now})
                self._redis_client.expire(key, 65)
                time.sleep(0.25)
                return

            oldest_ts = oldest_entries[0][1] if oldest_entries else now
            sleep_for = max(0.2, (oldest_ts + window_seconds) - now + 0.1)
            logger.warning(f"[RateLimiter] 36/40 RPM budget reached. Sleeping {sleep_for:.2f}s before {endpoint_name}.")
            time.sleep(sleep_for)

    def _acquire_local(self, endpoint_name: str) -> None:
        while True:
            with self._local_lock:
                now = time.monotonic()
                while self._local_timestamps and (now - self._local_timestamps[0]) >= 60.0:
                    self._local_timestamps.popleft()

                if len(self._local_timestamps) < self.rpm_limit:
                    if self._local_timestamps and (now - self._local_timestamps[-1]) < (self.min_interval * 0.6):
                        wait_pacing = (self.min_interval * 0.6) - (now - self._local_timestamps[-1])
                    else:
                        wait_pacing = 0.0

                    if wait_pacing <= 0:
                        self._local_timestamps.append(now)
                        return
                else:
                    wait_pacing = 60.0 - (now - self._local_timestamps[0]) + 0.1

            logger.info(f"[RateLimiter] Pacing {endpoint_name} for {wait_pacing:.2f}s (36 RPM soft cap).")
            time.sleep(max(0.1, wait_pacing))

    def get_quota_status(self) -> dict:
        if self._redis_client is not None:
            now = time.time()
            self._redis_client.zremrangebyscore("finaudit:nim:global_rpm_window", 0, now - 60.0)
            used = self._redis_client.zcard("finaudit:nim:global_rpm_window")
        else:
            with self._local_lock:
                now = time.monotonic()
                while self._local_timestamps and (now - self._local_timestamps[0]) >= 60.0:
                    self._local_timestamps.popleft()
                used = len(self._local_timestamps)
        return {
            "used_last_60s": used,
            "soft_limit_rpm": self.rpm_limit,
            "hard_limit_rpm": getattr(settings, "NIM_HARD_RPM_CEILING", 40),
            "remaining_safe_calls": max(0, self.rpm_limit - used),
        }


nim_rate_limiter = NimGlobalRateLimiter()