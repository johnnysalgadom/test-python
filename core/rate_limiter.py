import time
import redis

RATE_LIMIT_SHORT = 10          # 10 requests/min
RATE_LIMIT_DAILY = 200         # 200 requests/day

class RateLimiter:
    def __init__(self):
        try:
            self.redis = redis.Redis(host="localhost", port=6379, db=3)
            _ = self.redis.ping()
            self.use_redis = True
        except:
            self.redis = None
            self.use_redis = False
            self.memory_store = {}

    def _memory_check(self, key, limit, seconds):
        now = time.time()
        if key not in self.memory_store:
            self.memory_store[key] = []
        self.memory_store[key] = [
            ts for ts in self.memory_store[key] if now - ts < seconds
        ]
        if len(self.memory_store[key]) >= limit:
            return False
        self.memory_store[key].append(now)
        return True

    def allow(self, user_id: int, client_id: int) -> bool:
        key_min = f"rate:{user_id}:{client_id}:1min"
        key_day = f"rate:{user_id}:{client_id}:daily"

        if self.use_redis:
            # 1 minuto
            if self.redis.incr(key_min) == 1:
                self.redis.expire(key_min, 60)
            if int(self.redis.get(key_min)) > RATE_LIMIT_SHORT:
                return False

            # diario
            if self.redis.incr(key_day) == 1:
                self.redis.expire(key_day, 86400)
            if int(self.redis.get(key_day)) > RATE_LIMIT_DAILY:
                return False

        else:
            # sin Redis → en memoria
            if not self._memory_check(key_min, RATE_LIMIT_SHORT, 60):
                return False
            if not self._memory_check(key_day, RATE_LIMIT_DAILY, 86400):
                return False

        return True

rate_limiter = RateLimiter()
