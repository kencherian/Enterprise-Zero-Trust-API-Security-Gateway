import time
from collections import defaultdict
from threading import Lock

class TokenBucketRateLimiter:
    def __init__(self, capacity: int, refill_rate: float):
        """
        :param capacity: Maximum number of tokens the bucket can hold.
        :param refill_rate: How many tokens are added per second.
        """
        self.capacity = capacity
        self.refill_rate = refill_rate
        self.buckets = defaultdict(lambda: {"tokens": capacity, "last_updated": time.time()})
        self.lock = Lock()

    def _refill(self, client_ip: str):
        now = time.time()
        elapsed = now - self.buckets[client_ip]["last_updated"]
        
        # Calculate new tokens based on time elapsed
        new_tokens = elapsed * self.refill_rate
        if new_tokens > 0:
            self.buckets[client_ip]["tokens"] = min(
                self.capacity, 
                self.buckets[client_ip]["tokens"] + new_tokens
            )
            self.buckets[client_ip]["last_updated"] = now

    def allow_request(self, client_ip: str) -> bool:
        with self.lock:
            self._refill(client_ip)
            
            if self.buckets[client_ip]["tokens"] >= 1:
                self.buckets[client_ip]["tokens"] -= 1
                return True
            return False

# --- Quick Local Verification Test ---
if __name__ == "__main__":
    # Max 5 requests, refills at 1 token per second
    limiter = TokenBucketRateLimiter(capacity=5, refill_rate=1.0)
    test_ip = "192.168.1.50"

    print("Spamming 6 requests rapidly:")
    for i in range(6):
        allowed = limiter.allow_request(test_ip)
        print(f"Request {i+1}: {'✓ Allowed' if allowed else '✗ Blocked (429 Too Many Requests)'}")