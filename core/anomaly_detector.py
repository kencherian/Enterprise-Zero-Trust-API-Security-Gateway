import time
import math

class SessionAnomalyDetector:
    def __init__(self):
        # Stores historical context for active sessions: { username: {"last_ip": str, "last_time": float} }
        self.session_registry = {}
        
    @staticmethod
    def _calculate_distance(ip1: str, ip2: str) -> float:
        """
        Mock geo-distance calculation engine. 
        In production, this would look up MaxMind GeoIP coordinates and use the Haversine formula.
        Returns mock distance in kilometers.
        """
        if ip1 == ip2:
            return 0.0
        # Simulating distinct geolocations (e.g., Delhi-NCR to Mumbai network hops)
        return 1400.0 

    def is_anomaly(self, username: str, current_ip: str) -> tuple[bool, str]:
        """
        Evaluates context based on Zero Trust 'Continuous Verification' metrics.
        """
        now = time.time()
        
        # If it's a completely new session initialization, register context and allow
        if username not in self.session_registry:
            self.session_registry[username] = {"last_ip": current_ip, "last_time": now}
            return False, "Velocity and Location context verified."

        last_session = self.session_registry[username]
        last_ip = last_session["last_ip"]
        last_time = last_session["last_time"]
        
        time_delta_seconds = now - last_time
        distance_km = self._calculate_distance(last_ip, current_ip)
        
        # 1. Evaluate Impossible Travel Velocity (Speed > Mach 1 / ~1200 km/h)
        if distance_km > 0 and time_delta_seconds > 0:
            velocity_km_h = (distance_km / (time_delta_seconds / 3600.0))
            
            # If speed required to move between locations exceeds commercial flight velocity
            if velocity_km_h > 1000.0:
                return True, f"CRITICAL: Impossible Travel Detected! Speed: {int(velocity_km_h)} km/h. Token hijacking suspected."

        # Update registry with current valid metrics for continuous tracking
        self.session_registry[username] = {"last_ip": current_ip, "last_time": now}
        return False, "Context verified."

# --- Verification Test ---
if __name__ == "__main__":
    detector = SessionAnomalyDetector()
    user = "ken_admin"
    
    print("--- Simulating Zero Trust Contextual Heuristics ---")
    
    # Request 1: Valid initial connection from Delhi Office IP
    print("\n[Request 1] Legitimate Admin Authentication from Delhi:")
    is_compromised, msg = detector.is_anomaly(user, "203.0.113.50")
    print(f"Status: {'[✗] BLOCKED' if is_compromised else '[✓] PASSED'} -> {msg}")
    
    # Request 2: Next request comes from a completely different IP 2 seconds later (Simulating stolen token)
    print("\n[Request 2] Rapid subsequent request from Mumbai IP via stolen token:")
    is_compromised, msg = detector.is_anomaly(user, "198.51.100.12")
    print(f"Status: {'[✗] BLOCKED' if is_compromised else '[✓] PASSED'} -> {msg}")