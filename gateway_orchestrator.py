from typing import Any  # <--- Ensure this import is at the top!
import time
import core
from core.rate_limiter import TokenBucketRateLimiter
from core.iam_enforcement import JWT_SECRET, IAMEnforcementLayer, JWT_ALGORITHM
from core.policy_engine import RBACPolicyEngine
from core.anomaly_detector import SessionAnomalyDetector
from core.audit_logger import setup_audit_logger

# Initialize Enterprise Components
limiter = TokenBucketRateLimiter(capacity=5, refill_rate=1.0)
detector = SessionAnomalyDetector()
audit_log = setup_audit_logger()

def process_gateway_request(username: str, token: str, endpoint: str, client_ip: str) -> dict:
    # FIX: Explicitly type-hint context so it accepts strings, dicts, or None values smoothly
    context: dict[str, Any] = {
        "user": username, 
        "ip": client_ip, 
        "endpoint": endpoint
    }
    
    # 1. Boundary Layer: Rate Limiting
    if not limiter.allow_request(client_ip):
        audit_log.warning("Rate limit exceeded.", extra={"context": context})
        return {"status": 429, "error": "Too Many Requests"}
        
    # 2. Heuristic Layer: Contextual Anomaly Detection
    is_compromised, anomaly_msg = detector.is_anomaly(username, client_ip)
    if is_compromised:
        context["violation"] = "Impossible_Travel"
        audit_log.critical(f"Session Terminated: {anomaly_msg}", extra={"context": context})
        return {"status": 401, "error": "Security Access Revoked"}
        
    # 3. Cryptographic & Access Governance Layer: Token & RBAC Validation
    rbac_result = RBACPolicyEngine.verify_and_authorize(token, endpoint)
    if rbac_result["status"] != "AUTHORIZED":
        # Safe string conversion using str() or fallback to satisfy strict typing
        context["violation"] = str(rbac_result.get("reason", "Unauthorized"))
        audit_log.warning("Access Denied by Policy Engine.", extra={"context": context})
        return {"status": 403, "error": rbac_result["reason"]}
        
    # 4. Success Pipeline
    audit_log.info("Request successfully verified and routed.", extra={"context": context})
    return {"status": 200, "message": "Success"}

if __name__ == "__main__":
    print("--- Executing Integrated Zero-Trust Gateway Test Pipeline ---")
    
    # FIX: Ensure this uses the exact PascalCase class name you imported at the top
    admin_token = IAMEnforcementLayer.generate_access_token("ken_admin")
    
    # Simulate valid request
    print("\n[Transaction 1] Admin valid request:")
    res1 = process_gateway_request("ken_admin", admin_token, "/api/v1/network/status", "203.0.113.50")
    print(f"Gateway Response Code: {res1['status']}")