import logging
import json
import datetime
from typing import Any

class JSONFormatter(logging.Formatter):
    def format(self, record):
        """Overrides standard log formatting to generate clean JSON objects."""
        log_entry : dict[str, Any] = {
            "timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
            "level": record.levelname,
            "module": record.module,
            "message": record.getMessage()
        }
        context = getattr(record, "context", None)
        if context is not None:
            log_entry["security_context"] = context
            
        return json.dumps(log_entry)

def setup_audit_logger() -> logging.Logger:
    """Configures a dedicated security audit log pipeline."""
    logger = logging.getLogger("ZeroTrustAuditTrail")
    logger.setLevel(logging.INFO)
    
    # Prevent duplicate handlers if re-initialized
    if not logger.handlers:
        handler = logging.StreamHandler() # Output directly to console/stdout for container pipelines
        handler.setFormatter(JSONFormatter())
        logger.addHandler(handler)
        
    return logger

# --- Verification Test ---
if __name__ == "__main__":
    audit_log = setup_audit_logger()
    
    print("--- Simulating Structured SIEM Log Production ---")
    
    # Scenario A: Log standard access governance
    audit_log.info(
        "Access authorized for network endpoint.", 
        extra={"context": {"user": "ken_admin", "endpoint": "/api/v1/network/status", "ip": "203.0.113.50"}}
    )
    
    # Scenario B: Log policy violation (403)
    audit_log.warning(
        "Unauthorized access attempt intercepted.", 
        extra={"context": {"user": "intern_dev", "endpoint": "/api/v1/firewall/flush-rules", "ip": "203.0.113.50", "violation_type": "RBAC_Mismatch"}}
    )
    
    # Scenario C: Log critical behavioral anomaly (Incident Response Trigger)
    audit_log.critical(
        "Session terminated due to contextual anomaly.", 
        extra={"context": {"user": "ken_admin", "ip": "198.51.100.12", "anomaly_type": "Impossible_Travel", "calculated_speed": "2.1B km/h"}}
    )