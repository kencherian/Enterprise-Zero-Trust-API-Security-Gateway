import jwt
from core.iam_enforcement import JWT_SECRET, JWT_ALGORITHM

# Define the Access Control Policy Matrix (Least Privilege Principle)
ACCESS_CONTROL_MATRIX = {
    "/api/v1/network/status": ["Security_Admin", "Read_Only_Dev"],
    "/api/v1/firewall/flush-rules": ["Security_Admin"], 
    "/api/v1/audit/logs": ["Security_Admin"]
}

class RBACPolicyEngine:
    @staticmethod
    def verify_and_authorize(token: str, target_endpoint: str) -> dict:
        """
        Decodes the token, validates the cryptographic signature, checks expiration,
        and enforces the Least Privilege access policy.
        """
        try:
            # 1. Cryptographically verify token and expiration
            payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
            user_role = payload.get("role")
            username = payload.get("sub")
            
            # 2. Check if the requested endpoint exists in our policy matrix
            if target_endpoint not in ACCESS_CONTROL_MATRIX:
                return {"status": "DENIED", "reason": "404 Resource Not Found"}
            
            # 3. Enforce Role Isolation
            authorized_roles = ACCESS_CONTROL_MATRIX[target_endpoint]
            if user_role in authorized_roles:
                return {
                    "status": "AUTHORIZED",
                    "user": username,
                    "role": user_role,
                    "msg": f"Access granted to {target_endpoint}"
                }
            else:
                return {
                    "status": "DENIED", 
                    "reason": f"403 Forbidden: Role '{user_role}' lacks sufficient privileges."
                }

        except jwt.ExpiredSignatureError:
            return {"status": "DENIED", "reason": "401 Unauthorized: Token has expired."}
        except jwt.InvalidTokenError:
            return {"status": "DENIED", "reason": "401 Unauthorized: Invalid token signature."}

# --- Verification Test ---
if __name__ == "__main__":
    from core.iam_enforcement import IAMEnforcementLayer
    
    print("--- Simulating RBAC Enforcement Matrix ---")
    
    admin_token = IAMEnforcementLayer.generate_access_token("ken_admin")
    dev_token = IAMEnforcementLayer.generate_access_token("intern_dev")
    
    print("\n[Test 1] Admin trying to flush firewall rules:")
    result_1 = RBACPolicyEngine.verify_and_authorize(admin_token, "/api/v1/firewall/flush-rules")
    print(f"Result: {result_1['status']} -> {result_1.get('msg', result_1.get('reason'))}")

    print("\n[Test 2] Intern Dev trying to flush firewall rules:")
    result_2 = RBACPolicyEngine.verify_and_authorize(dev_token, "/api/v1/firewall/flush-rules")
    print(f"Result: {result_2['status']} -> {result_2.get('reason')}")