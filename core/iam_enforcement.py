import datetime
import jwt

# In production, this would be an environment variable, never hardcoded!
JWT_SECRET = "SVPCET_ASTER_CLUB_SECRET_KEY_2026_GATEWAY"
JWT_ALGORITHM = "HS256"

# Mock User Database (Simulating your LAMP Stack DB entries)
USER_DB = {
    "ken_admin": {
        "password": "hashed_secure_password_123",
        "role": "Security_Admin",
        "mfa_secret": "123456" # Mocked TOTP/MFA token
    },
    "intern_dev": {
        "password": "password_to_be_rotated",
        "role": "Read_Only_Dev",
        "mfa_secret": "654321"
    }
}

class IAMEnforcementLayer:
    @staticmethod
    def authenticate_user(username, password) -> bool:
        """Phase 1: Primary Authentication"""
        if username in USER_DB and USER_DB[username]["password"] == password:
            return True
        return False

    @staticmethod
    def verify_mfa(username, mfa_token) -> bool:
        """Phase 2: Contextual MFA Challenge (Zero Trust Requirement)"""
        if username in USER_DB and USER_DB[username]["mfa_secret"] == mfa_token:
            return True
        return False

    @staticmethod
    def generate_access_token(username) -> str:
        """Phase 3: Cryptographic Token Issuance with RBAC Claims"""
        user_info = USER_DB[username]
        now_utc = datetime.datetime.now(datetime.UTC)
        payload = {
            "sub": username,
            "role": user_info["role"],
            "iss": "Zero-Trust-Gateway",
            "exp": now_utc + datetime.timedelta(minutes=15), 
            "iat": now_utc
}
        
        # Sign the token securely
        token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
        return token

# --- Verification Test ---
if __name__ == "__main__":
    user = "ken_admin"
    pwd = "hashed_secure_password_123"
    mfa = "123456" # Try changing this to break it

    print("--- Initiating Zero Trust Authentication Sequence ---")
    
    # 1. Check Primary Credentials
    if IAMEnforcementLayer.authenticate_user(user, pwd):
        print("[✓] Primary Credentials Validated.")
        
        # 2. Challenge with MFA
        if IAMEnforcementLayer.verify_mfa(user, mfa):
            print("[✓] Multi-Factor Authentication Verified.")
            
            # 3. Issue Token
            signed_jwt = IAMEnforcementLayer.generate_access_token(user)
            print(f"\n[SUCCESS] Generated Identity Token:\n{signed_jwt}")
        else:
            print("[✗] SECURITY ALERT: MFA Verification Failed.")
    else:
        print("[✗] SECURITY ALERT: Invalid Credentials.")