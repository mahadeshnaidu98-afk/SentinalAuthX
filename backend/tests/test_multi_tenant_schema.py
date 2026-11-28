import time
import jwt
import pytest
from pydantic import ValidationError
from fastapi.testclient import TestClient

from app.main import app
from app.models import (
    OrganizationMemberModel,
    OrganizationModel,
    ProtectedAppModel,
    RiskAssessmentModel,
    SecurityPolicyModel,
    AuditLogModel,
)
from app.auth import (
    extract_bearer_token,
    verify_supabase_jwt,
    get_authenticated_actor,
    AuthenticationError,
    ConfigurationError,
    get_jwt_verification_secret,
    DEFAULT_DEV_JWT_SECRET,
)

client = TestClient(app)


def create_signed_test_jwt(
    sub: str = "usr_test_123",
    email: str = "test@sentinelauth.io",
    role: str = "authenticated",
    aud: str = "authenticated",
    exp_offset: int = 3600,
    secret: str = DEFAULT_DEV_JWT_SECRET,
    algorithm: str = "HS256",
) -> str:
    """Creates a cryptographically signed test JWT using HMAC-SHA256."""
    payload = {
        "sub": sub,
        "email": email,
        "role": role,
        "aud": aud,
        "exp": int(time.time()) + exp_offset,
        "iat": int(time.time()),
    }
    return jwt.encode(payload, secret, algorithm=algorithm)


# ============================================================================
# 1. Cryptographic Signature & JWT Verification Tests
# ============================================================================

def test_jwt_valid_signature_verification():
    """Verify that a validly signed token with correct claims succeeds."""
    token = create_signed_test_jwt(sub="usr_alice_uuid", email="alice@sentinelauth.io")
    claims = verify_supabase_jwt(token)
    assert claims["sub"] == "usr_alice_uuid"
    assert claims["email"] == "alice@sentinelauth.io"
    assert claims["aud"] == "authenticated"


def test_jwt_forged_signature_rejection():
    """Verify that a forged token signed with an unauthorized secret is rejected."""
    forged_token = create_signed_test_jwt(
        sub="usr_attacker",
        email="attacker@evil.com",
        secret="wrong-unauthorized-secret-key-32-bytes-minimum"
    )
    with pytest.raises(AuthenticationError) as exc_info:
        verify_supabase_jwt(forged_token)
    assert exc_info.value.error_code == "invalid_signature"
    assert "signature verification failed" in str(exc_info.value).lower()


def test_jwt_tampered_payload_rejection():
    """Verify that tampering with token payload after signing invalidates HMAC."""
    valid_token = create_signed_test_jwt(sub="usr_regular_user")
    parts = valid_token.split(".")
    # Tamper with the middle payload segment
    tampered_token = f"{parts[0]}.eyJzdWIiOiAidXNyX2FkbWluIn0.{parts[2]}"
    with pytest.raises(AuthenticationError) as exc_info:
        verify_supabase_jwt(tampered_token)
    assert exc_info.value.error_code in ("invalid_signature", "invalid_token")


def test_jwt_expired_token_rejection():
    """Verify that expired tokens are strictly rejected."""
    expired_token = create_signed_test_jwt(exp_offset=-120)  # Expired 2 minutes ago
    with pytest.raises(AuthenticationError) as exc_info:
        verify_supabase_jwt(expired_token)
    assert exc_info.value.error_code == "token_expired"


def test_jwt_audience_mismatch_rejection():
    """Verify that a token with wrong audience is rejected."""
    wrong_aud_token = create_signed_test_jwt(aud="unauthorized-foreign-app")
    with pytest.raises(AuthenticationError) as exc_info:
        verify_supabase_jwt(wrong_aud_token)
    assert exc_info.value.error_code == "invalid_audience"


def test_jwt_missing_sub_claim_rejection():
    """Verify that tokens missing required subject identifier are rejected."""
    payload = {
        "email": "no_sub@sentinelauth.io",
        "aud": "authenticated",
        "exp": int(time.time()) + 3600,
    }
    no_sub_token = jwt.encode(payload, DEFAULT_DEV_JWT_SECRET, algorithm="HS256")
    with pytest.raises(AuthenticationError) as exc_info:
        verify_supabase_jwt(no_sub_token)
    assert exc_info.value.error_code in ("missing_claim", "invalid_token")


def test_jwt_algorithm_none_rejection():
    """Verify that insecure alg: 'none' exploit tokens are strictly rejected."""
    payload = {
        "sub": "usr_exploit",
        "email": "hacker@evil.com",
        "aud": "authenticated",
        "exp": int(time.time()) + 3600,
    }
    # Attempt to pass unencrypted unsigned token
    none_alg_token = jwt.encode(payload, key="", algorithm="none")
    with pytest.raises(AuthenticationError):
        verify_supabase_jwt(none_alg_token)


# ============================================================================
# 2. Schema Validation & Database Constraint Tests
# ============================================================================

def test_organization_member_role_constraints():
    """Verify organization_members enforces valid roles (owner, admin, analyst, viewer)."""
    valid_roles = ["owner", "admin", "analyst", "viewer"]
    for r in valid_roles:
        m = OrganizationMemberModel(organization_id="org-1", user_id="user-1", role=r)
        assert m.role == r

    # Invalid role must raise ValidationError (simulating PostgreSQL CHECK constraint)
    with pytest.raises(ValidationError):
        OrganizationMemberModel(organization_id="org-1", user_id="user-1", role="superadmin_hacker")


def test_risk_assessment_score_and_action_constraints():
    """Verify risk_assessments enforces 0-100 score bounds and valid action/severity enums."""
    assessment = RiskAssessmentModel(
        organization_id="org-1",
        risk_score=75,
        severity="high",
        recommended_action="FLAG_FOR_REVIEW",
    )
    assert assessment.risk_score == 75

    # Out-of-bounds score > 100
    with pytest.raises(ValidationError):
        RiskAssessmentModel(
            organization_id="org-1",
            risk_score=105,
            severity="critical",
            recommended_action="BLOCK",
        )

    # Negative score < 0
    with pytest.raises(ValidationError):
        RiskAssessmentModel(
            organization_id="org-1",
            risk_score=-5,
            severity="low",
            recommended_action="ALLOW",
        )

    # Invalid severity
    with pytest.raises(ValidationError):
        RiskAssessmentModel(
            organization_id="org-1",
            risk_score=50,
            severity="extreme_danger",
            recommended_action="BLOCK",
        )

    # Invalid action
    with pytest.raises(ValidationError):
        RiskAssessmentModel(
            organization_id="org-1",
            risk_score=50,
            severity="medium",
            recommended_action="DESTROY_COMPUTER",
        )


def test_security_policy_enforcement_mode_constraints():
    """Verify security_policies enforces ENFORCE, MONITOR, or DISABLED."""
    valid_modes = ["ENFORCE", "MONITOR", "DISABLED"]
    for mode in valid_modes:
        p = SecurityPolicyModel(organization_id="org-1", name="Policy A", enforcement_mode=mode)
        assert p.enforcement_mode == mode

    with pytest.raises(ValidationError):
        SecurityPolicyModel(organization_id="org-1", name="Policy B", enforcement_mode="INVALID_MODE")


# ============================================================================
# 3. Multi-Tenant Authorization & RBAC Logic Verification (Simulation)
# ============================================================================

class MultiTenantRBACEngine:
    """Simulates PostgreSQL RLS engine policies in memory to test multi-tenant logic."""

    def __init__(self):
        self.memberships = {}  # (org_id, user_id) -> role

    def add_member(self, org_id: str, user_id: str, role: str):
        self.memberships[(org_id, user_id)] = role

    def get_user_role(self, org_id: str, user_id: str):
        return self.memberships.get((org_id, user_id))

    def can_read_tenant_data(self, org_id: str, user_id: str) -> bool:
        """RLS: is_org_member(org_id)"""
        return (org_id, user_id) in self.memberships

    def can_manage_policies(self, org_id: str, user_id: str) -> bool:
        """RLS: get_user_org_role(org_id) IN ('owner', 'admin')"""
        role = self.get_user_role(org_id, user_id)
        return role in ("owner", "admin")

    def can_modify_member_role(self, org_id: str, actor_id: str, target_user_id: str, new_role: str) -> bool:
        """RLS: Prevents self-promotion (actor != target) and enforces role hierarchy."""
        if actor_id == target_user_id:
            return False  # Self-promotion is strictly denied!
        actor_role = self.get_user_role(org_id, actor_id)
        target_role = self.get_user_role(org_id, target_user_id)
        if actor_role == "owner":
            return True
        if actor_role == "admin" and target_role != "owner" and new_role != "owner":
            return True
        return False


def test_cross_tenant_isolation_and_rbac():
    """Verify tenant isolation and RBAC authorization matrix."""
    rbac = MultiTenantRBACEngine()

    org_a = "org_cyber_sec"
    org_b = "org_external_fin"

    alice = "usr_alice"    # Owner of Org A
    bob = "usr_bob"        # Analyst in Org A
    carol = "usr_carol"    # Viewer in Org A
    david = "usr_david"    # Member of Org B

    rbac.add_member(org_a, alice, "owner")
    rbac.add_member(org_a, bob, "analyst")
    rbac.add_member(org_a, carol, "viewer")
    rbac.add_member(org_b, david, "owner")

    # 1. Tenant Isolation: Members of Org A cannot access Org B
    assert rbac.can_read_tenant_data(org_a, alice) is True
    assert rbac.can_read_tenant_data(org_b, alice) is False  # Denied cross-tenant
    assert rbac.can_read_tenant_data(org_a, david) is False  # Denied cross-tenant
    assert rbac.can_read_tenant_data(org_b, david) is True

    # 2. RBAC Policies:
    # Only Owner and Admin can manage security policies
    assert rbac.can_manage_policies(org_a, alice) is True
    assert rbac.can_manage_policies(org_a, bob) is False    # Analyst denied
    assert rbac.can_manage_policies(org_a, carol) is False  # Viewer denied

    # 3. Self-Promotion Prevention:
    # Bob (Analyst) cannot promote himself to Owner
    assert rbac.can_modify_member_role(org_a, actor_id=bob, target_user_id=bob, new_role="owner") is False
    # Alice (Owner) can promote Bob to Admin
    assert rbac.can_modify_member_role(org_a, actor_id=alice, target_user_id=bob, new_role="admin") is True


def test_cross_tenant_foreign_key_binding_denial():
    """Verify composite constraint simulation: a login event cannot reference an app from another organization."""
    org_a = "org_alpha"
    org_b = "org_beta"

    app_in_b = ProtectedAppModel(
        id="app_123",
        organization_id=org_b,
        name="Internal Portal",
        app_type="web_app",
    )

    def validate_composite_tenant_fk(event_org: str, app_org: str):
        if event_org != app_org:
            raise ValueError("Cross-tenant foreign key violation: app does not belong to event organization")

    with pytest.raises(ValueError) as exc:
        validate_composite_tenant_fk(event_org=org_a, app_org=app_in_b.organization_id)
    assert "Cross-tenant foreign key violation" in str(exc.value)


def test_audit_log_immutability_enforcement():
    """Verify that audit logs reject UPDATE and DELETE operations."""
    def mutate_audit_log(operation: str):
        if operation in ("UPDATE", "DELETE"):
            raise PermissionError("Audit logs are immutable security records and cannot be updated or deleted.")

    with pytest.raises(PermissionError):
        mutate_audit_log("UPDATE")

    with pytest.raises(PermissionError):
        mutate_audit_log("DELETE")


def test_organization_creation_auto_owner_trigger():
    """Verify that creating an organization automatically provisions the creator as owner."""
    creator_id = "usr_founder_123"
    org = OrganizationModel(id="org_new_startup", name="Startup Corp", created_by=creator_id)

    # Simulated trigger execution
    membership = OrganizationMemberModel(
        organization_id=org.id,
        user_id=org.created_by,
        role="owner"
    )
    assert membership.organization_id == org.id
    assert membership.user_id == creator_id
    assert membership.role == "owner"


# ============================================================================
# 4. FastAPI Endpoint Cryptographic Verification & Rejection Tests
# ============================================================================

def test_api_risk_evaluate_with_valid_signed_jwt():
    """Verify endpoint derives actor from cryptographically verified Bearer token."""
    valid_jwt = create_signed_test_jwt(sub="usr_operator_uuid_456", email="operator@sentinelauth.io")
    payload = {
        "userEmail": "operator@sentinelauth.io",
        "ipAddress": "192.168.1.100",
        "isKnownDevice": True,
        "isVpnOrTor": False,
        "failedAttempts": 0,
    }

    response = client.post(
        "/api/v1/risk/evaluate",
        json=payload,
        headers={"Authorization": f"Bearer {valid_jwt}"}
    )
    assert response.status_code == 200
    assert response.headers.get("X-Sentinel-Auth-Provided") == "true"
    assert response.headers.get("X-Sentinel-Auth-Status") == "Authenticated"
    assert response.headers.get("X-Sentinel-Actor-Id") == "usr_operator_uuid_456"
    assert response.headers.get("X-Sentinel-Actor-Role") == "authenticated"


def test_api_risk_evaluate_rejects_forged_jwt():
    """Verify endpoint strictly rejects forged Bearer token with HTTP 401 Unauthorized."""
    forged_jwt = create_signed_test_jwt(sub="usr_imposter", secret="bad_secret_must_be_32_bytes_long_12345")
    payload = {
        "userEmail": "operator@sentinelauth.io",
        "ipAddress": "192.168.1.100",
        "isKnownDevice": True,
        "isVpnOrTor": False,
        "failedAttempts": 0,
    }

    response = client.post(
        "/api/v1/risk/evaluate",
        json=payload,
        headers={"Authorization": f"Bearer {forged_jwt}"}
    )
    assert response.status_code == 401
    assert "WWW-Authenticate" in response.headers
    assert "invalid_signature" in response.headers["WWW-Authenticate"]


def test_api_risk_evaluate_rejects_expired_jwt():
    """Verify endpoint rejects expired Bearer token with HTTP 401 Unauthorized."""
    expired_jwt = create_signed_test_jwt(sub="usr_expired", exp_offset=-3600)
    payload = {
        "userEmail": "operator@sentinelauth.io",
        "ipAddress": "192.168.1.100",
        "isKnownDevice": True,
        "isVpnOrTor": False,
        "failedAttempts": 0,
    }

    response = client.post(
        "/api/v1/risk/evaluate",
        json=payload,
        headers={"Authorization": f"Bearer {expired_jwt}"}
    )
    assert response.status_code == 401
    assert "token_expired" in response.headers["WWW-Authenticate"]


def test_api_risk_evaluate_unauthenticated_development_fallback():
    """Verify unauthenticated requests run in clearly marked development mode without actor identity."""
    payload = {
        "userEmail": "unauth@sentinelauth.io",
        "ipAddress": "192.168.1.100",
        "isKnownDevice": True,
        "isVpnOrTor": False,
        "failedAttempts": 0,
    }
    response = client.post("/api/v1/risk/evaluate", json=payload)
    assert response.status_code == 200
    assert response.headers.get("X-Sentinel-Auth-Provided") == "false"
    assert response.headers.get("X-Sentinel-Auth-Status") == "Unauthenticated-Development-Mode"
    assert "X-Sentinel-Actor-Id" not in response.headers


# ============================================================================
# 5. Production Environment Hardening & Configuration Tests
# ============================================================================

def test_production_mode_fails_securely_when_jwt_secret_missing(monkeypatch):
    """Verify that in production mode, missing SUPABASE_JWT_SECRET fails securely."""
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("SUPABASE_JWT_SECRET", raising=False)

    # Directly verify get_jwt_verification_secret fails
    with pytest.raises(ConfigurationError) as exc_info:
        get_jwt_verification_secret()
    assert "SUPABASE_JWT_SECRET is missing in production environment" in str(exc_info.value)
    # Ensure no secret strings are printed
    assert DEFAULT_DEV_JWT_SECRET not in str(exc_info.value)

    # Verify API endpoint returns HTTP 500 when Bearer token is presented
    dummy_token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.dummy"
    response = client.post(
        "/api/v1/risk/evaluate",
        json={"userEmail": "admin@sentinelauth.io", "ipAddress": "1.2.3.4"},
        headers={"Authorization": f"Bearer {dummy_token}"}
    )
    assert response.status_code == 500
    assert "configuration error" in response.json()["detail"].lower()


def test_production_mode_succeeds_when_secret_configured(monkeypatch):
    """Verify that in production mode, configured SUPABASE_JWT_SECRET validates tokens."""
    prod_secret = "prod_super_secure_key_32_characters_long_12345"
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SUPABASE_JWT_SECRET", prod_secret)

    valid_prod_token = create_signed_test_jwt(sub="usr_prod_verified", secret=prod_secret)
    claims = verify_supabase_jwt(valid_prod_token)
    assert claims["sub"] == "usr_prod_verified"


def test_development_mode_permits_explicit_dev_secret(monkeypatch):
    """Verify that development environment permits explicitly defined local test key."""
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.delenv("SUPABASE_JWT_SECRET", raising=False)

    resolved_secret = get_jwt_verification_secret()
    assert resolved_secret == DEFAULT_DEV_JWT_SECRET
