from oort_shared.auth import (
    get_oort_context,
    has_feature,
    has_role,
    has_role_in_product,
    is_super_admin,
    oort_context_dependency,
    require_product_access,
)
from oort_shared.errors import AccessDeniedError, TokenError
from oort_shared.jwt import decode_token
from oort_shared.schemas import OORTContext, TokenClaims
from oort_shared.usage import UsageEvent, emit_usage_event
from oort_shared.verifier import (
    JwksVerifier,
    TokenVerificationError,
    VerificationFailure,
    VerifiedToken,
    VerifierConfig,
    log_verification_failure,
)

__all__ = [
    "AccessDeniedError",
    "JwksVerifier",
    "OORTContext",
    "TokenClaims",
    "TokenError",
    "TokenVerificationError",
    "UsageEvent",
    "VerificationFailure",
    "VerifiedToken",
    "VerifierConfig",
    "decode_token",
    "emit_usage_event",
    "get_oort_context",
    "has_feature",
    "has_role",
    "has_role_in_product",
    "is_super_admin",
    "log_verification_failure",
    "oort_context_dependency",
    "require_product_access",
]
