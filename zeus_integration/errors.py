"""Error taxonomy for the external ZEUS integration layer."""
from __future__ import annotations


class IntegrationError(RuntimeError):
    """Base error with an HTTP status and stable machine-readable code."""

    status = 500
    code = "INTEGRATION_ERROR"

    def __init__(self, message: str, *, detail: object | None = None,
                 code: str | None = None, status: int | None = None):
        super().__init__(message)
        self.detail = detail
        if code is not None:
            self.code = code
        if status is not None:
            self.status = status

    def as_dict(self) -> dict:
        payload = {"ok": False, "error": {"code": self.code, "message": str(self)}}
        if self.detail is not None:
            payload["error"]["detail"] = self.detail
        return payload


class AuthenticationError(IntegrationError):
    status = 401
    code = "UNAUTHENTICATED"


class PermissionDenied(IntegrationError):
    status = 403
    code = "PERMISSION_DENIED"


class PolicyDenied(PermissionDenied):
    code = "POLICY_DENIED"


class ScopeDenied(PermissionDenied):
    code = "SCOPE_DENIED"


class ApprovalRequired(IntegrationError):
    status = 403
    code = "APPROVAL_REQUIRED"


class BadRequest(IntegrationError):
    status = 400
    code = "INVALID_REQUEST"


class NotFound(IntegrationError):
    status = 404
    code = "NOT_FOUND"


class Conflict(IntegrationError):
    status = 409
    code = "CONFLICT"


class RateLimited(IntegrationError):
    status = 429
    code = "RATE_LIMITED"


class ProviderError(IntegrationError):
    status = 502
    code = "PROVIDER_ERROR"


class ToolError(IntegrationError):
    status = 500
    code = "TOOL_ERROR"
