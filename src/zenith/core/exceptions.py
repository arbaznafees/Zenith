"""Exception hierarchy for Zenith runtime security."""

class ZenithSecurityError(Exception):
    """Base exception for all Zenith security errors."""
    pass


class PolicyViolationError(ZenithSecurityError):
    """Raised when an agent action violates a security policy rule."""
    def __init__(self, message: str, rule_id: str | None = None, tool_name: str | None = None):
        super().__init__(message)
        self.rule_id = rule_id
        self.tool_name = tool_name


class ContextTamperedError(ZenithSecurityError):
    """Raised when TaskContext HMAC verification fails or context has been altered."""
    pass


class ContextMissingError(ZenithSecurityError):
    """Raised when an action requires an active TaskContext but none was found."""
    pass


class PolicyLoadError(ZenithSecurityError):
    """Raised when a policy file cannot be found, parsed, or validated."""
    pass


class PolicyTamperedError(ZenithSecurityError):
    """Raised when cryptographic verification of a policy file fails or signature is missing/invalid."""
    pass


class UnsafeExpressionError(ZenithSecurityError):
    """Raised when an expression contains forbidden AST nodes or dangerous constructs."""
    pass
