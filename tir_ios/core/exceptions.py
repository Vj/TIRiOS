"""Centralized exception hierarchy for TIRiOS."""


class TIRiOSError(Exception):
    """Base exception for all TIRiOS framework errors."""


class AcquisitionError(TIRiOSError):
    """Raised when an application input (IPA, bundle, source, OpenAPI) cannot be acquired."""


class AssessmentConfigError(TIRiOSError):
    """Raised when assessment profile or configuration is invalid."""


class ToolUnavailableError(TIRiOSError):
    """Raised when an external binary, device interface, or network service is unavailable."""


class DatabaseError(TIRiOSError):
    """Raised on SQLite persistence or migration errors."""


class ValidationError(TIRiOSError):
    """Raised when finding correlation or retest validation fails."""


class ReportingError(TIRiOSError):
    """Raised when report generation or export fails."""
