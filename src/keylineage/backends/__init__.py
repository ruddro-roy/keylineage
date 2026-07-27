"""Cryptographic backend contracts and adapters."""

from keylineage.backends.base import (
    BackendCapabilities,
    BackendChange,
    BackendError,
    BackendErrorCode,
    BackendPlan,
    BackendResult,
    BackendTarget,
    Inspection,
    RotationBackend,
    RotationMode,
    VerificationAssertion,
    VerificationResult,
)
from keylineage.backends.sindook import (
    SindookBackend,
    SindookConfig,
    SindookPin,
    SindookRecipient,
    SindookTargetConfig,
)

__all__ = [
    "BackendCapabilities",
    "BackendChange",
    "BackendError",
    "BackendErrorCode",
    "BackendPlan",
    "BackendResult",
    "BackendTarget",
    "Inspection",
    "RotationBackend",
    "RotationMode",
    "SindookBackend",
    "SindookConfig",
    "SindookPin",
    "SindookRecipient",
    "SindookTargetConfig",
    "VerificationAssertion",
    "VerificationResult",
]
