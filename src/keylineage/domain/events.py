"""Typed cryptographic events accepted by the policy engine."""

from datetime import datetime
from enum import StrEnum
from typing import Self

from pydantic import AwareDatetime, model_validator

from keylineage.domain._base import NonEmptyString, StrictFrozenModel


class Evidence(StrEnum):
    """Confidence that a cryptographic capability was compromised."""

    NONE = "NONE"
    UNKNOWN = "UNKNOWN"
    SUSPECTED = "SUSPECTED"
    CONFIRMED = "CONFIRMED"


# A descriptive alias for callers that prefer the longer form.
EvidenceLevel = Evidence


class ExposurePossibility(StrEnum):
    """Whether an attacker could obtain ciphertext created before remediation."""

    NO = "NO"
    UNKNOWN = "UNKNOWN"
    YES = "YES"


class EventKind(StrEnum):
    ROUTINE_OFFBOARDING = "ROUTINE_OFFBOARDING"
    RECIPIENT_CHANGE = "RECIPIENT_CHANGE"
    RECOVERY_ROUTE_CHANGE = "RECOVERY_ROUTE_CHANGE"
    WRAPPER_ALGORITHM_UPGRADE = "WRAPPER_ALGORITHM_UPGRADE"
    KEM_ALGORITHM_UPGRADE = "KEM_ALGORITHM_UPGRADE"
    SCHEDULED_DEEP_ROTATION = "SCHEDULED_DEEP_ROTATION"
    CONTENT_CIPHER_MIGRATION = "CONTENT_CIPHER_MIGRATION"
    FILE_FORMAT_MIGRATION = "FILE_FORMAT_MIGRATION"
    UNCLASSIFIED = "UNCLASSIFIED"


class SubjectType(StrEnum):
    RECIPIENT = "recipient"
    GROUP = "group"
    KEY = "key"
    ASSET = "asset"
    POLICY = "policy"


class EventSubject(StrictFrozenModel):
    """The subject of an event, with exactly one type-specific identifier."""

    type: SubjectType
    recipient_id: NonEmptyString | None = None
    group_id: NonEmptyString | None = None
    key_id: NonEmptyString | None = None
    asset_urn: NonEmptyString | None = None
    policy_id: NonEmptyString | None = None

    @model_validator(mode="after")
    def identifier_matches_subject_type(self) -> Self:
        identifiers = {
            SubjectType.RECIPIENT: self.recipient_id,
            SubjectType.GROUP: self.group_id,
            SubjectType.KEY: self.key_id,
            SubjectType.ASSET: self.asset_urn,
            SubjectType.POLICY: self.policy_id,
        }
        supplied = [value for value in identifiers.values() if value is not None]
        if len(supplied) != 1 or identifiers[self.type] is None:
            raise ValueError(
                "subject must contain exactly its type-specific identifier"
            )
        return self


class CryptoEvidence(StrictFrozenModel):
    data_key_compromise: Evidence
    recipient_private_key_compromise: Evidence
    wrapping_key_compromise: Evidence
    old_ciphertext_access_possible: ExposurePossibility = ExposurePossibility.UNKNOWN


class ScopeHint(StrictFrozenModel):
    domain: NonEmptyString | None = None
    dataset_urns: tuple[NonEmptyString, ...] = ()


class CryptoEvent(StrictFrozenModel):
    event_id: NonEmptyString
    kind: EventKind
    reported_at: AwareDatetime
    subject: EventSubject
    evidence: CryptoEvidence
    scope_hint: ScopeHint
    requested_by: NonEmptyString
    source: NonEmptyString
    free_text: NonEmptyString
    requires_content_migration: bool = False

    @property
    def reported_at_datetime(self) -> datetime:
        """Expose the aware timestamp with a standard-library return type."""

        return self.reported_at
