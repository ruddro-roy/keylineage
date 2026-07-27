"""Shared configuration for KeyLineage domain objects."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, StringConstraints

NonEmptyString = Annotated[
    str,
    StringConstraints(min_length=1, max_length=4096, strip_whitespace=True),
]
Sha256Digest = Annotated[
    str,
    StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$", strict=True),
]


class StrictFrozenModel(BaseModel):
    """A value object that rejects coercion, unknown fields, and mutation."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
        validate_default=True,
    )
