"""Backend capability model.

Kept as a small import surface because capability negotiation is consumed by
policy code without importing a concrete backend implementation.
"""

from keylineage.backends.base import BackendCapabilities

__all__ = ["BackendCapabilities"]
