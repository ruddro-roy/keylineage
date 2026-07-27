"""KeyLineage: lineage-aware cryptographic remediation."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("keylineage")
except PackageNotFoundError:  # pragma: no cover - source tree without install
    __version__ = "0.0.0+uninstalled"

__all__ = ["__version__"]
