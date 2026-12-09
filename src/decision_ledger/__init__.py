"""decision-ledger: tamper-evident, retention-aware records of AI-assisted decisions."""

__version__ = "0.1.0"

from .ledger import Ledger, LedgerError, verify_file  # noqa: E402

__all__ = ["Ledger", "LedgerError", "verify_file", "__version__"]
