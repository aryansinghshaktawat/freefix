"""Registry of all freefix detectors."""
from __future__ import annotations

from .account_basics import AccountBasicsDetector
from .committed_creds import CommittedCredsDetector
from .debug_in_prod import DebugInProdDetector
from .hardcoded_secrets import HardcodedSecretsDetector
from .public_storage import PublicStorageDetector
from .unpinned_deps import UnpinnedDepsDetector

ALL_DETECTORS = [
    HardcodedSecretsDetector(),
    CommittedCredsDetector(),
    UnpinnedDepsDetector(),
    PublicStorageDetector(),
    AccountBasicsDetector(),
    DebugInProdDetector(),
]

DETECTOR_BY_NAME = {d.name: d for d in ALL_DETECTORS}
