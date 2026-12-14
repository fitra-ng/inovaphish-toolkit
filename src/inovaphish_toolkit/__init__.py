"""InovaPhish Toolkit: explainable Indonesian phishing detection."""

from .detector import Analysis, Signal, analyze, is_indonesian, label_for_score
from .metrics import Metrics, binary_metrics, threshold_sweep

__version__ = "0.1.0"

__all__ = [
    "Analysis",
    "Metrics",
    "Signal",
    "__version__",
    "analyze",
    "binary_metrics",
    "is_indonesian",
    "label_for_score",
    "threshold_sweep",
]
