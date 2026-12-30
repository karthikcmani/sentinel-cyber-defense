"""Behavioral anomaly detector with exact per-feature attributions (Tier 2)."""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass

from services.analytics.features import FEATURE_NAMES, BehavioralFeatureVector

_DEFAULT_MIN_SCALE = 0.25


@dataclass(frozen=True, slots=True)
class AnomalyAssessment:
    """Scored feature vector with exact per-feature contribution attributions."""

    score: float
    top_contributors: tuple[tuple[str, float], ...]


class BehavioralAnomalyDetector:
    """Standardized behavioral anomaly scorer over leakage-free feature vectors."""

    def __init__(self, *, min_scale: float = _DEFAULT_MIN_SCALE) -> None:
        self._min_scale = min_scale
        self._means: tuple[float, ...] = ()
        self._scales: tuple[float, ...] = ()

    @property
    def is_fitted(self) -> bool:
        """Return True once baseline statistics have been fitted."""
        return bool(self._means)

    def fit(self, benign_vectors: Sequence[BehavioralFeatureVector]) -> None:
        """Fit per-feature mean and bounded standard deviation from benign windows."""
        if not benign_vectors:
            raise ValueError("benign_vectors must be non-empty")
        n = len(benign_vectors)
        dim = len(FEATURE_NAMES)
        rows = [v.to_tuple() for v in benign_vectors]

        means: list[float] = []
        scales: list[float] = []
        for j in range(dim):
            col = [r[j] for r in rows]
            mu = sum(col) / n
            var = sum((x - mu) ** 2 for x in col) / n
            sigma = max(math.sqrt(var), self._min_scale)
            means.append(mu)
            scales.append(sigma)

        self._means = tuple(means)
        self._scales = tuple(scales)

    def score(self, vector: BehavioralFeatureVector) -> AnomalyAssessment:
        """Compute RMS excess z-score and rank exact per-feature attributions."""
        if not self.is_fitted:
            raise RuntimeError("BehavioralAnomalyDetector must be fitted before scoring")

        vals = vector.to_tuple()
        contribs: list[tuple[str, float]] = []
        sq_sum = 0.0

        for name, val, mu, sigma in zip(
            FEATURE_NAMES, vals, self._means, self._scales, strict=True
        ):
            z = max(0.0, (val - mu) / sigma)
            sq_sum += z * z
            if z > 0.0:
                contribs.append((name, round(z, 4)))

        rms_score = math.sqrt(sq_sum / len(FEATURE_NAMES))
        contribs.sort(key=lambda item: item[1], reverse=True)
        return AnomalyAssessment(score=rms_score, top_contributors=tuple(contribs[:3]))
