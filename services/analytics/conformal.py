"""Inductive Conformal Prediction calibrator and PSI drift monitor (Tier 2)."""

from __future__ import annotations

import math
from bisect import bisect_left
from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ConformalDecision:
    """Calibrated uncertainty output for a single anomaly score."""

    score: float
    p_value: float
    alpha: float
    is_anomaly: bool


class InductiveConformalCalibrator:
    """Finite-sample Inductive Conformal Predictor guaranteeing FPR <= alpha on exchangeable data."""

    def __init__(self, calibration_scores: Sequence[float] | None = None) -> None:
        self._sorted_cal: list[float] = []
        if calibration_scores is not None:
            self.fit(calibration_scores)

    @property
    def calibration_size(self) -> int:
        """Return the number of reference benign scores in the calibration set."""
        return len(self._sorted_cal)

    def fit(self, calibration_scores: Sequence[float]) -> None:
        """Store sorted nonconformity scores from a clean benign calibration split."""
        if not calibration_scores:
            raise ValueError("calibration_scores must be non-empty")
        self._sorted_cal = sorted(float(s) for s in calibration_scores)

    def p_value(self, score: float) -> float:
        """Compute finite-sample conformal p-value: (#{cal >= score} + 1) / (N + 1)."""
        if not self._sorted_cal:
            raise RuntimeError("Calibrator must be fitted before computing p-values")
        n = len(self._sorted_cal)
        idx = bisect_left(self._sorted_cal, score)
        ge_count = n - idx
        return (ge_count + 1) / (n + 1)

    def evaluate(self, score: float, *, alpha: float = 0.05) -> ConformalDecision:
        """Return calibrated decision flagging an anomaly iff p_value <= alpha."""
        if not (0.0 < alpha < 1.0):
            raise ValueError("alpha must lie strictly between 0 and 1")
        pval = self.p_value(score)
        return ConformalDecision(
            score=score,
            p_value=pval,
            alpha=alpha,
            is_anomaly=pval <= alpha,
        )


def compute_psi(
    expected: Sequence[float],
    actual: Sequence[float],
    *,
    bins: int = 10,
) -> float:
    """Compute Population Stability Index (PSI) between baseline and current score distributions."""
    if not expected or not actual:
        raise ValueError("expected and actual distributions must be non-empty")
    if bins < 2:
        raise ValueError("bins must be at least 2")

    lo = min(min(expected), min(actual))
    hi = max(max(expected), max(actual))
    if hi == lo:
        return 0.0

    width = (hi - lo) / bins
    exp_counts = [0] * bins
    act_counts = [0] * bins

    for val in expected:
        b = min(int((val - lo) / width), bins - 1)
        exp_counts[b] += 1
    for val in actual:
        b = min(int((val - lo) / width), bins - 1)
        act_counts[b] += 1

    eps = 1e-6
    n_exp = len(expected)
    n_act = len(actual)
    psi = 0.0
    for e_c, a_c in zip(exp_counts, act_counts, strict=True):
        e_pct = max(e_c / n_exp, eps)
        a_pct = max(a_c / n_act, eps)
        psi += (a_pct - e_pct) * math.log(a_pct / e_pct)
    return psi
