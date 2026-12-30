"""Tests for Inductive Conformal Prediction FPR bounds and PSI drift monitoring."""

from services.analytics.conformal import InductiveConformalCalibrator, compute_psi


def test_conformal_calibrator_bounds_false_positive_rate() -> None:
    """Empirical FPR on held-out benign scores must remain <= alpha."""
    cal_scores = [i / 100.0 for i in range(100)]  # 0.00 .. 0.99
    calibrator = InductiveConformalCalibrator(cal_scores)

    # Holdout benign points drawn from the same range
    benign_holdout = [i / 50.0 for i in range(50)]
    alpha = 0.05
    false_positives = sum(1 for s in benign_holdout if calibrator.evaluate(s, alpha=alpha).is_anomaly)
    empirical_fpr = false_positives / len(benign_holdout)
    assert empirical_fpr <= alpha

    # Extreme anomalous score must yield p_value <= alpha and trigger anomaly
    extreme = calibrator.evaluate(2.5, alpha=alpha)
    assert extreme.is_anomaly is True
    assert extreme.p_value < 0.02


def test_psi_detects_distribution_shift() -> None:
    """Identical distributions yield PSI ~ 0; shifted distributions yield PSI >= 0.25."""
    baseline = [0.1, 0.2, 0.15, 0.25, 0.3, 0.18, 0.22, 0.12, 0.28, 0.19]
    same_psi = compute_psi(baseline, baseline)
    assert same_psi < 0.01

    drifted = [0.85, 0.9, 0.95, 0.88, 0.92, 0.81, 0.87, 0.94, 0.89, 0.91]
    drift_psi = compute_psi(baseline, drifted)
    assert drift_psi >= 0.25
