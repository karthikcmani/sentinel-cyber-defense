"""Tests for BehavioralAnomalyDetector and exact feature attributions."""

from services.analytics.conformal import InductiveConformalCalibrator
from services.analytics.detector import BehavioralAnomalyDetector
from services.analytics.features import BehavioralFeatureVector


def _benign_vec(n: float = 5.0, sev: float = 1.0) -> BehavioralFeatureVector:
    return BehavioralFeatureVector(
        event_count=n,
        unique_dst_ip_count=2.0,
        unique_dst_port_count=1.0,
        non_standard_port_ratio=0.0,
        mean_severity=sev,
        max_severity=sev,
        doh_hit_count=0.0,
        ioc_hit_count=0.0,
        beacon_hit_count=0.0,
        cmd_shannon_entropy=2.5,
    )


def test_detector_and_conformal_flag_multi_indicator_anomaly_with_attributions() -> None:
    """High-entropy + IoC + non-standard port vector must score high and attribute causes."""
    benign_train = [_benign_vec(n=4.0 + (i % 3), sev=1.0) for i in range(25)]
    detector = BehavioralAnomalyDetector()
    detector.fit(benign_train)

    cal_scores = [detector.score(v).score for v in benign_train]
    calibrator = InductiveConformalCalibrator(cal_scores)

    normal_check = detector.score(_benign_vec(n=5.0, sev=1.0))
    assert calibrator.evaluate(normal_check.score, alpha=0.05).is_anomaly is False

    attack_vec = BehavioralFeatureVector(
        event_count=12.0,
        unique_dst_ip_count=6.0,
        unique_dst_port_count=4.0,
        non_standard_port_ratio=0.75,
        mean_severity=4.0,
        max_severity=5.0,
        doh_hit_count=1.0,
        ioc_hit_count=2.0,
        beacon_hit_count=1.0,
        cmd_shannon_entropy=5.4,
    )
    attack_assessment = detector.score(attack_vec)
    decision = calibrator.evaluate(attack_assessment.score, alpha=0.05)

    assert decision.is_anomaly is True
    assert attack_assessment.score > normal_check.score
    top_names = [name for name, _ in attack_assessment.top_contributors]
    assert "max_severity" in top_names or "ioc_hit_count" in top_names
