"""Tests for JA4 TLS fingerprinting, DoH detection, and C2 beaconing periodicity."""

from services.ingestion.network_ja4 import (
    TlsClientHello,
    compute_ja4,
    detect_beaconing_periodicity,
    is_doh_connection,
)


def test_compute_ja4_filters_grease_and_formats_canonically() -> None:
    """GREASE values and SNI/ALPN extensions must be handled per FoxIO JA4 spec."""
    hello_with_grease = TlsClientHello(
        transport="t",
        tls_version="13",
        has_sni=True,
        cipher_suites=(0x0A0A, 0x1301, 0x1302, 0x1303),
        extensions=(0x0000, 0x0010, 0x0017, 0x002B, 0xAAAA),
        alpn="h2",
    )
    hello_without_grease = TlsClientHello(
        transport="t",
        tls_version="13",
        has_sni=True,
        cipher_suites=(0x1303, 0x1301, 0x1302),  # different order, same sorted hash
        extensions=(0x002B, 0x0017, 0x0010, 0x0000),
        alpn="h2",
    )

    fp1 = compute_ja4(hello_with_grease)
    fp2 = compute_ja4(hello_without_grease)

    assert fp1 == fp2
    assert fp1.startswith("t13d0304h2_")
    assert len(fp1.split("_")) == 3


def test_doh_detection_by_resolver_ip_and_sni() -> None:
    """Known DoH resolvers on port 443 must be flagged; non-443 or normal HTTPS must not."""
    assert is_doh_connection("1.1.1.1", 443) is True
    assert is_doh_connection("198.51.100.1", 443, sni="dns.google") is True
    assert is_doh_connection("1.1.1.1", 53) is False
    assert is_doh_connection("93.184.216.34", 443, sni="example.com") is False


def test_beaconing_periodicity_distinguishes_c2_from_jittery_human_traffic() -> None:
    """Regular 10s C2 beacons have low CV; irregular human browsing has high CV."""
    c2_timestamps = [i * 10_000_000_000 for i in range(1, 7)]
    is_beacon, cv = detect_beaconing_periodicity(c2_timestamps)
    assert is_beacon is True
    assert cv < 0.01

    human_timestamps = [1_000_000_000, 2_000_000_000, 25_000_000_000, 27_000_000_000, 90_000_000_000]
    is_human_beacon, human_cv = detect_beaconing_periodicity(human_timestamps)
    assert is_human_beacon is False
    assert human_cv > 0.5
