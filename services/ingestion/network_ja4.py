"""JA4 TLS/QUIC fingerprinting, DoH detection, and C2 periodicity analysis (Tier 1)."""

from __future__ import annotations

import hashlib
import math
from collections.abc import Sequence
from dataclasses import dataclass

# RFC 8701 GREASE values excluded per FoxIO JA4 specification.
_GREASE_VALUES = frozenset(
    {
        0x0A0A,
        0x1A1A,
        0x2A2A,
        0x3A3A,
        0x4A4A,
        0x5A5A,
        0x6A6A,
        0x7A7A,
        0x8A8A,
        0x9A9A,
        0xAAAA,
        0xBABA,
        0xCACA,
        0xDADA,
        0xEAEA,
        0xFAFA,
    }
)

_KNOWN_DOH_IPS = frozenset(
    {
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "9.9.9.9",
        "149.112.112.112",
        "208.67.222.222",
        "208.67.220.220",
    }
)

_KNOWN_DOH_SNIS = frozenset(
    {
        "dns.google",
        "cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "dns.quad9.net",
        "doh.opendns.com",
    }
)


@dataclass(frozen=True, slots=True)
class TlsClientHello:
    """Normalized TLS/QUIC ClientHello metadata for JA4 computation."""

    transport: str = "t"  # "t" (TCP) or "q" (QUIC)
    tls_version: str = "13"
    has_sni: bool = True
    cipher_suites: tuple[int, ...] = ()
    extensions: tuple[int, ...] = ()
    alpn: str = "h2"


def _truncated_sha256_csv(hex_items: list[str]) -> str:
    if not hex_items:
        return "000000000000"
    digest = hashlib.sha256(",".join(sorted(hex_items)).encode("ascii")).hexdigest()
    return digest[:12]


def compute_ja4(hello: TlsClientHello) -> str:
    """Compute a canonical JA4 fingerprint string (partA_partB_partC)."""
    transport = "q" if hello.transport.lower() == "q" else "t"
    version = hello.tls_version[:2].ljust(2, "0")
    sni_flag = "d" if hello.has_sni else "i"

    ciphers = [c for c in hello.cipher_suites if c not in _GREASE_VALUES]
    exts = [e for e in hello.extensions if e not in _GREASE_VALUES]

    cipher_count = min(len(ciphers), 99)
    ext_count = min(len(exts), 99)

    alpn_clean = hello.alpn.strip()
    if not alpn_clean:
        alpn_tag = "00"
    elif len(alpn_clean) == 1:
        alpn_tag = f"{alpn_clean}{alpn_clean}"
    else:
        alpn_tag = f"{alpn_clean[0]}{alpn_clean[-1]}"

    part_a = f"{transport}{version}{sni_flag}{cipher_count:02d}{ext_count:02d}{alpn_tag}"
    part_b = _truncated_sha256_csv([f"{c:04x}" for c in ciphers])
    # Exclude SNI (0x0000) and ALPN (0x0010) from sorted extension hash per JA4 spec.
    hashable_exts = [f"{e:04x}" for e in exts if e not in (0x0000, 0x0010)]
    part_c = _truncated_sha256_csv(hashable_exts)

    return f"{part_a}_{part_b}_{part_c}"


def is_doh_connection(dst_ip: str, dst_port: int, sni: str = "") -> bool:
    """Detect DNS-over-HTTPS (DoH) endpoints by resolver IP/SNI on HTTPS port 443."""
    if dst_port != 443:
        return False
    return dst_ip in _KNOWN_DOH_IPS or sni.lower().strip() in _KNOWN_DOH_SNIS


def detect_beaconing_periodicity(
    timestamps_ns: Sequence[int],
    *,
    max_cv: float = 0.15,
    min_interval_ns: int = 1_000_000_000,
) -> tuple[bool, float]:
    """Return (is_periodic, coefficient_of_variation) from sorted event timestamps."""
    if len(timestamps_ns) < 4:
        return (False, 1.0)

    ordered = sorted(timestamps_ns)
    deltas = [ordered[i] - ordered[i - 1] for i in range(1, len(ordered))]
    mean = sum(deltas) / len(deltas)
    if mean < min_interval_ns:
        return (False, 1.0)

    variance = sum((d - mean) ** 2 for d in deltas) / len(deltas)
    cv = math.sqrt(variance) / mean
    return (cv <= max_cv, cv)
