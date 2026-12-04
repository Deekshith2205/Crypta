"""Regression tests for Task A1.2: Hybrid PQC Algorithm Classification.

Verifies that hybrid post-quantum key-exchange identifiers are recognized by
crypto_catalog public helpers as post-quantum/hybrid key-exchange algorithms
rather than classical ECC, finite-field Diffie-Hellman, or unknown algorithms,
while preserving existing pure ML-KEM and unknown-algorithm behavior.
"""

import pytest

from app.security.crypto_catalog import (
    QuantumThreatVector,
    classify_risk_domain,
    get_algorithm_profile,
    is_known_algorithm,
    parse_dh_parameter,
)


HYBRID_PQC_KEY_EXCHANGE_IDENTIFIERS = [
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "X25519-MLKEM-768",
    "P256_MLKEM768",
]

PURE_ML_KEM_IDENTIFIERS = [
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "ML-KEM",
]

UNKNOWN_IDENTIFIERS = [
    "CUSTOM-ALGO-X",
    "SUPER-CIPHER-9000",
    "PROPRIETARY-KEX-2026",
    "UNKNOWN-SCHEME-768",
]

ECDHE_HYBRID_ML_KEM_IDENTIFIERS = [
    "ECDHEMLKEM768",
    "ECDHMLKEM768",
    "ECDHE-MLKEM768",
]

CLASSICAL_ONLY_CONTROLS = [
    "X25519",
    "ECDHE",
    "P-256",
]

SEPARATED_REVERSED_HYBRID_IDENTIFIERS = [
    "ML-KEM-768-X25519",
]

UNSEPARATED_REVERSED_IDENTIFIERS = [
    "ML-KEM-768X25519",
]


@pytest.mark.parametrize("name", HYBRID_PQC_KEY_EXCHANGE_IDENTIFIERS)
def test_hybrid_pqc_is_known_algorithm(name: str):
    """Hybrid ML-KEM key-exchange variants must be recognized as known algorithms."""
    assert is_known_algorithm(name) is True


@pytest.mark.parametrize("name", HYBRID_PQC_KEY_EXCHANGE_IDENTIFIERS)
def test_hybrid_pqc_not_parsed_as_dh_parameter(name: str):
    """Hybrid ML-KEM key-exchange variants must not be parsed as finite-field DH."""
    assert parse_dh_parameter(name) is None


@pytest.mark.parametrize("name", HYBRID_PQC_KEY_EXCHANGE_IDENTIFIERS)
def test_hybrid_pqc_get_algorithm_profile(name: str):
    """
    Hybrid ML-KEM key-exchange variants must resolve to a post-quantum/hybrid
    key_exchange profile, never classical ECC or Diffie-Hellman.
    """
    profile = get_algorithm_profile(name)
    assert profile is not None, f"Expected a recognized profile for {name!r}, got None"
    assert profile.get("family") not in ("ECC", "Diffie-Hellman"), (
        f"Expected PQC/hybrid profile for {name!r}, got classical family {profile.get('family')!r}"
    )
    assert profile["family"] == "Hybrid ML-KEM", (
        f"Expected 'Hybrid ML-KEM' family for {name!r}, got {profile.get('family')!r}"
    )
    assert profile.get("threat_vector") == QuantumThreatVector.POST_QUANTUM.value
    assert profile.get("shor_vulnerable") is False
    assert profile.get("grover_vulnerable") is False
    assert profile.get("category") == "key_exchange"


@pytest.mark.parametrize("name", HYBRID_PQC_KEY_EXCHANGE_IDENTIFIERS)
def test_hybrid_pqc_classify_risk_domain(name: str):
    """Hybrid ML-KEM identifiers must resolve to the QUANTUM risk domain."""
    assert classify_risk_domain(algorithm=name, default="UNKNOWN") == "QUANTUM"


@pytest.mark.parametrize("name", PURE_ML_KEM_IDENTIFIERS)
def test_pure_ml_kem_preserved(name: str):
    """Existing classification behavior for pure ML-KEM identifiers must remain intact."""
    assert is_known_algorithm(name) is True
    assert parse_dh_parameter(name) is None
    profile = get_algorithm_profile(name)
    assert profile is not None
    assert profile.get("family") == "ML-KEM"
    assert profile.get("category") == "key_exchange"
    assert profile.get("threat_vector") == QuantumThreatVector.POST_QUANTUM.value
    assert profile.get("shor_vulnerable") is False
    assert profile.get("grover_vulnerable") is False
    assert classify_risk_domain(algorithm=name, default="UNKNOWN") == "QUANTUM"


@pytest.mark.parametrize("name", UNKNOWN_IDENTIFIERS)
def test_arbitrary_unknown_strings_remain_unknown(name: str):
    """Arbitrary unknown identifiers must remain unrecognized across catalog helpers."""
    assert is_known_algorithm(name) is False
    assert parse_dh_parameter(name) is None
    assert get_algorithm_profile(name) is None
    assert classify_risk_domain(algorithm=name, default="UNKNOWN") == "UNKNOWN"


@pytest.mark.parametrize("name", ECDHE_HYBRID_ML_KEM_IDENTIFIERS)
def test_ecdhe_and_ecdh_hybrid_ml_kem_not_misclassified_as_dh(name: str):
    """ECDHE/ECDH hybrid ML-KEM identifiers must return None from parse_dh_parameter()
    and classify as Hybrid ML-KEM with QUANTUM domain, not Diffie-Hellman."""
    assert is_known_algorithm(name) is True
    assert parse_dh_parameter(name) is None
    profile = get_algorithm_profile(name)
    assert profile is not None, f"Expected a recognized profile for {name!r}, got None"
    assert profile["family"] == "Hybrid ML-KEM"
    assert profile.get("category") == "key_exchange"
    assert profile.get("threat_vector") == QuantumThreatVector.POST_QUANTUM.value
    assert profile.get("shor_vulnerable") is False
    assert profile.get("grover_vulnerable") is False
    assert classify_risk_domain(algorithm=name, default="UNKNOWN") == "QUANTUM"


@pytest.mark.parametrize("name", CLASSICAL_ONLY_CONTROLS)
def test_classical_only_controls_not_hybrid_ml_kem(name: str):
    """Classical-only ECC/key-exchange controls must not classify as Hybrid ML-KEM."""
    profile = get_algorithm_profile(name)
    assert profile is None or profile.get("family") != "Hybrid ML-KEM"


@pytest.mark.parametrize("name", SEPARATED_REVERSED_HYBRID_IDENTIFIERS)
def test_separated_reversed_order_hybrid_classified_as_hybrid(name: str):
    """Separated reversed-order hybrid forms must classify as Hybrid ML-KEM."""
    assert parse_dh_parameter(name) is None
    profile = get_algorithm_profile(name)
    assert profile is not None
    assert profile["family"] == "Hybrid ML-KEM"
    assert profile.get("category") == "key_exchange"
    assert profile.get("threat_vector") == QuantumThreatVector.POST_QUANTUM.value
    assert profile.get("shor_vulnerable") is False
    assert profile.get("grover_vulnerable") is False
    assert classify_risk_domain(algorithm=name, default="UNKNOWN") == "QUANTUM"


@pytest.mark.parametrize("name", UNSEPARATED_REVERSED_IDENTIFIERS)
def test_unseparated_reversed_order_not_hybrid(name: str):
    """Ambiguous unseparated reversed-order forms must not classify as Hybrid ML-KEM."""
    profile = get_algorithm_profile(name)
    assert profile is None or profile.get("family") != "Hybrid ML-KEM"
