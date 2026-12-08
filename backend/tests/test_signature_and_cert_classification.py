"""Regression tests for Task A1.3: Compound Signature/Cipher Classification and DSA Support.

Verifies that compound certificate/signature algorithms, compound RSA cipher suites,
and DSA/SSH-DSS identifiers resolve to their Shor-vulnerable asymmetric profiles rather
than quantum-resistant SHA-2 hashes, symmetric ciphers, or unknown algorithms, while
preserving existing PQC, ECDHE, classically broken, symmetric, hash, and unknown behavior.
"""

import pytest

from app.security.crypto_catalog import (
    QuantumThreatVector,
    classify_risk_domain,
    get_algorithm_profile,
    is_known_algorithm,
    parse_dh_parameter,
)


RSA_SIGNATURE_IDENTIFIERS = [
    "SHA256withRSA",
    "SHA384withRSA",
    "SHA512withRSA",
    "sha256WithRSAEncryption",
    "sha384WithRSAEncryption",
]

ECDSA_SIGNATURE_IDENTIFIERS = [
    "SHA256withECDSA",
    "SHA384withECDSA",
    "ecdsa-with-SHA256",
    "ecdsa-with-SHA384",
]

DSA_IDENTIFIERS = [
    "DSA-2048",
    "DSA-SHA256",
    "sha256WithDSA",
    "ssh-dss",
]

COMPOUND_RSA_CIPHER_SUITES = [
    "TLS_RSA_WITH_AES_256_GCM_SHA384",
    "RSA-AES256-GCM-SHA384",
]

REGRESSION_CONTROLS = [
    (
        "sha1WithRSAEncryption",
        "SHA-1",
        "hash",
        QuantumThreatVector.CLASSICAL_BROKEN.value,
        False,
        True,
        "CLASSICAL",
    ),
    (
        "ECDHE-RSA-AES256-GCM-SHA384",
        "ECC",
        "key_exchange",
        QuantumThreatVector.SNDL.value,
        True,
        False,
        "QUANTUM",
    ),
    (
        "X25519MLKEM768",
        "Hybrid ML-KEM",
        "key_exchange",
        QuantumThreatVector.POST_QUANTUM.value,
        False,
        False,
        "QUANTUM",
    ),
    (
        "ML-DSA-65",
        "ML-DSA",
        "public_key",
        QuantumThreatVector.POST_QUANTUM.value,
        False,
        False,
        "QUANTUM",
    ),
    (
        "SLH-DSA-SHA2-128s",
        "SLH-DSA",
        "public_key",
        QuantumThreatVector.POST_QUANTUM.value,
        False,
        False,
        "QUANTUM",
    ),
    (
        "AES-256-GCM",
        "AES",
        "symmetric_cipher",
        QuantumThreatVector.RESISTANT.value,
        False,
        False,
        "QUANTUM",
    ),
    (
        "SHA-256",
        "SHA-2",
        "hash",
        QuantumThreatVector.RESISTANT.value,
        False,
        False,
        "QUANTUM",
    ),
    (
        "SHA-384",
        "SHA-2",
        "hash",
        QuantumThreatVector.RESISTANT.value,
        False,
        False,
        "QUANTUM",
    ),
]


def _assert_shor_public_key_profile(name: str, expected_family: str) -> None:
    assert is_known_algorithm(name) is True
    assert parse_dh_parameter(name) is None
    profile = get_algorithm_profile(name)
    assert profile is not None, f"Expected a recognized profile for {name!r}, got None"
    assert profile.get("family") == expected_family, (
        f"Expected family {expected_family!r} for {name!r}, got {profile.get('family')!r}"
    )
    assert profile.get("category") == "public_key", (
        f"Expected category 'public_key' for {name!r}, got {profile.get('category')!r}"
    )
    assert profile.get("threat_vector") == QuantumThreatVector.SHOR.value
    assert profile.get("shor_vulnerable") is True
    assert profile.get("grover_vulnerable") is False
    assert classify_risk_domain(algorithm=name, default="UNKNOWN") == "QUANTUM"


@pytest.mark.parametrize("name", RSA_SIGNATURE_IDENTIFIERS)
def test_rsa_signature_identifiers_classify_as_rsa(name: str):
    """Compound RSA certificate/signature identifiers must classify as Shor-vulnerable RSA."""
    _assert_shor_public_key_profile(name, "RSA")


@pytest.mark.parametrize("name", ECDSA_SIGNATURE_IDENTIFIERS)
def test_ecdsa_signature_identifiers_classify_as_ecc(name: str):
    """Compound ECDSA certificate/signature identifiers must classify as Shor-vulnerable ECC."""
    _assert_shor_public_key_profile(name, "ECC")


@pytest.mark.parametrize("name", DSA_IDENTIFIERS)
def test_dsa_and_ssh_dss_classify_as_dsa(name: str):
    """DSA and SSH DSS identifiers must classify as Shor-vulnerable DSA."""
    _assert_shor_public_key_profile(name, "DSA")


@pytest.mark.parametrize("name", COMPOUND_RSA_CIPHER_SUITES)
def test_compound_rsa_cipher_suites_classify_as_rsa(name: str):
    """Compound non-ECDHE RSA cipher suites must classify as Shor-vulnerable RSA."""
    _assert_shor_public_key_profile(name, "RSA")


@pytest.mark.parametrize(
    "name, expected_family, expected_category, expected_threat_vector, expected_shor, expected_grover, expected_domain",
    REGRESSION_CONTROLS,
)
def test_regression_controls_preserved(
    name: str,
    expected_family: str,
    expected_category: str,
    expected_threat_vector: str,
    expected_shor: bool,
    expected_grover: bool,
    expected_domain: str,
):
    """Existing broken, ECDHE, PQC, symmetric, and hash classifications must remain intact."""
    assert is_known_algorithm(name) is True
    assert parse_dh_parameter(name) is None
    profile = get_algorithm_profile(name)
    assert profile is not None, f"Expected a recognized profile for {name!r}, got None"
    assert profile.get("family") == expected_family
    assert profile.get("category") == expected_category
    assert profile.get("threat_vector") == expected_threat_vector
    assert profile.get("shor_vulnerable") is expected_shor
    assert profile.get("grover_vulnerable") is expected_grover
    assert classify_risk_domain(algorithm=name, default="UNKNOWN") == expected_domain


def test_arbitrary_unknown_algorithm_remains_unknown():
    """Arbitrary unknown identifiers must remain unrecognized across catalog helpers."""
    unknown = "CUSTOM-UNKNOWN-SIG-9000"
    assert is_known_algorithm(unknown) is False
    assert parse_dh_parameter(unknown) is None
    assert get_algorithm_profile(unknown) is None
    assert classify_risk_domain(algorithm=unknown, default="UNKNOWN") == "UNKNOWN"
