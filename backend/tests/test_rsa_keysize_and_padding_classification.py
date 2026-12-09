"""Regression tests for Task A1.5.1: RSA Classification, Key-Size Boundaries, and Evidence Integrity.

Verifies:
1. RSA key-size differentiation (< 2048 bits classically broken while retaining Shor vulnerability;
   >= 2048 bits Shor-vulnerable QUANTUM across catalog and normalizer paths).
2. Missing key-size evidence (bare RSA and TLS certs with key_size_bits=None) does not
   fabricate RSA-2048 or 2048-bit key claims.
3. Non-RSA key-size config entries (e.g. certificates.ecdsa_key_size=2048) are not
   misclassified as RSA-2048, while generic certificates.primary.key_size preserves behavior.
4. PKCS11 hardware token identifiers (PKCS11_SMARTCARD, PKCS#11) are not misclassified
   as Shor-vulnerable RSA.
5. Unknown controls and A1.1-A1.4 regression controls remain intact (and SHA digest suffixes
   such as rsa-sha2-512 are never confused with RSA modulus sizes).
"""

from types import SimpleNamespace
import pytest

from app.models.banking import EvidenceItem, EvidenceSource, ObservabilityState, SecurityLayer
from app.scanners.config_scanner.parsers import ParsedEntry
from app.scanners.config_scanner.rules import ConfigRuleEngine
from app.security.crypto_catalog import (
    QuantumThreatVector,
    classify_risk_domain,
    get_algorithm_profile,
    is_known_algorithm,
    parse_dh_parameter,
)
from app.security.normalizer import normalize_cryptographic_mechanisms
from app.security.quantum_risk import evaluate_quantum_risk
from app.services.finding_normalizer import (
    normalize_config_finding,
    normalize_profile_evidence_item,
    normalize_tls_finding,
)


WEAK_RSA_CASES = [
    ("RSA-512", 512),
    ("RSA-1024", 1024),
]

STANDARD_RSA_CASES = [
    ("RSA-2048", 2048),
    ("RSA-3072", 3072),
    ("RSA-4096", 4096),
]


@pytest.mark.parametrize("name, expected_bits", WEAK_RSA_CASES)
def test_weak_rsa_key_sizes_classified_as_classically_broken_and_shor_vulnerable(
    name: str, expected_bits: int
):
    """RSA keys under 2048 bits must be classically broken while preserving Shor vulnerability."""
    assert is_known_algorithm(name) is True
    assert parse_dh_parameter(name) is None

    profile = get_algorithm_profile(name)
    assert profile is not None
    assert profile.get("family") == "RSA"
    assert profile.get("category") == "public_key"
    assert profile.get("key_size") == expected_bits
    assert profile.get("threat_vector") == QuantumThreatVector.CLASSICAL_BROKEN.value
    assert profile.get("shor_vulnerable") is True
    assert profile.get("grover_vulnerable") is False
    assert classify_risk_domain(algorithm=name, default="UNKNOWN") == "CLASSICAL"


@pytest.mark.parametrize("name, expected_bits", STANDARD_RSA_CASES)
def test_standard_and_strong_rsa_key_sizes_classified_as_shor_quantum(
    name: str, expected_bits: int
):
    """RSA keys >= 2048 bits must carry their modulus size and resolve to SHOR / QUANTUM."""
    assert is_known_algorithm(name) is True
    assert parse_dh_parameter(name) is None

    profile = get_algorithm_profile(name)
    assert profile is not None
    assert profile.get("family") == "RSA"
    assert profile.get("category") == "public_key"
    assert profile.get("key_size") == expected_bits
    assert profile.get("threat_vector") == QuantumThreatVector.SHOR.value
    assert profile.get("shor_vulnerable") is True
    assert profile.get("grover_vulnerable") is False
    assert classify_risk_domain(algorithm=name, default="UNKNOWN") == "QUANTUM"


@pytest.mark.parametrize(
    "name, expected_risk, expected_severity",
    [
        ("RSA-512", "CLASSICAL", "CRITICAL"),
        ("RSA-1024", "CLASSICAL", "CRITICAL"),
        ("RSA-2048", "QUANTUM", "HIGH"),
        ("RSA-3072", "QUANTUM", "HIGH"),
        ("RSA-4096", "QUANTUM", "HIGH"),
    ],
)
def test_rsa_risk_and_severity_consistent_across_normalizer_paths(
    name: str, expected_risk: str, expected_severity: str
):
    """Config and profile evidence normalizers must classify RSA key sizes consistently."""
    cfg_obs = SimpleNamespace(
        rule_id=f"CFG-{name}",
        title=f"Configured RSA Key ({name})",
        parsed_value=name,
        role="KEY_WRAPPING",
        evidence_status="OBSERVED",
        severity="MEDIUM",
    )
    cfg_norm = normalize_config_finding(cfg_obs)

    prof_item = EvidenceItem(
        id=f"PROF-{name}",
        control="Key Wrapping",
        value=name,
        source=EvidenceSource.OPERATOR_DECLARED,
        observability=ObservabilityState.OBSERVED,
        layer=SecurityLayer.DATA_AND_KEYS,
    )
    prof_norm = normalize_profile_evidence_item(prof_item)

    assert cfg_norm.risk == expected_risk
    assert cfg_norm.severity == expected_severity
    assert prof_norm.risk == expected_risk
    assert prof_norm.severity == expected_severity


def test_bare_rsa_does_not_fabricate_key_size():
    """Bare RSA in crypto catalog must not invent a 2048-bit key size."""
    assert is_known_algorithm("RSA") is True
    profile = get_algorithm_profile("RSA")
    assert profile is not None
    assert profile.get("family") == "RSA"
    assert profile.get("key_size") is None
    assert profile.get("threat_vector") == QuantumThreatVector.SHOR.value
    assert profile.get("shor_vulnerable") is True
    assert classify_risk_domain(algorithm="RSA", default="UNKNOWN") == "QUANTUM"


def test_tls_rsa_certificate_with_missing_key_size_does_not_fabricate_2048():
    """Missing RSA key_size_bits in TLS cert evidence must not fabricate RSA-2048 or 2048 bits."""
    cert_data = {
        "public_key_algorithm": "RSA",
        "key_size_bits": None,
        "curve_name": None,
        "signature_algorithm": "sha256WithRSAEncryption",
        "is_trusted": True,
        "is_expired": False,
        "chain_length": 2,
    }
    tls_data = {
        "negotiated_protocol": "TLSv1.3",
        "negotiated_cipher": "TLS_AES_256_GCM_SHA384",
        "cipher_bits": 256,
    }
    mechs, _ = normalize_cryptographic_mechanisms(cert_data, tls_data)
    cert_mech = next(m for m in mechs if m.component == "certificate_public_key")
    assert cert_mech.key_size is None
    assert cert_mech.value == "RSA"

    findings, _, _, _, _, obs_scope = evaluate_quantum_risk(mechs, tls_data, cert_data)
    cert_fnd = next(f for f in findings if f.role == "Certificate Public Key")
    assert cert_fnd.algorithm == "RSA"
    assert cert_fnd.evidence == "OBSERVED"
    assert cert_fnd.observability == "OBSERVED"
    assert cert_fnd.risk_level == "HIGH"
    assert "2048" not in cert_fnd.value
    assert "2048" not in cert_fnd.title
    assert "2048" not in cert_fnd.security_impact
    assert "2048" not in cert_fnd.reason
    assert not any(
        "algorithm & key size" in item.lower() for item in obs_scope.observed_externally
    ), f"observability_scope claimed key size was observed: {obs_scope.observed_externally}"
    assert any(
        "certificate" in item.lower() and "size" in item.lower()
        for item in obs_scope.not_externally_observable
    ), f"not_externally_observable omitted missing certificate key size: {obs_scope.not_externally_observable}"


@pytest.mark.parametrize("rsa_value", ["RSA-512", "RSA-1024"])
def test_normalize_tls_finding_weak_rsa_escalates_to_critical_with_remediation(
    rsa_value: str,
):
    """Raw TLS findings with classically broken RSA (< 2048 bits) must normalize to CLASSICAL / CRITICAL with remediation."""
    raw_finding = SimpleNamespace(
        id=f"TLS-{rsa_value}",
        title="RSA Certificate Public Key",
        role="Certificate Public Key",
        value=rsa_value,
        source="EXTERNAL_SCAN",
        risk_level="HIGH",
        evidence="OBSERVED",
        quantum_threat=None,
    )
    norm = normalize_tls_finding(raw_finding)
    assert norm.risk == "CLASSICAL"
    assert norm.severity == "CRITICAL"
    assert "maintain classical cryptographic standards" not in norm.recommendation.lower()
    assert any(
        token in norm.recommendation.upper()
        for token in ("ML-DSA", "SLH-DSA", "REPLACE", "REISSUE", "TRANSITION", "UPGRADE")
    )


def test_normalize_tls_finding_rsa_2048_remains_high_quantum():
    """Ordinary RSA-2048 raw TLS finding must remain QUANTUM / HIGH and must not escalate to CRITICAL."""
    raw_finding = SimpleNamespace(
        id="TLS-RSA-2048",
        title="RSA Certificate Public Key",
        role="Certificate Public Key",
        value="RSA-2048",
        source="EXTERNAL_SCAN",
        risk_level="HIGH",
        evidence="OBSERVED",
        quantum_threat=None,
    )
    norm = normalize_tls_finding(raw_finding)
    assert norm.risk == "QUANTUM"
    assert norm.severity == "HIGH"


def test_non_rsa_key_size_entry_not_misclassified_as_rsa():
    """ECDSA key size entry must not be misclassified as RSA-2048; generic size preserves behavior."""
    engine = ConfigRuleEngine(source_file="certs.yaml")

    ecdsa_entry = ParsedEntry(path="certificates.ecdsa_key_size", value=2048, line=10)
    ecdsa_obs = engine.evaluate_entry(ecdsa_entry)
    assert not any(
        o.algorithm and o.algorithm.upper().startswith("RSA") for o in ecdsa_obs
    ), f"Non-RSA entry misclassified as RSA: {ecdsa_obs}"

    generic_entry = ParsedEntry(path="certificates.primary.key_size", value=4096, line=32)
    generic_obs = engine.evaluate_entry(generic_entry)
    assert any(o.algorithm == "RSA-4096" for o in generic_obs)


@pytest.mark.parametrize("identifier", ["PKCS11_SMARTCARD", "PKCS#11"])
def test_pkcs11_identifiers_not_misclassified_as_rsa(identifier: str):
    """PKCS11 token/interface identifiers must never match PKCS1 and classify as Shor RSA."""
    assert parse_dh_parameter(identifier) is None
    profile = get_algorithm_profile(identifier)
    assert profile is None or profile.get("family") != "RSA"
    assert profile is None or profile.get("shor_vulnerable") is not True
    assert classify_risk_domain(algorithm=identifier, default="UNKNOWN") != "QUANTUM"


@pytest.mark.parametrize("unknown_name", ["SUPER-CIPHER-9000", "CUSTOM-ALGO-1024"])
def test_unknown_algorithms_with_or_without_numeric_suffix_remain_unknown(unknown_name: str):
    """Arbitrary unknown algorithms (including numeric suffixes like -1024) must remain UNKNOWN."""
    assert is_known_algorithm(unknown_name) is False
    assert parse_dh_parameter(unknown_name) is None
    assert get_algorithm_profile(unknown_name) is None
    assert classify_risk_domain(algorithm=unknown_name, default="UNKNOWN") == "UNKNOWN"


@pytest.mark.parametrize(
    "name, expected_family, expected_category, expected_threat_vector, expected_shor, expected_domain",
    [
        ("ECDHE-P256", "ECC", "key_exchange", QuantumThreatVector.SNDL.value, True, "QUANTUM"),
        (
            "ECDHE-RSA-AES256-GCM-SHA384",
            "ECC",
            "key_exchange",
            QuantumThreatVector.SNDL.value,
            True,
            "QUANTUM",
        ),
        (
            "X25519MLKEM768",
            "Hybrid ML-KEM",
            "key_exchange",
            QuantumThreatVector.POST_QUANTUM.value,
            False,
            "QUANTUM",
        ),
        ("DSA-2048", "DSA", "public_key", QuantumThreatVector.SHOR.value, True, "QUANTUM"),
        ("SHA256withRSA", "RSA", "public_key", QuantumThreatVector.SHOR.value, True, "QUANTUM"),
        (
            "TLS_RSA_WITH_AES_256_GCM_SHA384",
            "RSA",
            "public_key",
            QuantumThreatVector.SHOR.value,
            True,
            "QUANTUM",
        ),
        ("rsa-sha2-256", "RSA", "public_key", QuantumThreatVector.SHOR.value, True, "QUANTUM"),
        ("rsa-sha2-512", "RSA", "public_key", QuantumThreatVector.SHOR.value, True, "QUANTUM"),
    ],
)
def test_prior_remediation_controls_and_sha_digest_sizes_preserved(
    name: str,
    expected_family: str,
    expected_category: str,
    expected_threat_vector: str,
    expected_shor: bool,
    expected_domain: str,
):
    """A1.1-A1.4 controls must remain intact and SHA-2 digest sizes (-256/-512) must not be treated as RSA key sizes."""
    assert is_known_algorithm(name) is True
    assert parse_dh_parameter(name) is None
    profile = get_algorithm_profile(name)
    assert profile is not None
    assert profile.get("family") == expected_family
    assert profile.get("category") == expected_category
    assert profile.get("key_size") is None
    assert profile.get("threat_vector") == expected_threat_vector
    assert profile.get("shor_vulnerable") is expected_shor
    assert classify_risk_domain(algorithm=name, default="UNKNOWN") == expected_domain
