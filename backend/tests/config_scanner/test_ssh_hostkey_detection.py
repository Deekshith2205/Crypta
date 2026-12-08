"""Regression tests for proposed Task A1.4: SSH HostKey Detection in Config Scanner.

Verifies detection and role classification of JSON/list-based SSH host keys,
OpenSSH HostKeyAlgorithms directives, OpenSSH cert/security-key variants,
HostKey key-file directives, PQC host keys, secret redaction boundaries,
and separation from SSH key-exchange algorithms.
"""

from pathlib import Path

import pytest

from app.scanners.config_scanner.models import CryptoAgility, CryptoRole, EvidenceStatus
from app.scanners.config_scanner.parsers import ParsedEntry
from app.scanners.config_scanner.rules import ConfigRuleEngine
from app.scanners.config_scanner.scanner import BankingConfigScanner
from app.services.finding_normalizer import normalize_config_finding


SAMPLE_DIR = Path(__file__).resolve().parent.parent.parent / "sample_data" / "banking"
ADMIN_BASTION_JSON = SAMPLE_DIR / "admin_vpn" / "admin_bastion.json"

JSON_SSH_HOST_KEY_ALGOS = [
    "ecdsa-sha2-nistp384",
    "rsa-sha2-512",
]

OPENSSH_HOST_KEY_ALGORITHMS = [
    "ssh-rsa",
    "rsa-sha2-256",
    "rsa-sha2-512",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-ed25519",
    "ssh-ed448",
    "ssh-dss",
]

OPENSSH_CERT_AND_SK_VARIANTS = [
    "ssh-ed25519-cert-v01@openssh.com",
    "rsa-sha2-512-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "sk-ssh-ed25519@openssh.com",
]

HOSTKEY_FILE_PATHS = [
    "/etc/ssh/ssh_host_ed25519_key",
    "/etc/ssh/ssh_host_rsa_key",
]


@pytest.mark.parametrize("algo", JSON_SSH_HOST_KEY_ALGOS)
def test_json_list_ssh_host_keys_detected_with_quantum_risk(algo: str):
    """JSON/list-based SSH host keys must emit DIGITAL_SIGNATURE and normalize to QUANTUM risk."""
    engine = ConfigRuleEngine(source_file="admin_bastion.json")
    entry = ParsedEntry(
        path="bastion.ssh_crypto.host_key_algorithms",
        value=list(JSON_SSH_HOST_KEY_ALGOS),
        line=8,
        is_list=True,
    )
    obs = engine.evaluate_entry(entry)

    sig_obs = [
        o for o in obs
        if o.role == CryptoRole.DIGITAL_SIGNATURE
        and (o.algorithm or "").lower() == algo.lower()
    ]
    assert len(sig_obs) == 1, f"Expected 1 DIGITAL_SIGNATURE observation for {algo!r}, got {obs!r}"
    assert sig_obs[0].secret_redacted is False
    assert "[REDACTED" not in str(sig_obs[0].value)

    norm = normalize_config_finding(sig_obs[0])
    assert norm.risk == "QUANTUM"
    assert not any(o.role == CryptoRole.KEY_EXCHANGE for o in obs)


def test_admin_bastion_sample_extracts_ssh_host_keys():
    """Scanning admin_bastion.json must detect configured SSH host_key_algorithms without duplicates."""
    scanner = BankingConfigScanner(root_dir=SAMPLE_DIR)
    obs = scanner.scan_file(ADMIN_BASTION_JSON, relative_to=SAMPLE_DIR)

    sig_obs = [o for o in obs if o.role == CryptoRole.DIGITAL_SIGNATURE]
    assert len(sig_obs) == 2, f"Expected 2 DIGITAL_SIGNATURE observations, got {sig_obs!r}"
    assert {(o.algorithm or "").lower() for o in sig_obs} == {
        "ecdsa-sha2-nistp384",
        "rsa-sha2-512",
    }
    assert all(o.line == 8 for o in sig_obs)
    assert all(o.crypto_agility == CryptoAgility.CONFIGURABLE for o in sig_obs)
    assert all(o.secret_redacted is False for o in sig_obs)


@pytest.mark.parametrize("algo", OPENSSH_HOST_KEY_ALGORITHMS)
def test_openssh_hostkey_algorithms_directive(algo: str):
    """OpenSSH HostKeyAlgorithms directive must classify all host keys as DIGITAL_SIGNATURE without false KEY_EXCHANGE."""
    engine = ConfigRuleEngine(source_file="sshd_config.conf")
    entry = ParsedEntry(
        path="HostKeyAlgorithms",
        value=algo,
        line=10,
    )
    obs = engine.evaluate_entry(entry)

    sig_obs = [
        o for o in obs
        if o.role == CryptoRole.DIGITAL_SIGNATURE
        and (o.algorithm or "").lower() == algo.lower()
    ]
    assert len(sig_obs) == 1, f"Expected DIGITAL_SIGNATURE for HostKeyAlgorithms={algo!r}, got {obs!r}"
    assert not any(o.role == CryptoRole.KEY_EXCHANGE for o in obs), (
        f"Unexpected KEY_EXCHANGE observation for HostKeyAlgorithms={algo!r}: {obs!r}"
    )


def test_openssh_hostkey_algorithms_comma_separated_list():
    """Comma-separated OpenSSH HostKeyAlgorithms line must extract all 9 algorithms without KEY_EXCHANGE false positives."""
    engine = ConfigRuleEngine(source_file="sshd_config.conf")
    entry = ParsedEntry(
        path="HostKeyAlgorithms",
        value=",".join(OPENSSH_HOST_KEY_ALGORITHMS),
        line=12,
    )
    obs = engine.evaluate_entry(entry)

    detected_sigs = {
        (o.algorithm or "").lower()
        for o in obs
        if o.role == CryptoRole.DIGITAL_SIGNATURE and o.algorithm
    }
    for expected in OPENSSH_HOST_KEY_ALGORITHMS:
        assert expected.lower() in detected_sigs, (
            f"Missing {expected!r} in HostKeyAlgorithms observations: {detected_sigs!r}"
        )
    assert not any(o.role == CryptoRole.KEY_EXCHANGE for o in obs)


@pytest.mark.parametrize("variant", OPENSSH_CERT_AND_SK_VARIANTS)
def test_openssh_cert_and_sk_host_key_variants(variant: str):
    """OpenSSH certificate and security-key host-key variants must classify as DIGITAL_SIGNATURE with QUANTUM risk."""
    engine = ConfigRuleEngine(source_file="sshd_config.conf")
    entry = ParsedEntry(
        path="HostKeyAlgorithms",
        value=variant,
        line=15,
    )
    obs = engine.evaluate_entry(entry)

    sig_obs = [
        o for o in obs
        if o.role == CryptoRole.DIGITAL_SIGNATURE
        and (o.algorithm or "").lower() == variant.lower()
    ]
    assert len(sig_obs) == 1, f"Expected DIGITAL_SIGNATURE for {variant!r}, got {obs!r}"
    assert not any(o.role == CryptoRole.KEY_EXCHANGE for o in obs)

    norm = normalize_config_finding(sig_obs[0])
    assert norm.risk == "QUANTUM"


@pytest.mark.parametrize("hostkey_path", HOSTKEY_FILE_PATHS)
def test_openssh_hostkey_file_directive_preserves_path_without_inventing_algo(hostkey_path: str):
    """OpenSSH HostKey file directive must emit a non-redacted path observation without fabricating algorithm or key size."""
    engine = ConfigRuleEngine(source_file="sshd_config.conf")
    entry = ParsedEntry(
        path="HostKey",
        value=hostkey_path,
        line=20,
    )
    obs = engine.evaluate_entry(entry)

    assert len(obs) >= 1, f"Expected path-level observation for HostKey {hostkey_path!r}, got none"
    assert any(str(o.value) == hostkey_path for o in obs)
    assert all(o.algorithm is None for o in obs), f"Must not invent algorithm from HostKey path: {obs!r}"
    assert all(o.metadata.get("key_size") is None for o in obs), (
        f"Must not invent key size from HostKey path: {obs!r}"
    )
    assert all(o.secret_redacted is False for o in obs)
    assert all(o.evidence_status == EvidenceStatus.OBSERVED for o in obs)
    assert all(o.crypto_agility == CryptoAgility.NOT_OBSERVABLE for o in obs)
    assert all(
        o.role in (CryptoRole.KEY_STORAGE, CryptoRole.CERTIFICATE_AUTHENTICATION)
        for o in obs
    )
    assert not any(o.role == CryptoRole.KEY_EXCHANGE for o in obs)
    assert all(normalize_config_finding(o).risk != "QUANTUM" for o in obs)


def test_pqc_host_key_single_digital_signature_without_duplication():
    """ML-DSA-65 in SSH host_key_algorithms must emit exactly one DIGITAL_SIGNATURE observation."""
    engine = ConfigRuleEngine(source_file="ssh_pqc.yaml")
    entry = ParsedEntry(
        path="ssh.host_key_algorithms",
        value="ML-DSA-65",
        line=25,
    )
    obs = engine.evaluate_entry(entry)

    sig_obs = [o for o in obs if o.role == CryptoRole.DIGITAL_SIGNATURE]
    assert len(sig_obs) == 1, f"Expected exactly 1 DIGITAL_SIGNATURE observation, got {sig_obs!r}"
    assert (sig_obs[0].algorithm or "").upper() == "ML-DSA-65"
    assert sig_obs[0].secret_redacted is False


@pytest.mark.parametrize(
    "pem_blob",
    [
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0test\n-----END RSA PRIVATE KEY-----",
    ],
)
def test_private_key_content_in_host_key_remains_redacted(pem_blob: str):
    """Inline PEM / OpenSSH private key material must always be redacted."""
    engine = ConfigRuleEngine(source_file="ssh_leak.yaml")
    entry = ParsedEntry(
        path="ssh.host_key",
        value=pem_blob,
        line=30,
    )
    obs = engine.evaluate_entry(entry)

    assert len(obs) == 1
    assert obs[0].secret_redacted is True
    assert obs[0].value == "[REDACTED_PRIVATE_KEY]"


def test_ssh_kex_algorithms_remain_key_exchange_not_host_keys():
    """SSH KEX algorithms must remain KEY_EXCHANGE observations, never host-key DIGITAL_SIGNATURE."""
    engine = ConfigRuleEngine(source_file="admin_bastion.json")
    entry = ParsedEntry(
        path="bastion.ssh_crypto.kex_algorithms",
        value=["curve25519-sha256", "ecdh-sha2-nistp384"],
        line=6,
        is_list=True,
    )
    obs = engine.evaluate_entry(entry)

    kex_obs = [o for o in obs if o.role == CryptoRole.KEY_EXCHANGE]
    sig_obs = [o for o in obs if o.role == CryptoRole.DIGITAL_SIGNATURE]
    assert len(kex_obs) >= 2
    assert len(sig_obs) == 0
