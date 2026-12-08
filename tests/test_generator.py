import ipaddress
import json
import re

from authlog_sentinel.generator import HUMAN_USERS, SCANNER_NAMES, SERVICE_ACCOUNTS, generate

ALLOWED_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "100.64.0.0/10", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
IP_RX = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def test_same_seed_same_output(tmp_path):
    a, _ = generate(tmp_path / "a", seed=7, days=10)
    b, _ = generate(tmp_path / "b", seed=7, days=10)
    c, _ = generate(tmp_path / "c", seed=8, days=10)
    assert a.read_text() == b.read_text()
    assert a.read_text() != c.read_text()


def test_labels_describe_injected_attacks(tmp_path):
    _, labels = generate(tmp_path, seed=42)
    data = json.loads(labels.read_text())
    attacks = data["attacks"]
    assert len(attacks) == 19
    assert {a["type"] for a in attacks} == {
        "brute_force", "password_spray", "brute_force_success", "slow_brute_force",
        "valid_account_offhours", "distributed_spray", "root_login"}
    for a in attacks:
        assert a["start"] <= a["end"]
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", a["technique"])


def test_only_reserved_or_private_ips(tmp_path):
    """Privacy guard: no real-world public IP can appear in generated data."""
    log, _ = generate(tmp_path, seed=42)
    ips = set(IP_RX.findall(log.read_text()))
    assert ips
    for ip in ips:
        addr = ipaddress.ip_address(ip)
        assert any(addr in n for n in ALLOWED_NETS), ip


def test_only_fictional_usernames(tmp_path):
    log, _ = generate(tmp_path, seed=42)
    allowed = set(HUMAN_USERS) | set(SCANNER_NAMES) | set(SERVICE_ACCOUNTS) | {"root", "admin", "ubuntu"}
    users = set(re.findall(r"for (?:invalid user )?(\w+) from", log.read_text()))
    assert users <= allowed


def test_no_email_addresses_in_output(tmp_path):
    log, labels = generate(tmp_path, seed=42)
    assert "@" not in log.read_text() and "@" not in labels.read_text()
