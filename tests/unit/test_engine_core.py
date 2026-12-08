from __future__ import annotations

import pytest
from uniaudit_connectors.command_guard import CommandRefused, check_command
from uniaudit_connectors.ssh_linux import parse_listening_ports, parse_sshd
from uniaudit_engine.evaluator import evaluate
from uniaudit_engine.library import LibraryError, validate_control_yaml
from uniaudit_engine.network_guard import BlockedTarget, check_host
from uniaudit_engine.result import Status
from uniaudit_engine.scoring import Score, ScoreItem, asset_score, band, weighted_score


# --- garde-fou des commandes ------------------------------------------------
@pytest.mark.parametrize("cmd", [
    "cat /etc/ssh/sshd_config", "getent group sudo wheel", "ss -Htuln",
    "apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep -E '^Inst' | grep -ci security",
    "awk -F: '($2 == \"\") {print $1}' /etc/shadow", "systemctl is-active auditd",
    "stat -c '%a %U %G' /etc/shadow", "ufw status", "nft list ruleset",
])
def test_guard_accepts_read_only(cmd):
    check_command(cmd)


@pytest.mark.parametrize("cmd", [
    "rm -rf /", "cat /etc/passwd > /tmp/x", "echo $(id)", "echo `id`", "sudo cat /etc/shadow",
    "find / -name x -delete", "sed -i s/a/b/ /etc/hosts", "systemctl stop sshd", "apt-get install nmap",
    "apt-get upgrade", "bash -c id", "cat x | sh", "awk 'BEGIN{system(\"id\")}'", "curl http://evil",
    "ufw disable", "nft flush ruleset", "python3 -c 'print(1)'", "cat /etc/hosts; rm -f /tmp/a",
])
def test_guard_refuses_writes_and_exec(cmd):
    with pytest.raises(CommandRefused):
        check_command(cmd)


def test_yaml_cannot_inject_shell():
    with pytest.raises(Exception):
        validate_control_yaml("""
id: SRV-99
version: 1
title: Injection
target: linux
access_level: ssh_readonly
severity: 1
weight: 1
verification: {connector: ssh, check: run_anything, expected: {equals: x}, command: "rm -rf /"}
risk: x
recommendation: x
""")


def test_unknown_operator_is_rejected():
    with pytest.raises(Exception):
        validate_control_yaml("""
id: SRV-98
version: 1
title: Op
target: linux
access_level: ssh_readonly
severity: 1
weight: 1
verification: {connector: ssh, check: firewall_status, expected: {exec: "id"}}
risk: x
recommendation: x
""")


def test_invalid_library_is_rejected(tmp_path):
    from uniaudit_engine.library import load_library
    (tmp_path / "controls").mkdir()
    (tmp_path / "controls" / "SRV-01.yaml").write_text("id: SRV-01\ntitle: incomplet\n", encoding="utf-8")
    with pytest.raises(LibraryError):
        load_library(tmp_path)


# --- évaluateur ------------------------------------------------------------
def test_evaluator_operators():
    assert evaluate("no", {"in": ["no", "prohibit-password"]})[0] == Status.COMPLIANT
    assert evaluate("Yes", {"equals": "no"})[0] == Status.NON_COMPLIANT
    assert evaluate(["22", "443"], {"subset_of": "${p}"}, {"p": [22, 80, 443]})[0] == Status.COMPLIANT
    assert evaluate(["22", "3306"], {"subset_of": "${p}"}, {"p": [22]})[0] == Status.NON_COMPLIANT
    assert evaluate(["x"], {"subset_of": "${absent}"})[0] == Status.NOT_VERIFIABLE
    assert evaluate(3, {"max": 0})[0] == Status.NON_COMPLIANT
    assert evaluate(True, {"equals": True})[0] == Status.COMPLIANT


def test_sshd_first_value_wins_and_match_ignored():
    conf = parse_sshd("PermitRootLogin no\n# PermitRootLogin yes\nPermitRootLogin yes\n"
                      "Match User x\n  PasswordAuthentication yes\n")
    assert conf["permitrootlogin"] == "no" and "passwordauthentication" not in conf


def test_listening_ports_ignore_loopback():
    out = "tcp LISTEN 0 1 127.0.0.1:5432 0.0.0.0:*\ntcp LISTEN 0 1 [::]:22 [::]:*\nudp UNCONN 0 0 0.0.0.0:123 0.0.0.0:*\n"
    assert parse_listening_ports(out) == ["22", "123"]


# --- SSRF ------------------------------------------------------------------
@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "10.0.0.5", "192.168.1.1", "169.254.169.254",
                                  "metadata.google.internal", "[::1]", "0.0.0.0"])
def test_ssrf_blocks_internal(host):
    with pytest.raises(BlockedTarget):
        check_host(host)


def test_ssrf_lab_allowlist_never_allows_metadata():
    assert check_host("10.0.0.5", allowed_cidrs=["10.0.0.0/8"]) == ["10.0.0.5"]
    with pytest.raises(BlockedTarget):
        check_host("169.254.169.254", allowed_cidrs=["0.0.0.0/0"])


# --- scoring (CDC §7.2) ----------------------------------------------------
def test_asset_score_excludes_not_verifiable_and_na():
    s = asset_score([ScoreItem(Status.COMPLIANT, 5), ScoreItem(Status.NON_COMPLIANT, 5),
                     ScoreItem(Status.NOT_VERIFIABLE, 4), ScoreItem(Status.NOT_APPLICABLE, 3),
                     ScoreItem(Status.ERROR, 2)])
    assert s.value == 50.0 and s.verified == 2 and s.applicable == 4 and s.coverage == 0.5


def test_score_unavailable_when_nothing_verifiable():
    s = asset_score([ScoreItem(Status.NOT_VERIFIABLE, 4)])
    assert s.value is None and band(s.value) == "unavailable"


def test_service_cap_70_when_critical_open():
    parts = [(Score(95, 10, 10, 1.0), 5), (Score(85, 10, 10, 1.0), 1)]
    assert weighted_score(parts).value == pytest.approx(93.3)
    capped = weighted_score(parts, critical_open=True)
    assert capped.value == 70 and capped.capped


def test_bands():
    assert band(85) == "green" and band(84.9) == "orange" and band(60) == "orange" and band(59.9) == "red"
    assert band(80, {"green": 75}) == "green"
