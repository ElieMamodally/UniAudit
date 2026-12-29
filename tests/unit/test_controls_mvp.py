"""Recette CDC §14 : pour chacun des 34 contrôles MVP, un cas conforme et un cas non
conforme automatisés. Les cibles sont simulées ; les commandes passent le garde-fou."""
from __future__ import annotations

import pytest
from fakes import ROOT_SSH, days_ago, install_fake_site, install_fake_ssh, install_fake_tls
from uniaudit_engine.connector import ExecutionOptions, Target
from uniaudit_engine.result import Status
from uniaudit_engine.runner import run_target

OPTS = ExecutionOptions(request_delay_s=0)

SSHD_GOOD = "PermitRootLogin no\nPasswordAuthentication no\nPubkeyAuthentication yes\n"
SSHD_BAD = "PermitRootLogin yes\nPasswordAuthentication yes\n"
PASSWD = "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nsvc:x:998:998::/:/usr/sbin/nologin\n"
LASTLOG_HDR = "Username         Port     From             Latest\n"
SS_GOOD = ("tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:*\n"
           "tcp LISTEN 0 80 127.0.0.1:3306 0.0.0.0:*\n")
SS_BAD = SS_GOOD + "tcp LISTEN 0 80 0.0.0.0:3306 0.0.0.0:*\ntcp LISTEN 0 80 [::]:5432 [::]:*\n"
APT_SECURITY = ("Inst libssl3 [3.0.15-1] (3.0.17-1 Debian-Security:12/stable-security [amd64])\n"
                "Inst tzdata [2025a] (2025b Debian:12.11/stable [all])\nConf libssl3\n")

LINUX_CASES = {
    # id: (réponses conformes, réponses non conformes)
    "SRV-01": ([(r"sshd_config", SSHD_GOOD)], [(r"sshd_config", SSHD_BAD)]),
    "SRV-02": ([(r"sshd_config", SSHD_GOOD)], [(r"sshd_config", SSHD_BAD)]),
    "SRV-03": ([(r"/etc/shadow", "")], [(r"/etc/shadow", "guest\n")]),
    "SRV-04": ([(r"pwquality", "minlen = 14\n")], [(r"pwquality", "PASS_MIN_LEN 8\n")]),
    "SRV-05": ([(r"getent passwd", PASSWD), (r"lastlog", LASTLOG_HDR)],
               [(r"getent passwd", PASSWD), (r"lastlog", LASTLOG_HDR + "alice  **Never logged in**\n")]),
    "SRV-06": ([(r"getent group", "sudo:x:27:alice\n")], [(r"getent group", "sudo:x:27:alice,bob\n")]),
    "SRV-07": ([(r"command -v", "/usr/bin/apt-get"), (r"apt-get -s", "0 upgraded, 0 newly installed.\n"),
                (r"stat -c %Y /var/lib/apt/lists", "4\n" + days_ago(1))],
               [(r"command -v", "/usr/bin/apt-get"), (r"apt-get -s", APT_SECURITY)]),
    "SRV-08": ([(r"stat -c %Y /var/log/apt", days_ago(3))], [(r"stat -c %Y /var/log/apt", days_ago(60))]),
    "SRV-09": ([(r"ufw firewalld", "active\ninactive\ninactive\n")],
               [(r"ufw firewalld", "inactive\ninactive\ninactive\n0\n")]),
    "SRV-10": ([(r"ss -Htuln", SS_GOOD)], [(r"ss -Htuln", SS_BAD)]),
    "SRV-11": ([(r"systemctl is-active telnet", "inactive\n" * 11)],
               [(r"systemctl is-active telnet", "inactive\n" * 4 + "active\n" + "inactive\n" * 6)]),
    "SRV-12": ([(r"is-active rsyslog", "active\ninactive\nactive\n")],
               [(r"is-active rsyslog", "inactive\ninactive\ninactive\n")]),
    "SRV-13": ([(r"is-active auditd", "active\n")], [(r"is-active auditd", "inactive\n")]),
    "SRV-14": ([(r"logrotate", "conf\n12\n/etc/cron.daily/logrotate\n")], [(r"logrotate", "0\n")]),
    "SRV-15": ([(r"stat -c '%a %U %G'", "640 root shadow")], [(r"stat -c '%a %U %G'", "644 root root")]),
    "SRV-16": ([(r"stat -c %Y '?/var/backups", days_ago(1))], [(r"stat -c %Y '?/var/backups", days_ago(20))]),
    "SRV-17": ([(r"is-active chrony", "inactive\ninactive\nactive\ninactive\ninactive\n")],
               [(r"is-active chrony", "inactive\n" * 5)]),
    "SRV-18": ([(r"is-active fail2ban", "active\ninactive\ninactive\n")],
               [(r"is-active fail2ban", "inactive\ninactive\ninactive\n")]),
}
LINUX_PARAMS = {"allowed_sudoers": ["alice"], "backup_marker_path": "/var/backups/last_ok"}


@pytest.mark.parametrize("control_id", sorted(LINUX_CASES))
@pytest.mark.parametrize("compliant", [True, False], ids=["conforme", "non_conforme"])
def test_linux_control(monkeypatch, library, control_id, compliant):
    good, bad = LINUX_CASES[control_id]
    install_fake_ssh(monkeypatch, good if compliant else bad)
    target = Target("linux", "srv.test", access=ROOT_SSH, params=LINUX_PARAMS)
    [result] = run_target(target, [library.controls[control_id]], library, "pme", options=OPTS)
    expected = Status.COMPLIANT if compliant else Status.NON_COMPLIANT
    assert result.status == expected, (result.message, result.observed_value)
    assert len(result.evidence_sha256) == 64


WEB_HTTP = [f"WEB-{i:02d}" for i in (1, 2, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)]
WEB_TLS = ["WEB-03", "WEB-04", "WEB-05", "WEB-06"]


@pytest.mark.parametrize("control_id", WEB_HTTP + WEB_TLS)
@pytest.mark.parametrize("compliant", [True, False], ids=["conforme", "non_conforme"])
def test_web_control(monkeypatch, library, control_id, compliant):
    install_fake_site(monkeypatch, compliant)
    install_fake_tls(monkeypatch, compliant)
    target = Target("web", "https://site.test", params={"login_url": "/login"})
    [result] = run_target(target, [library.controls[control_id]], library, "ecommerce", options=OPTS)
    expected = Status.COMPLIANT if compliant else Status.NON_COMPLIANT
    assert result.status == expected, (result.message, result.observed_value, result.evidence)


def test_all_34_mvp_controls_are_covered(library):
    mvp = {c.id for c in library.controls.values() if c.mvp}
    assert len(mvp) == 34
    assert mvp == set(LINUX_CASES) | set(WEB_HTTP) | set(WEB_TLS)


def test_missing_access_is_not_verifiable(library):
    target = Target("linux", "srv.test")  # aucun accès SSH fourni
    results = run_target(target, library.profile_controls("pme"), library, "pme", options=OPTS)
    assert results and all(r.status == Status.NOT_VERIFIABLE for r in results)


def test_missing_parameter_is_not_verifiable(monkeypatch, library):
    install_fake_ssh(monkeypatch, [(r"getent group", "sudo:x:27:alice\n")])
    target = Target("linux", "srv.test", access=ROOT_SSH)  # allowed_sudoers non déclaré
    [r] = run_target(target, [library.controls["SRV-06"]], library, options=OPTS)
    assert r.status == Status.NOT_VERIFIABLE


def test_connector_failure_does_not_stop_other_controls(monkeypatch, library):
    from uniaudit_connectors.ssh_linux import SSHConnector

    def boom(self):
        raise ConnectionRefusedError("port 22 fermé")

    monkeypatch.setattr(SSHConnector, "connect", boom)
    target = Target("linux", "srv.test", access=ROOT_SSH)
    results = run_target(target, library.profile_controls("pme"), library, "pme", options=OPTS)
    assert all(r.status in (Status.ERROR, Status.NOT_VERIFIABLE) for r in results)
    assert sum(r.status == Status.ERROR for r in results) >= 15


def test_no_cms_is_not_applicable(monkeypatch, library):
    install_fake_site(monkeypatch, True)
    monkeypatch.setattr("fakes.GOOD_HTML", "<html><body>Site statique</body></html>")
    target = Target("web", "https://site.test")
    [r] = run_target(target, [library.controls["WEB-11"]], library, options=OPTS)
    assert r.status == Status.NOT_APPLICABLE


# --- Faux « conforme » relevés lors du premier audit réel du laboratoire ---------------
def _linux(monkeypatch, library, control_id, responses, code=0):
    from uniaudit_connectors.ssh_linux import SSHConnector

    history = install_fake_ssh(monkeypatch, responses)
    if code:
        fake_run = SSHConnector.run
        monkeypatch.setattr(SSHConnector, "run", lambda self, c: (code if "-s" in c.split() else 0, *fake_run(self, c)[1:]))
    target = Target("linux", "srv.test", access=ROOT_SSH, params=LINUX_PARAMS)
    [r] = run_target(target, [library.controls[control_id]], library, "pme", options=OPTS)
    return r, history


@pytest.mark.parametrize(("index", "code"), [("0\n" + days_ago(0), 0), ("", 0), ("4\n" + days_ago(40), 0),
                                             ("4\n" + days_ago(0), 100)],
                         ids=["index_absent", "index_illisible", "index_ancien", "commande_en_echec"])
def test_no_update_found_is_not_proof_of_up_to_date(monkeypatch, library, index, code):
    r, _ = _linux(monkeypatch, library, "SRV-07", [(r"command -v", "/usr/bin/apt-get"), (r"apt-get -s", ""),
                                                   (r"stat -c %Y /var/lib/apt/lists", index)], code)
    assert r.status == Status.NOT_VERIFIABLE, r.message


@pytest.mark.parametrize(("procs", "expected"), [("sshd\nps\n", Status.NON_COMPLIANT),
                                                 ("sshd\nfail2ban-server\n", Status.COMPLIANT)])
def test_detection_is_not_matched_by_its_own_command(monkeypatch, library, procs, expected):
    r, history = _linux(monkeypatch, library, "AUTH-10", [(r"ps -eo comm", procs)])
    assert r.status == expected
    assert not any("pgrep -f" in c for c in history)


def test_audit_account_is_not_reported_inactive(monkeypatch, library):
    users = "audit:x:1000:1000::/home/audit:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n"
    r, _ = _linux(monkeypatch, library, "SRV-05", [
        (r"getent passwd", users), (r"lastlog", LASTLOG_HDR + "audit  **Never logged in**\nbob  **Never logged in**\n")])
    assert r.observed_value == ["bob"]
