from __future__ import annotations

from pathlib import Path

from tailguard.common.schemas import NormalizedEvent
from tailguard.detection.decoders import decode_auditd_hex
from tailguard.detection.engine import RuleEngine

RULES_DIR = Path(__file__).resolve().parent.parent / "configs" / "rules"


def test_decode_auditd_hex() -> None:
    hex_cmd = "63686D6F64002B73002F62696E2F62617368"
    assert decode_auditd_hex(hex_cmd) == "chmod +s /bin/bash"
    assert decode_auditd_hex("plain-text") == "plain-text"


def test_linux_privilege_escalation_rules() -> None:
    engine = RuleEngine.from_directory(RULES_DIR)
    assert len(engine.rules) >= 14

    ev_suid = NormalizedEvent(
        host="nuc",
        os_type="linux",
        source="auditd",
        event_type="privilege_escalation",
        raw_log='type=SYSCALL syscall=268 euid=0 proctitle=63686D6F64002B73002F62696E2F62617368',
        fields={"user": "dev01", "exe": "/usr/bin/chmod"},
    )
    assert "LNX-PRIV-001" in {m.rule.id for m in engine.evaluate(ev_suid)}

    ev_sudoers = NormalizedEvent(
        host="nuc",
        os_type="linux",
        source="file_integrity",
        event_type="file_integrity",
        raw_log="File modified: /etc/sudoers (sha256 aaa -> bbb)",
        fields={"target_file": "/etc/sudoers"},
    )
    assert "LNX-PRIV-002" in {m.rule.id for m in engine.evaluate(ev_sudoers)}

    ev_group = NormalizedEvent(
        host="nuc",
        os_type="linux",
        source="auth_log",
        event_type="privilege_escalation",
        raw_log="usermod -aG sudo tempuser",
        fields={"target_user": "tempuser"},
    )
    assert "LNX-PRIV-004" in {m.rule.id for m in engine.evaluate(ev_group)}

    for attempt in range(1, 4):
        ev_sudo_fail = NormalizedEvent(
            host="nuc",
            os_type="linux",
            source="auth_log",
            event_type="sudo_auth_failure",
            raw_log="sudo: pam_unix(sudo:auth): authentication failure; user=guestdev",
            fields={"user": "guestdev"},
        )
        matched = {m.rule.id for m in engine.evaluate(ev_sudo_fail)}
        assert ("LNX-PRIV-003" in matched) is (attempt >= 3)


def test_windows_privilege_and_sensitive_port_rules() -> None:
    engine = RuleEngine.from_directory(RULES_DIR)

    ev_win_admin = NormalizedEvent(
        host="main-gpu-pc",
        os_type="windows",
        source="win_eventlog",
        event_type="win_priv_change",
        raw_log="EventID=4732 MemberName=temp_support TargetUserName=Administrators",
        fields={"event_id": 4732, "target_user": "temp_support"},
    )
    assert "WIN-PRIV-001" in {m.rule.id for m in engine.evaluate(ev_win_admin)}

    ev_redis = NormalizedEvent(
        host="nuc",
        os_type="linux",
        source="port_watcher",
        event_type="port_listen_new",
        raw_log="tcp LISTEN 0 511 0.0.0.0:6379 0.0.0.0:* redis-server",
        fields={"bind_addr": "0.0.0.0", "dst_port": 6379, "exe": "redis-server"},
    )
    ids = {m.rule.id for m in engine.evaluate(ev_redis)}
    assert "PORT-EXP-002" in ids
    assert "PORT-EXP-003" not in ids

    ev_low = NormalizedEvent(
        host="nuc",
        os_type="linux",
        source="port_watcher",
        event_type="port_listen_new",
        raw_log="tcp LISTEN 0 5 127.0.0.1:9999 0.0.0.0:* python3",
        fields={"bind_addr": "127.0.0.1", "dst_port": 9999, "exe": "python3"},
    )
    assert "PORT-EXP-004" in {m.rule.id for m in engine.evaluate(ev_low)}


def test_network_exitnode_canary_scan_and_bruteforce_rules() -> None:
    engine = RuleEngine.from_directory(RULES_DIR)

    ev_canary = NormalizedEvent(
        host="nuc",
        os_type="network",
        source="canary_trap",
        event_type="canary_connection",
        raw_log="CANARY_HIT dst_port=2323 src_ip=192.168.1.77",
        fields={"src_ip": "192.168.1.77", "dst_port": 2323},
    )
    assert "NET-CANARY-001" in {m.rule.id for m in engine.evaluate(ev_canary)}

    ev_exit = NormalizedEvent(
        host="laptop-peer -> nuc-exit-node",
        os_type="network",
        source="exitnode_flow",
        event_type="conntrack_egress",
        raw_log="ipv4 2 tcp src=100.64.0.35 dst=185.220.101.42 dport=4444",
        fields={"src_ip": "100.64.0.35", "dst_ip": "185.220.101.42", "dst_port": 4444},
    )
    assert "NET-EXIT-001" in {m.rule.id for m in engine.evaluate(ev_exit)}

    ev_exit_admin = NormalizedEvent(
        host="laptop-peer -> nuc-exit-node",
        os_type="network",
        source="exitnode_flow",
        event_type="conntrack_egress",
        raw_log="tcp 6 ESTABLISHED src=100.64.0.35 dst=198.51.100.5 dport=22",
        fields={"src_ip": "100.64.0.35", "dst_ip": "198.51.100.5", "dst_port": 22},
    )
    assert "NET-EXIT-002" in {m.rule.id for m in engine.evaluate(ev_exit_admin)}

    ev_exit_web = NormalizedEvent(
        host="laptop-peer -> nuc-exit-node",
        os_type="network",
        source="exitnode_flow",
        event_type="conntrack_egress",
        raw_log="tcp 6 ESTABLISHED src=100.64.0.35 dst=142.250.204.14 dport=443",
        fields={"src_ip": "100.64.0.35", "dst_ip": "142.250.204.14", "dst_port": 443},
    )
    assert "NET-EXIT-003" in {m.rule.id for m in engine.evaluate(ev_exit_web)}

    for idx, port in enumerate([21, 22, 80, 443, 8080, 8443], start=1):
        ev_scan = NormalizedEvent(
            host="laptop-peer -> nuc-exit-node",
            os_type="network",
            source="exitnode_flow",
            event_type="conntrack_egress",
            raw_log=f"probe port {port}",
            fields={"src_ip": "100.64.0.40", "dst_ip": "198.51.100.10", "dst_port": port},
        )
        matched = {m.rule.id for m in engine.evaluate(ev_scan)}
        assert ("NET-SCAN-001" in matched) is (idx >= 6)
