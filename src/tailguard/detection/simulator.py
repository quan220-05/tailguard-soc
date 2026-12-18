from __future__ import annotations

from tailguard.common.schemas import NormalizedEvent, utc_now_iso
from tailguard.detection.decoders import decode_auditd_hex


def build_demo_events() -> list[NormalizedEvent]:
    """Return 6 realistic, non-destructive multi-OS SOC attack scenarios."""
    ts = utc_now_iso()
    hex_cmd = "63686D6F64002B73002F62696E2F62617368"
    return [
        # 1. Linux Auditd SUID Privilege Escalation (HIGH)
        NormalizedEvent(
            timestamp=ts,
            host="nuc-exit-node",
            os_type="linux",
            source="auditd",
            event_type="privilege_escalation",
            raw_log=(
                f'type=SYSCALL msg=audit(1766109245.102:884): arch=c000003e syscall=268 '
                f'success=yes exit=0 uid=1001 euid=0 comm="chmod" exe="/usr/bin/chmod" '
                f'type=PROCTITLE proctitle={hex_cmd}'
            ),
            fields={
                "user": "dev01",
                "uid": 1001,
                "euid": 0,
                "exe": "/usr/bin/chmod",
                "decoded_cmdline": decode_auditd_hex(hex_cmd),
            },
        ),
        # 2. Sensitive Redis Port Exposed on 0.0.0.0:6379 (HIGH)
        NormalizedEvent(
            timestamp=ts,
            host="nuc-exit-node",
            os_type="linux",
            source="port_watcher",
            event_type="port_listen_new",
            raw_log='tcp LISTEN 0 511 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=2144,fd=6))',
            fields={
                "proto": "tcp",
                "bind_addr": "0.0.0.0",
                "dst_port": 6379,
                "exe": "redis-server",
            },
        ),
        # 3. Canary Decoy Port Hit (HIGH)
        NormalizedEvent(
            timestamp=ts,
            host="nuc-exit-node",
            os_type="network",
            source="canary_trap",
            event_type="canary_connection",
            raw_log="CANARY_HIT dst_port=2323 src_ip=192.168.1.77 probe='admin\\r\\n'",
            fields={
                "src_ip": "192.168.1.77",
                "dst_port": 2323,
                "probe": "admin",
            },
        ),
        # 4. Tailscale Exit Node Suspicious Reverse-Shell Egress (HIGH)
        NormalizedEvent(
            timestamp=ts,
            host="laptop-peer -> nuc-exit-node",
            os_type="network",
            source="exitnode_flow",
            event_type="conntrack_egress",
            raw_log=(
                "ipv4 2 tcp 6 431999 ESTABLISHED src=100.64.0.35 dst=185.220.101.42 "
                "sport=54210 dport=4444 packets=18 bytes=2940"
            ),
            fields={
                "src_ip": "100.64.0.35",
                "dst_ip": "185.220.101.42",
                "dst_port": 4444,
                "proto": "tcp",
                "peer_host": "laptop-peer",
                "exit_node": "nuc-exit-node",
            },
        ),
        # 5. Repeated Failed sudo Attempts (3 events -> MEDIUM threshold)
        *[
            NormalizedEvent(
                timestamp=ts,
                host="nuc-exit-node",
                os_type="linux",
                source="auth_log",
                event_type="sudo_auth_failure",
                raw_log=(
                    f"Dec 19 02:15:0{i} nuc-exit-node sudo: pam_unix(sudo:auth): "
                    f"authentication failure; logname=guestdev uid=1002 euid=0 tty=/dev/pts/1 user=guestdev"
                ),
                fields={"user": "guestdev", "attempt": i},
            )
            for i in range(1, 4)
        ],
        # 6. Windows Local Administrators Group Addition (HIGH)
        NormalizedEvent(
            timestamp=ts,
            host="main-gpu-pc",
            os_type="windows",
            source="win_eventlog",
            event_type="win_priv_change",
            raw_log=(
                "WinEvent Channel=Security EventID=4732 RecordID=90412 "
                "SubjectUserName=Administrator TargetUserName=Administrators "
                "MemberName=CN=temp_support,CN=Users,DC=WORKGROUP"
            ),
            fields={
                "event_id": 4732,
                "target_user": "temp_support",
                "group": "Administrators",
            },
        ),
    ]
