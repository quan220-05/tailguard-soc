from __future__ import annotations

from tailguard.agents.linux.log_parsers import parse_auditd_line, parse_auth_log_line
from tailguard.agents.linux.network_monitors import parse_conntrack_line, parse_ss_listeners
from tailguard.agents.windows.eventlog import parse_wevtutil_xml_events
from tailguard.agents.windows.ports import parse_windows_netstat


def test_linux_log_and_network_parsers() -> None:
    auth_ev = parse_auth_log_line(
        "nuc", "Dec 19 02:15:01 nuc sudo: pam_unix(sudo:auth): authentication failure; user=guestdev"
    )
    assert auth_ev is not None
    assert auth_ev["event_type"] == "sudo_auth_failure"
    assert auth_ev["fields"]["user"] == "guestdev"

    audit_ev = parse_auditd_line(
        "nuc",
        'type=SYSCALL uid=1001 euid=0 comm="chmod" exe="/usr/bin/chmod" proctitle=63686D6F64002B73002F62696E2F62617368',
    )
    assert audit_ev is not None
    assert audit_ev["fields"]["decoded_cmdline"] == "chmod +s /bin/bash"

    ss_out = 'tcp LISTEN 0 511 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=2144,fd=6))'
    listeners = parse_ss_listeners(ss_out)
    assert len(listeners) == 1
    assert listeners[0]["bind_addr"] == "0.0.0.0"
    assert listeners[0]["dst_port"] == 6379
    assert listeners[0]["exe"] == "redis-server"

    ct = parse_conntrack_line(
        "tcp      6 431999 ESTABLISHED src=100.64.0.35 dst=185.220.101.42 sport=54210 dport=4444"
    )
    assert ct is not None
    assert ct["proto"] == "tcp"
    assert ct["src_ip"] == "100.64.0.35"
    assert ct["dst_port"] == 4444
    # Exclude NUC's own Tailscale IP
    assert (
        parse_conntrack_line(
            "tcp      6 431999 ESTABLISHED src=100.64.0.10 dst=1.1.1.1 sport=51000 dport=443",
            exclude_src_ips={"100.64.0.10"},
        )
        is None
    )
    # Private LAN traffic should be ignored by Exit-Node WAN egress monitor
    assert parse_conntrack_line("ipv4 2 tcp src=100.64.0.35 dst=192.168.1.1 sport=54210 dport=80") is None


def test_windows_netstat_and_wevtutil_parsers() -> None:
    netstat_out = "  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       1234\n"
    parsed = parse_windows_netstat(netstat_out, {1234: "svchost.exe"})
    assert len(parsed) == 1
    assert parsed[0]["dst_port"] == 3389
    assert parsed[0]["exe"] == "svchost.exe"

    xml_sample = """
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><EventID>4732</EventID><EventRecordID>90412</EventRecordID></System>
      <EventData>
        <Data Name="TargetUserName">Administrators</Data>
        <Data Name="MemberName">temp_support</Data>
      </EventData>
    </Event>
    """
    events, max_rec = parse_wevtutil_xml_events(xml_sample, "main-gpu-pc", "Security")
    assert max_rec == 90412
    assert len(events) == 1
    assert events[0]["event_type"] == "win_priv_change"
    assert events[0]["fields"]["target_user"] == "temp_support"
