import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detector import analyze_ssh, analyze_web  # noqa: E402


def ssh(ts, status, user, ip, invalid=False):
    inv = "invalid user " if invalid else ""
    return f"Mar 14 {ts} srv sshd[1]: {status} password for {inv}{user} from {ip} port 5000 ssh2"


def web(ip, path, status=200, ua="Mozilla/5.0"):
    return f'{ip} - - [14/Mar/2026:10:00:00 +0100] "GET {path} HTTP/1.1" {status} 100 "-" "{ua}"'


def rules(alerts):
    return {(a.rule, a.ip) for a in alerts}


def test_bruteforce_then_success_is_critical():
    lines = [ssh(f"03:00:{i:02d}", "Failed", "root", "203.0.113.1") for i in range(15)]
    lines.append(ssh("03:01:00", "Accepted", "root", "203.0.113.1"))
    alerts = analyze_ssh(lines, 2026, threshold=10, window_min=5, enum_threshold=5)
    assert ("SSH_BRUTEFORCE", "203.0.113.1") in rules(alerts)
    crit = [a for a in alerts if a.rule == "SSH_SUCCESS_AFTER_FAIL"]
    assert crit and crit[0].severity == "CRITIQUE"


def test_few_failures_are_ignored():
    lines = [ssh(f"08:0{i}:00", "Failed", "tom", "10.0.0.5") for i in range(3)]
    lines.append(ssh("08:05:00", "Accepted", "tom", "10.0.0.5"))
    assert analyze_ssh(lines, 2026, 10, 5, 5) == []


def test_slow_failures_outside_window_are_not_bruteforce():
    lines = [ssh(f"{h:02d}:00:00", "Failed", "tom", "10.0.0.6") for h in range(12)]
    assert ("SSH_BRUTEFORCE", "10.0.0.6") not in rules(analyze_ssh(lines, 2026, 10, 5, 5))


def test_success_after_spread_out_failures_is_not_critical():
    lines = [ssh(f"{h:02d}:00:00", "Failed", "alice", "10.0.0.7") for h in range(12)]
    lines.append(ssh("12:00:30", "Accepted", "alice", "10.0.0.7"))
    assert not [a for a in analyze_ssh(lines, 2026, 10, 5, 5) if a.rule == "SSH_SUCCESS_AFTER_FAIL"]


def test_user_enumeration():
    users = ["admin", "root", "oracle", "test", "pi", "git"]
    lines = [ssh(f"11:00:{i:02d}", "Failed", u, "198.51.100.2", invalid=True) for i, u in enumerate(users)]
    assert ("SSH_USER_ENUM", "198.51.100.2") in rules(analyze_ssh(lines, 2026, 10, 5, 5))


def test_web_attacks_detected():
    lines = [
        web("203.0.113.9", "/p?id=1%27%20OR%20%271%27=%271"),
        web("203.0.113.9", "/s?q=%3Cscript%3Ealert(1)%3C/script%3E"),
        web("203.0.113.9", "/dl?f=../../etc/passwd"),
    ]
    alerts = analyze_web(lines, 30, 50)
    attack = [a for a in alerts if a.rule == "WEB_ATTACK"][0]
    assert "SQLi" in attack.details and "XSS" in attack.details and "Path traversal" in attack.details


def test_directory_scan_and_scanner_ua():
    lines = [web("192.0.2.5", f"/dir{i}", 404, "gobuster/3.6") for i in range(40)]
    r = rules(analyze_web(lines, 30, 50))
    assert ("WEB_SCAN", "192.0.2.5") in r
    assert ("WEB_SCANNER_UA", "192.0.2.5") in r


def test_normal_traffic_is_clean():
    lines = [web("10.0.0.8", p) for p in ["/", "/produits", "/contact", "/produits?cat=velos"]]
    assert analyze_web(lines, 30, 50) == []
