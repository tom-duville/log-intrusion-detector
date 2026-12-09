#!/usr/bin/env python3
"""
log-intrusion-detector — repère des tentatives d'intrusion dans des logs SSH et Apache/Nginx.

Détections :
  SSH_BRUTEFORCE   trop d'échecs de connexion SSH depuis une même IP dans une fenêtre de temps
  SSH_SUCCESS_AFTER_FAIL  connexion SSH réussie après une série d'échecs (compte possiblement compromis)
  SSH_USER_ENUM    tentatives sur de nombreux noms d'utilisateur différents
  WEB_SCAN         beaucoup de 404 / de chemins différents depuis une même IP (scan de répertoires)
  WEB_ATTACK       requêtes contenant des charges d'attaque (SQLi, XSS, path traversal, injection de commande)
  WEB_SCANNER_UA   User-Agent d'outil de scan connu (sqlmap, nikto, nmap…)

Usage :
  python detector.py --ssh sample_logs/auth.log --web sample_logs/access.log
  python detector.py --web access.log --json rapport.json --csv rapport.csv
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

# ---------------------------------------------------------------- Modèle

SEVERITY_ORDER = {"CRITIQUE": 0, "ÉLEVÉE": 1, "MOYENNE": 2, "FAIBLE": 3}


@dataclass
class Alert:
    rule: str
    severity: str
    ip: str
    first_seen: str
    last_seen: str
    count: int
    details: str
    samples: list[str] = field(default_factory=list)


# ---------------------------------------------------------------- Parsing

# Ex. : "Mar 14 03:12:45 srv sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 52211 ssh2"
SSH_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) \S+ sshd\[\d+\]: "
    r"(?P<status>Failed|Accepted) (?:password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[\d.:a-fA-F]+)"
)

# Format "combined" d'Apache/Nginx
WEB_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) \S+(?: "[^"]*" "(?P<ua>[^"]*)")?'
)


def parse_ssh_ts(raw: str, year: int) -> datetime:
    return datetime.strptime(f"{year} {raw}", "%Y %b %d %H:%M:%S")


def parse_web_ts(raw: str) -> datetime:
    return datetime.strptime(raw.split()[0], "%d/%b/%Y:%H:%M:%S")


# ---------------------------------------------------------------- Signatures d'attaques web

ATTACK_PATTERNS = {
    "SQLi": re.compile(r"(\bunion\b.+\bselect\b|'\s*or\s*'?\d*'?\s*=|\bor\s+1\s*=\s*1\b|sleep\(\d+\)|--\s*$|;\s*drop\s+table)", re.I),
    "XSS": re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=|<svg|<img[^>]+src)", re.I),
    "Path traversal": re.compile(r"(\.\./|\.\.\\|/etc/passwd|win\.ini|boot\.ini)", re.I),
    "Command injection": re.compile(r"(;|\||`|\$\()\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh)\b", re.I),
    "Fichiers sensibles": re.compile(r"(/\.env\b|/\.git/|wp-config\.php|/phpmyadmin|/server-status)", re.I),
}

SCANNER_UA = re.compile(r"(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|ffuf|wpscan|zgrab|nuclei)", re.I)


# ---------------------------------------------------------------- Analyse SSH

def analyze_ssh(lines, year, threshold, window_min, enum_threshold) -> list[Alert]:
    fails = defaultdict(list)       # ip -> [(ts, user, line)]
    successes = defaultdict(list)   # ip -> [(ts, user, line)]
    for line in lines:
        m = SSH_RE.search(line)
        if not m:
            continue
        ts = parse_ssh_ts(m["ts"], year)
        target = fails if m["status"] == "Failed" else successes
        target[m["ip"]].append((ts, m["user"], line.strip()))

    alerts: list[Alert] = []
    window = timedelta(minutes=window_min)

    for ip, events in fails.items():
        events.sort()
        # Fenêtre glissante : nombre max d'échecs dans `window`
        best, start = 0, 0
        for end in range(len(events)):
            while events[end][0] - events[start][0] > window:
                start += 1
            best = max(best, end - start + 1)
        if best >= threshold:
            alerts.append(Alert(
                "SSH_BRUTEFORCE", "ÉLEVÉE", ip,
                events[0][0].isoformat(), events[-1][0].isoformat(), len(events),
                f"{best} échecs en moins de {window_min} min ({len(events)} au total)",
                [e[2] for e in events[:3]],
            ))

        users = {e[1] for e in events}
        if len(users) >= enum_threshold:
            alerts.append(Alert(
                "SSH_USER_ENUM", "MOYENNE", ip,
                events[0][0].isoformat(), events[-1][0].isoformat(), len(users),
                f"{len(users)} noms d'utilisateur testés (ex. {', '.join(sorted(users)[:5])})",
            ))

        for ts, user, line in successes.get(ip, []):
            # Seuls les échecs dans la fenêtre qui précède la réussite comptent :
            # quelques erreurs de mot de passe étalées sur la journée ne sont pas une attaque.
            prior = [e for e in events if ts - window <= e[0] <= ts]
            if len(prior) >= threshold:
                alerts.append(Alert(
                    "SSH_SUCCESS_AFTER_FAIL", "CRITIQUE", ip,
                    prior[0][0].isoformat(), ts.isoformat(), len(prior),
                    f"Connexion RÉUSSIE pour '{user}' après {len(prior)} échecs : compte possiblement compromis",
                    [line],
                ))
                break
    return alerts


# ---------------------------------------------------------------- Analyse Web

def analyze_web(lines, notfound_threshold, paths_threshold) -> list[Alert]:
    per_ip = defaultdict(lambda: {"404": 0, "paths": set(), "first": None, "last": None})
    attacks = defaultdict(lambda: defaultdict(list))  # ip -> type -> [line]
    scanners = defaultdict(list)

    for line in lines:
        m = WEB_RE.search(line)
        if not m:
            continue
        ip, ts = m["ip"], parse_web_ts(m["ts"])
        stats = per_ip[ip]
        stats["first"] = stats["first"] or ts
        stats["last"] = ts
        stats["paths"].add(m["path"].split("?")[0])
        if m["status"] == "404":
            stats["404"] += 1

        decoded = unquote_plus(m["path"])
        for name, pattern in ATTACK_PATTERNS.items():
            if pattern.search(decoded):
                attacks[ip][name].append(line.strip())
        if m["ua"] and SCANNER_UA.search(m["ua"]):
            scanners[ip].append(line.strip())

    alerts: list[Alert] = []
    for ip, s in per_ip.items():
        if s["404"] >= notfound_threshold or len(s["paths"]) >= paths_threshold:
            alerts.append(Alert(
                "WEB_SCAN", "MOYENNE", ip, s["first"].isoformat(), s["last"].isoformat(), s["404"],
                f"{s['404']} réponses 404, {len(s['paths'])} chemins différents demandés",
            ))
    for ip, by_type in attacks.items():
        total = sum(len(v) for v in by_type.values())
        s = per_ip[ip]
        alerts.append(Alert(
            "WEB_ATTACK", "ÉLEVÉE", ip, s["first"].isoformat(), s["last"].isoformat(), total,
            "Charges d'attaque : " + ", ".join(f"{t} ×{len(v)}" for t, v in sorted(by_type.items())),
            [v[0] for v in by_type.values()][:3],
        ))
    for ip, hits in scanners.items():
        s = per_ip[ip]
        alerts.append(Alert(
            "WEB_SCANNER_UA", "FAIBLE", ip, s["first"].isoformat(), s["last"].isoformat(), len(hits),
            "User-Agent d'outil de scan détecté", hits[:1],
        ))
    return alerts


# ---------------------------------------------------------------- Sorties

def print_report(alerts: list[Alert], ssh_lines: int, web_lines: int) -> None:
    print(f"\n=== log-intrusion-detector ===")
    print(f"Lignes analysées : {ssh_lines} SSH, {web_lines} web")
    print(f"Alertes : {len(alerts)}\n")
    if not alerts:
        print("Rien de suspect détecté.")
        return
    print(f"{'GRAVITÉ':<10} {'RÈGLE':<24} {'IP':<16} {'NB':>5}  DÉTAILS")
    print("-" * 100)
    for a in alerts:
        print(f"{a.severity:<10} {a.rule:<24} {a.ip:<16} {a.count:>5}  {a.details}")

    by_ip = defaultdict(set)
    for a in alerts:
        by_ip[a.ip].add(a.rule)
    print("\nIP les plus suspectes :")
    for ip, rules in sorted(by_ip.items(), key=lambda kv: -len(kv[1]))[:5]:
        print(f"  {ip:<16} {len(rules)} règle(s) : {', '.join(sorted(rules))}")


def write_json(alerts, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump([asdict(a) for a in alerts], f, ensure_ascii=False, indent=2)


def write_csv(alerts, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["severity", "rule", "ip", "first_seen", "last_seen", "count", "details"])
        for a in alerts:
            w.writerow([a.severity, a.rule, a.ip, a.first_seen, a.last_seen, a.count, a.details])


# ---------------------------------------------------------------- CLI

def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Détecte des tentatives d'intrusion dans des logs SSH et web.")
    p.add_argument("--ssh", help="fichier auth.log (sshd)")
    p.add_argument("--web", help="fichier access.log (format combined)")
    p.add_argument("--year", type=int, default=datetime.now().year, help="année des logs SSH (absente du format)")
    p.add_argument("--bf-threshold", type=int, default=10, help="échecs SSH pour déclencher SSH_BRUTEFORCE")
    p.add_argument("--bf-window", type=int, default=5, help="fenêtre en minutes pour le brute force")
    p.add_argument("--enum-threshold", type=int, default=5, help="noms d'utilisateur distincts pour SSH_USER_ENUM")
    p.add_argument("--404-threshold", dest="nf_threshold", type=int, default=30)
    p.add_argument("--paths-threshold", type=int, default=50)
    p.add_argument("--json", help="exporter les alertes en JSON")
    p.add_argument("--csv", help="exporter les alertes en CSV")
    args = p.parse_args(argv)

    if not args.ssh and not args.web:
        p.error("indiquer au moins --ssh ou --web")

    alerts: list[Alert] = []
    ssh_n = web_n = 0
    if args.ssh:
        with open(args.ssh, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        ssh_n = len(lines)
        alerts += analyze_ssh(lines, args.year, args.bf_threshold, args.bf_window, args.enum_threshold)
    if args.web:
        with open(args.web, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        web_n = len(lines)
        alerts += analyze_web(lines, args.nf_threshold, args.paths_threshold)

    alerts.sort(key=lambda a: (SEVERITY_ORDER[a.severity], -a.count))
    print_report(alerts, ssh_n, web_n)
    if args.json:
        write_json(alerts, args.json)
        print(f"\nRapport JSON : {args.json}")
    if args.csv:
        write_csv(alerts, args.csv)
        print(f"Rapport CSV : {args.csv}")
    return 1 if any(a.severity == "CRITIQUE" for a in alerts) else 0


if __name__ == "__main__":
    sys.exit(main())
