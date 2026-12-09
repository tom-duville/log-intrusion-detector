#!/usr/bin/env python3
"""
Génère des logs de démonstration (environ 15 000 lignes) avec du trafic normal
et quelques attaques cachées dedans. Toutes les IP d'attaque sont dans les plages
réservées à la documentation (RFC 5737) : 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24.

Usage : python generate_sample_logs.py
"""
import os
import random
from datetime import datetime, timedelta

random.seed(42)
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_logs")
os.makedirs(OUT, exist_ok=True)

START = datetime(2026, 3, 14, 0, 0, 0)
NORMAL_IPS = [f"10.0.{random.randint(0, 3)}.{random.randint(2, 254)}" for _ in range(60)]
NORMAL_USERS = ["tom", "alice", "deploy", "backup"]
PAGES = ["/", "/produits", "/produits/42", "/panier", "/contact", "/static/style.css",
         "/static/app.js", "/login", "/a-propos", "/produits?cat=velos", "/blog/securite-web"]
UAS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/133.0",
       "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Safari/605.1.15",
       "Mozilla/5.0 (Linux; Android 14) Chrome/131.0 Mobile"]


def ssh_line(ts, ok, user, ip, invalid=False):
    status = "Accepted" if ok else "Failed"
    inv = "invalid user " if invalid else ""
    return (f"{ts:%b %d %H:%M:%S} srv-web sshd[{random.randint(1000, 9999)}]: "
            f"{status} password for {inv}{user} from {ip} port {random.randint(30000, 65000)} ssh2")


def web_line(ts, ip, method, path, status, ua):
    size = random.randint(200, 9000) if status == 200 else random.randint(150, 400)
    return (f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S} +0100] "{method} {path} HTTP/1.1" '
            f'{status} {size} "-" "{ua}"')


ssh, web = [], []

# --- Trafic SSH normal
for _ in range(1200):
    ts = START + timedelta(seconds=random.randint(0, 86400))
    ok = random.random() > 0.08
    ssh.append((ts, ssh_line(ts, ok, random.choice(NORMAL_USERS), random.choice(NORMAL_IPS[:8]))))

# --- Attaque 1 : brute force qui finit par réussir (CRITIQUE)
t = START + timedelta(hours=3, minutes=10)
for i in range(60):
    ts = t + timedelta(seconds=i * 3)
    ssh.append((ts, ssh_line(ts, False, "deploy", "203.0.113.45")))
ts = t + timedelta(seconds=185)
ssh.append((ts, ssh_line(ts, True, "deploy", "203.0.113.45")))

# --- Attaque 2 : énumération d'utilisateurs
t = START + timedelta(hours=11)
for i, user in enumerate(["admin", "root", "oracle", "test", "ubuntu", "pi", "git", "postgres", "user", "guest"] * 3):
    ts = t + timedelta(seconds=i * 7)
    ssh.append((ts, ssh_line(ts, False, user, "198.51.100.23", invalid=user not in NORMAL_USERS)))

# --- Trafic web normal
for _ in range(13000):
    ts = START + timedelta(seconds=random.randint(0, 86400))
    status = 200 if random.random() > 0.03 else 404
    web.append((ts, web_line(ts, random.choice(NORMAL_IPS), "GET", random.choice(PAGES), status, random.choice(UAS))))

# --- Attaque 3 : scan de répertoires
t = START + timedelta(hours=14)
words = ["admin", "backup", "old", "test", "dev", "api", "config", "db", "uploads", "private", "tmp",
         "logs", "cgi-bin", "wp-admin", "phpmyadmin", ".git/config", ".env", "server-status"]
for i in range(300):
    ts = t + timedelta(seconds=i)
    path = f"/{random.choice(words)}{random.choice(['', '.php', '.bak', '.zip', '/', '_' + str(i)])}"
    web.append((ts, web_line(ts, "192.0.2.77", "GET", path, 404, "gobuster/3.6")))

# --- Attaque 4 : injections (SQLi, XSS, traversal, commande)
t = START + timedelta(hours=16, minutes=30)
payloads = [
    "/produits?id=1%27%20OR%20%271%27=%271",
    "/produits?id=1%20UNION%20SELECT%20username,password%20FROM%20users--",
    "/produits?id=1;%20DROP%20TABLE%20users",
    "/recherche?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E",
    "/recherche?q=%3Cimg%20src=x%20onerror=alert(1)%3E",
    "/telecharger?f=../../../../etc/passwd",
    "/ping?host=127.0.0.1;cat%20/etc/passwd",
]
for i in range(80):
    ts = t + timedelta(seconds=i * 4)
    web.append((ts, web_line(ts, "203.0.113.99", "GET", random.choice(payloads), random.choice([200, 500, 403]),
                             "sqlmap/1.8#stable (https://sqlmap.org)")))

for name, rows in (("auth.log", ssh), ("access.log", web)):
    rows.sort(key=lambda r: r[0])
    with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
        f.write("\n".join(r[1] for r in rows) + "\n")

print(f"auth.log : {len(ssh)} lignes · access.log : {len(web)} lignes · total : {len(ssh) + len(web)}")
