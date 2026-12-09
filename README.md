# log-intrusion-detector

![tests](https://github.com/tom-duville/log-intrusion-detector/actions/workflows/tests.yml/badge.svg)

Outil en Python qui analyse des **logs SSH** (`auth.log`) et des **logs web Apache/Nginx** (`access.log`) pour repérer des tentatives d'intrusion, comme le ferait un analyste SOC de niveau 1.

Né d'un challenge en équipe où nous avons dû trier **plus de 15 000 lignes de logs** à la main : ce script automatise ce travail.

## Ce qu'il détecte

| Règle | Gravité | Signal |
|---|---|---|
| `SSH_SUCCESS_AFTER_FAIL` | 🔴 Critique | Connexion SSH **réussie** juste après une rafale d'échecs : compte possiblement compromis |
| `SSH_BRUTEFORCE` | 🟠 Élevée | Trop d'échecs SSH depuis une même IP dans une fenêtre glissante (10 en 5 min par défaut) |
| `WEB_ATTACK` | 🟠 Élevée | Charges d'attaque dans les URL : SQLi, XSS, path traversal, injection de commande, fichiers sensibles (`.env`, `.git/`) |
| `SSH_USER_ENUM` | 🟡 Moyenne | Beaucoup de noms d'utilisateur différents testés depuis une IP |
| `WEB_SCAN` | 🟡 Moyenne | Rafale de 404 / de chemins différents : scan de répertoires |
| `WEB_SCANNER_UA` | ⚪ Faible | User-Agent d'outil connu (sqlmap, nikto, gobuster…) |

Les URL sont décodées (`%27` → `'`) avant l'analyse, pour ne pas rater les charges encodées.

## Démo

```bash
python generate_sample_logs.py      # crée ~14 700 lignes de logs avec 4 attaques cachées
python detector.py --ssh sample_logs/auth.log --web sample_logs/access.log --year 2026
```

```
=== log-intrusion-detector ===
Lignes analysées : 1291 SSH, 13380 web
Alertes : 9

GRAVITÉ    RÈGLE                    IP                  NB  DÉTAILS
----------------------------------------------------------------------------------------------------
CRITIQUE   SSH_SUCCESS_AFTER_FAIL   203.0.113.45        60  Connexion RÉUSSIE pour 'deploy' après 60 échecs : compte possiblement compromis
ÉLEVÉE     WEB_ATTACK               203.0.113.99        95  Charges d'attaque : Command injection ×15, Path traversal ×26, SQLi ×36, XSS ×18
ÉLEVÉE     SSH_BRUTEFORCE           203.0.113.45        60  60 échecs en moins de 5 min (60 au total)
ÉLEVÉE     WEB_ATTACK               192.0.2.77          59  Charges d'attaque : Fichiers sensibles ×59
ÉLEVÉE     SSH_BRUTEFORCE           198.51.100.23       30  30 échecs en moins de 5 min (30 au total)
MOYENNE    WEB_SCAN                 192.0.2.77         300  300 réponses 404, 142 chemins différents demandés
MOYENNE    SSH_USER_ENUM            198.51.100.23       10  10 noms d'utilisateur testés (ex. admin, git, guest, oracle, pi)
FAIBLE     WEB_SCANNER_UA           192.0.2.77         300  User-Agent d'outil de scan détecté
FAIBLE     WEB_SCANNER_UA           203.0.113.99        80  User-Agent d'outil de scan détecté
```

Les 4 attaques injectées sont retrouvées, sans faux positif sur les ~14 000 lignes de trafic normal. Les IP d'attaque utilisent les plages réservées à la documentation (RFC 5737).

## Options

```bash
python detector.py --web access.log --json rapport.json --csv rapport.csv
python detector.py --ssh auth.log --bf-threshold 5 --bf-window 2
```

| Option | Défaut | Rôle |
|---|---|---|
| `--bf-threshold` / `--bf-window` | 10 / 5 min | Seuil du brute force SSH |
| `--enum-threshold` | 5 | Noms d'utilisateur distincts avant alerte |
| `--404-threshold` / `--paths-threshold` | 30 / 50 | Seuils de détection de scan web |
| `--json`, `--csv` | — | Export des alertes |

Le script renvoie le **code de sortie 1** s'il trouve une alerte critique : il peut servir dans un cron ou une CI.

## Tests

```bash
pip install pytest
pytest -v
```

8 tests, dont un qui vérifie que des erreurs de mot de passe étalées sur la journée ne déclenchent **pas** d'alerte critique (un faux positif corrigé pendant le développement).

## Limites et pistes
- Détection par seuils et signatures : un attaquant lent ou qui encode autrement peut passer en dessous.
- Pas de corrélation multi-sources avancée ni de géolocalisation des IP.
- Prochaines étapes : export vers un SIEM (format JSON compatible Wazuh/ELK), règles en fichier YAML, lecture en continu (`tail -f`).

## Stack
Python 3 (bibliothèque standard uniquement) · pytest
