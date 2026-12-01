# Pseudonymisation IA (sanitizer) — mode d'emploi

> Écrit pour : toi et l'équipe dev, pour savoir **quand** utiliser quoi et
> **comment** l'activer. Pas besoin de connaître le code.

Le service **UnderTheBridge** est d'abord un proxy réseau (SOCKS5 / HTTP
CONNECT sur `127.0.0.1:1080`). Il a **en plus**, en option, un *point d'accès
IA pseudonymisant* : un port local où les outils IA (Claude Code…) envoient
leurs requêtes, et où les **données sensibles sont remplacées** avant tout
envoi, puis les vraies valeurs **restaurées** dans la réponse.

## Principe : désactivé par défaut

Par défaut, **le sanitizer est éteint** (`sanitizer = off`). Le service se
comporte comme un simple proxy. On **l'active à la demande**, dans l'un des
deux modes, puis on le **réactive** quand on a fini. Activer/désactiver
**redémarre le service** (coupure réseau de ~3 s, qui se rétablit seule).

Trois états possibles :

| État | Ce que ça fait | Pour quoi |
|---|---|---|
| **off** (défaut) | proxy seul, aucune IA | usage normal |
| **Claude pseudonymisé** | masque les données → api.anthropic.com | projets **standard**, qualité Claude, sans exposer les données réelles |
| **Modèle local** | traduit → modèle Ollama en local | projets **sensibles / confidentiels** : rien ne sort du poste |

## Activer / désactiver (admin)

Depuis le dépôt (`D:\DEV\bridge`) ou le package, double-clic sur
`setup-sanitizer.cmd` (élévation automatique), ou en PowerShell admin :

```powershell
# Mode « Claude pseudonymisé » (défaut) :
.\setup-sanitizer.ps1

# Mode « modèle local » (Ollama) :
.\setup-sanitizer.ps1 -Format openai -Upstream http://127.0.0.1:11434

# Mode strict (un secret détecté bloque la requête au lieu de l'envoyer) :
.\setup-sanitizer.ps1 -Strict

# Revenir à l'état par défaut (éteint) :
.\setup-sanitizer.ps1 -Disable
```

Chaque appel met aussi à jour le binaire du service avec le dernier build de
`dist\`. Une sauvegarde `bridge.conf.bak` est gardée.

## Brancher le client (Claude Code / VS Code)

Par **dossier de projet**, dans `.claude/settings.json`. Ça n'affecte que ce
dossier — ta session Claude Code habituelle n'est pas touchée.

**Mode Claude pseudonymisé :**
```json
{ "env": {
  "ANTHROPIC_BASE_URL": "http://127.0.0.1:8088",
  "ANTHROPIC_API_KEY": "<ta clé API Anthropic>"
} }
```

**Mode modèle local :**
```json
{ "env": {
  "ANTHROPIC_BASE_URL": "http://127.0.0.1:8088",
  "ANTHROPIC_API_KEY": "local",
  "ANTHROPIC_MODEL": "qwen2.5:7b",
  "ANTHROPIC_SMALL_FAST_MODEL": "qwen2.5:3b"
} }
```

## Modèle local : prérequis Ollama

- Installer **Ollama** (ollama.com, installeur signé, sans admin).
- **Télécharger un modèle** nécessite de passer par le proxy du bridge, car le
  réseau d'entreprise (proxy d'interception TLS type Netskope) bloque le
  téléchargement direct (403) :
  ```powershell
  Get-Process ollama,"ollama app" | Stop-Process -Force
  $env:HTTPS_PROXY='http://127.0.0.1:1080'; $env:NO_PROXY='127.0.0.1,localhost'
  & "$env:LOCALAPPDATA\Programs\Ollama\ollama.exe" serve   # en arrière-plan
  ollama pull qwen2.5:7b
  ```
- L'**inférence** (modèle déjà présent) ne nécessite PAS le proxy : l'app
  Ollama normale suffit.
- Matériel : un 7B tourne sur une petite carte (4 Go) + RAM, correct pour des
  tâches simples, lent et imparfait pour l'agentique lourde. Pour ça, Claude
  reste bien au-dessus.

## Tableau de bord (moniteur)

Quand le sanitizer tourne, il sert une page web **en lecture seule** sur son
propre port, sous un chemin réservé :

> **http://127.0.0.1:8088/__sanitizer**

Elle montre en direct (rafraîchie toutes les 1,5 s) : les compteurs globaux,
le flux des requêtes récentes (ce qui a été remplacé, le statut) et la table
de correspondance **substitut → vraie valeur** (les secrets restent masqués).
Strictement local (127.0.0.1), jamais relayée au fournisseur. À ouvrir dans un
navigateur pour « voir ce qui passe ».

## Détection et dictionnaire

- `sanitizer_detect` : `ip, email, secret` (défaut) ou `none`.
- `sanitizer_rules` : fichier de termes propres au client (un par ligne,
  `terme => substitut` optionnel) — noms de société, de projet, etc.
- `sanitizer_audit` : journal des correspondances (jamais la valeur réelle en
  clair) — `C:\ProgramData\UnderTheBridge\audit.log`.
- En mode **local**, la pseudonymisation est **facultative** (rien ne sort) :
  on peut mettre `sanitizer_detect = none`.

## Réversibilité

- `setup-sanitizer.cmd -Disable` remet le service en simple proxy.
- `bridge.conf.bak` permet de restaurer la config précédente.
- Le mode local ne dépend que d'Ollama (désinstallable).

## Sous le capot (pour info)

`src/native/san_core.c` (détection + table de correspondance + JSON + SSE),
`san_tls.c` (TLS OpenSSL en mémoire sur la pile lwIP), `san_translate.c`
(traduction Anthropic↔OpenAI), `san_proxy.c` (serveur/relais, chemin socket
hôte pour un fournisseur local), façade `src/sanitizer.am`. Tests :
`tests/san_core_test.c`, `tests/san_translate_test.c`, `tests/sanitizer_*_e2e.py`.
