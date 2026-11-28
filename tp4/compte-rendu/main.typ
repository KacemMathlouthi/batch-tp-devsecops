#import "/docs/template.typ": *

#let (shot, todo-shot) = shots("/tp4/compte-rendu/screenshots/")

#show: conf.with(
  tp: "TP4",
  short-title: "Supply chain et Policy-as-Code",
  title: [Sécurisation de la supply chain logicielle et gouvernance « Policy-as-Code »],
  subtitle: [Aucun secret dans le dépôt, aucune mauvaise configuration dans les manifestes, et aucune image sur le cluster qui n'ait été construite, analysée et signée par le pipeline.],
  image-ref: "ghcr.io/kacemmathlouthi/batch-tp-devsecops",
)

// ═══════════════════════════════════════════
//  PRÉSENTATION
// ═══════════════════════════════════════════
= Présentation générale

== Objectif

- Empêcher qu'un secret entre dans le dépôt : hook local, étape bloquante en CI, secrets restants chiffrés.
- Refuser les manifestes Kubernetes trop permissifs avant même la construction de l'image.
- Rendre l'image traçable (SBOM) et infalsifiable (signature Cosign).
- Faire vérifier tout cela par l'API Kubernetes elle-même : un pod dont l'image n'est pas signée par le pipeline, ou qui tourne en #cmd[root], est refusé.

== Point de départ

- L'application et le pipeline des TP1 à TP3 : API de notes FastAPI, SAST (Bandit), SCA (Snyk), DAST (ZAP), scan d'image (Trivy), publication sur #cmd[ghcr.io].
- Le constat de l'audit : un développeur peut déployer à la main une image non vérifiée, et l'infrastructure contient des secrets en clair et des configurations trop permissives.
- Le TP part d'un dépôt volontairement fautif. Pour le reproduire, un commit d'état initial (#cmd[e5f80d8]) ajoute :
  - un fichier #cmd[app/.env] avec #cmd[ADMIN_PASSWORD] et #cmd[SECRET_KEY] ;
  - un #cmd[Secret] Kubernetes écrit en clair (#cmd[deploy/secret.yaml]) ;
  - un déploiement en #cmd[root], privilégié, sur le tag #cmd[:latest], sans limites ni #cmd[NetworkPolicy].
- Les valeurs de ce commit sont aléatoires et marquées comme fausses dans les fichiers et dans le message de commit ; elles sont révoquées dès le commit suivant.

== Stack technique

#deflist(
  [Secrets],        [Gitleaks 8.30 (hook #cmd[pre-commit] et CI), SOPS 3.13 avec une clé Age],
  [IaC],            [Checkov, Trivy #cmd[config]],
  [Supply chain],   [Syft (SBOM), Cosign (signature, Sigstore)],
  [Cluster],        [Kind (Kubernetes 1.37), Kyverno 1.20],
  [CI/CD],          [GitHub Actions, registre #cmd[ghcr.io]],
)

// ═══════════════════════════════════════════
//  ÉTAPE 1, SECRETS
// ═══════════════════════════════════════════
= Étape 1 : verrouillage des secrets

== Détection

- Gitleaks compare chaque ligne à des règles (formats connus : AWS, GitHub, Stripe… et une règle générique « mot-clé + valeur à forte entropie »).
- Deux modes : #cmd[gitleaks dir] pour les fichiers actuels, #cmd[gitleaks git] pour #emph[chaque commit] de l'historique.

#shot("01-gitleaks-dir.png",
  [Fichiers actuels : 6 fuites],
)

- L'historique en contient 7, sur trois commits :

#htable(
  columns: (auto, 1fr, auto),
  header: ([Commit], [Fichier], [Origine]),
  [#cmd[e5f80d8]], [#cmd[app/.env] (2), #cmd[deploy/secret.yaml] (2)], [état initial du TP4],
  [#cmd[311ffc8]], [#cmd[app/main.py], ligne 18], [TP1, version vulnérable : #cmd[SECRET_KEY] écrit en dur],
  [#cmd[f6769d0]], [#cmd[tp1/reports/bandit-before.\*]], [la même clé citée dans le rapport Bandit du TP1],
)

#shot("02-gitleaks-history-env.png",
  [Historique : première fuite, le mot de passe de #cmd[app/.env] avec son commit et son lien],
)

#shot("03-gitleaks-history-tp1.png",
  [Dernière fuite : la clé du TP1, supprimée du code depuis mais toujours lisible dans l'historique],
)

#info-box([Supprimer un fichier ne suffit pas], [
  La clé du TP1 n'est plus dans #cmd[app/main.py] depuis le TP1, mais n'importe qui peut encore la lire dans le commit #cmd[311ffc8]. Un secret poussé une fois doit être considéré comme compromis : la seule correction est de le révoquer et d'en émettre un nouveau.
])

== Hook pre-commit

- #cmd[pre-commit] installe un hook Git qui lance Gitleaks sur le diff indexé ; un secret détecté fait échouer #cmd[git commit].

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.30.1
    hooks:
      - id: gitleaks
```

== Révocation et chiffrement avec SOPS

- Les valeurs exposées sont abandonnées : #cmd[ADMIN_PASSWORD] et #cmd[SECRET_KEY] sont régénérés (#cmd[openssl rand]), jamais affichés ni écrits en clair dans le dépôt.
- #cmd[app/.env] et #cmd[deploy/secret.yaml] sont supprimés ; #cmd[.env] passe dans #cmd[.gitignore].
- Les nouvelles valeurs sont stockées dans #cmd[deploy/secret.enc.yaml], chiffré par SOPS pour une clé Age.
- La clé privée Age reste hors du dépôt (#cmd[~/.config/sops/age/keys.txt]) ; seule la clé publique est versionnée.

```yaml
# .sops.yaml
creation_rules:
  - path_regex: deploy/.*\.enc\.yaml$
    encrypted_regex: ^(data|stringData)$
    age: age1tt443kk64jc4llnjgnu3qt9adgxdajra0zlr7ukkmwf688eacpcs3d7slj
```

- #cmd[encrypted_regex] limite le chiffrement aux valeurs : le type, le nom et le namespace restent lisibles, donc relisibles en revue de code.

```yaml
# deploy/secret.enc.yaml (extrait)
kind: Secret
metadata:
    name: notes-secrets
    namespace: notes-prod
stringData:
    admin-password: ENC[AES256_GCM,data:ydMSUrhQq44JBm6rkCGzq44hjaBNvqE=,iv:...,type:str]
    secret-key: ENC[AES256_GCM,data:3iDEcSsezEcqTdOJdK+2JwyJ/CK2Zao...,type:str]
sops:
    age:
        - recipient: age1tt443kk64jc4llnjgnu3qt9adgxdajra0zlr7ukkmwf688eacpcs3d7slj
```

== Historique : la baseline

- Les fuites de l'historique restent dans Git. Deux options :
  - réécrire l'historique (#cmd[git filter-repo]) et forcer le push ;
  - les déclarer révoquées dans #cmd[.gitleaksignore], par empreinte.
- Choix : la baseline. Les valeurs sont déjà publiques (dépôt public), la réécriture ne les rendrait pas secrètes ; ce qui protège, c'est la révocation.
- Une empreinte vise un commit, un fichier, une règle et une ligne précis : toute #emph[nouvelle] fuite fait toujours échouer le scan.

```text
# .gitleaksignore (extrait)
e5f80d866841cc54b17b9ffdcf082f30485977b2:app/.env:generic-api-key:6
311ffc895cf2d0fbc32dd2b1c6eaba87b5b16dc4:app/main.py:generic-api-key:18
```

== Étape bloquante en CI

- Nouveau job #cmd[secret-scan], premier du pipeline : #cmd[build and test], #cmd[sast] et #cmd[sca] en dépendent (#cmd[needs]), donc rien ne s'exécute tant qu'il échoue.
- #cmd[fetch-depth: 0] : GitHub Actions ne récupère par défaut que le dernier commit ; ici tout l'historique est analysé.
- Binaire Gitleaks téléchargé à une version fixe et vérifié par SHA-256.

```yaml
secret-scan:
  name: secret scan (gitleaks)
  steps:
    - uses: actions/checkout@v7
      with:
        fetch-depth: 0
    - name: install gitleaks 8.30.1 (checksum verified)
      run: |
        curl -sSLo gitleaks.tgz https://github.com/gitleaks/.../gitleaks_8.30.1_linux_x64.tar.gz
        echo "551f6fc8...2470eb  gitleaks.tgz" | sha256sum -c
        tar -xzf gitleaks.tgz gitleaks
    - name: scan history (fails on any leak not in .gitleaksignore)
      run: ./gitleaks git . --redact --verbose --report-format json --report-path reports/gitleaks.json
```

#success-box([
  Après rotation, #cmd[gitleaks git] et #cmd[gitleaks dir] ne trouvent plus rien ; le pipeline de #cmd[main] passe, #cmd[secret scan (gitleaks)] compris.
])

// ═══════════════════════════════════════════
//  T1
// ═══════════════════════════════════════════
= T1 : commit d'une fausse clé cloud

== Sur le poste : le hook

- Un fichier #cmd[app/cloud.py] contient une fausse clé AWS (valeurs aléatoires au format AWS) ; le commit est refusé.

#shot("04-t1-precommit.png",
  [Commit refusé : règles #cmd[aws-access-token] et #cmd[generic-api-key] ; #cmd[HEAD] n'a pas bougé],
)

== Hook contourné : GitHub refuse le push

- Un hook local se contourne (#cmd[git commit --no-verify]). Le commit passe, mais le push est refusé par la #emph[push protection] de GitHub, qui reconnaît le format des clés AWS.

#shot("05-t1-no-verify-push.png",
  [Push refusé par GitHub (#cmd[GH013]) : identifiant et clé secrète AWS reconnus],
)

== Hook contourné : le pipeline échoue

- La push protection ne connaît que les formats de fournisseurs. Une clé d'API « maison » (#cmd[PAYMENT_API_KEY], valeur aléatoire) passe le push.

#shot("06-t1-ci-push.png",
  [Commit avec #cmd[--no-verify], push accepté sur la branche #cmd[test/t1-leaked-api-key]],
)

- La pull request #3 déclenche le pipeline : #cmd[secret scan (gitleaks)] échoue, tous les jobs qui en dépendent sont ignorés.

#shot("07-t1-ci-checks.png",
  [PR \#3 : seul le scan de secrets s'exécute et échoue ; build, SAST, SCA, DAST et publication sont ignorés],
)

#shot("08-t1-ci-log.png",
  [Journal du job : la clé est détectée dans #cmd[app/payments.py], valeur masquée par #cmd[--redact]],
)

#success-box([
  Trois barrières successives : le hook sur le poste, la push protection de GitHub pour les formats connus, et Gitleaks en CI sur tout l'historique, qui bloque le reste du pipeline.
])
