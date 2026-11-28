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

// ═══════════════════════════════════════════
//  ÉTAPE 2, IAC
// ═══════════════════════════════════════════
= Étape 2 : sécurisation de l'infrastructure as code

== Les manifestes de départ

```yaml
# deploy/deployment.yaml (état initial, extrait)
containers:
  - name: notes
    image: ghcr.io/kacemmathlouthi/batch-tp-devsecops:latest
    securityContext:
      runAsUser: 0
      privileged: true
```

- Aucune limite de ressources, aucune sonde, aucune #cmd[NetworkPolicy] dans le namespace.

== Analyse : Trivy et Checkov

- #cmd[trivy config] classe ses contrôles par sévérité : 19 échecs, dont 3 #emph[High] (#cmd[privileged], système de fichiers modifiable, contexte de sécurité par défaut qui autorise #cmd[root]).

#shot("09-trivy-config-before.png",
  [#cmd[trivy config --severity HIGH,CRITICAL] : 3 échecs #emph[High] sur #cmd[deployment.yaml]],
)

- Checkov n'a pas de sévérité dans sa version libre, mais couvre plus de règles : 20 échecs.

#shot("10-checkov-before.png",
  [Checkov : 20 contrôles en échec (début de la liste)],
)

- Les deux outils se complètent : Checkov relève l'absence de #cmd[NetworkPolicy], d'empreinte d'image (digest) et de sondes, que Trivy ne vérifie pas.

== Corrections

#htable(
  columns: (1fr, auto, auto),
  header: ([Problème], [Trivy], [Checkov]),
  [Conteneur privilégié → #cmd[privileged: false]], [KSV-0017 #sev("High")], [CKV_K8S_16],
  [Exécution en #cmd[root] → #cmd[runAsNonRoot], UID/GID 65532], [KSV-0118 #sev("High")], [CKV_K8S_23, \_40],
  [Racine modifiable → #cmd[readOnlyRootFilesystem: true]], [KSV-0014 #sev("High")], [CKV_K8S_22],
  [Escalade de privilèges → #cmd[allowPrivilegeEscalation: false]], [KSV-0001 #sev("Medium")], [CKV_K8S_20],
  [Capabilities Linux → #cmd[drop: ["ALL"]]], [KSV-0003, \_0106], [CKV_K8S_28, \_37],
  [Pas de profil seccomp → #cmd[RuntimeDefault]], [KSV-0030, \_0104], [CKV_K8S_31],
  [Tag mutable #cmd[:latest] → digest #cmd[sha256]], [KSV-0013 #sev("Medium")], [CKV_K8S_14, \_43],
  [Ni requêtes ni limites CPU/mémoire], [KSV-0011, \_0015, \_0016, \_0018], [CKV_K8S_10 à \_13],
  [Jeton de service monté inutilement → #cmd[automountServiceAccountToken: false]], [], [CKV_K8S_38],
  [Pas de sondes → #cmd[readinessProbe], #cmd[livenessProbe] sur #cmd[/healthz]], [], [CKV_K8S_8, \_9],
  [Aucun cloisonnement réseau → deux #cmd[NetworkPolicy]], [], [CKV2_K8S_6],
)

```yaml
# deploy/deployment.yaml (extrait)
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    seccompProfile: { type: RuntimeDefault }
  containers:
    - name: notes
      image: ghcr.io/kacemmathlouthi/batch-tp-devsecops@sha256:4172f658...2aec9
      securityContext:
        privileged: false
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        runAsNonRoot: true
        capabilities: { drop: ["ALL"] }
      volumeMounts:
        - { name: data, mountPath: /app/data }   # seul chemin inscriptible : la base SQLite
      resources:
        requests: { cpu: 50m, memory: 64Mi }
        limits: { cpu: 500m, memory: 256Mi }
```

- Un digest désigne un contenu précis : si quelqu'un repousse une autre image sous le même tag, le digest ne change pas de cible.
- Un seul contrôle est ignoré, avec justification dans une annotation : CKV_K8S_35 (secrets passés en variables d'environnement). L'application lit ses secrets dans l'environnement depuis le TP1, et la lecture de #cmd[/proc/\*/environ] est surveillée par la règle Falco du TP3.

== Cloisonnement réseau

```yaml
# deploy/networkpolicy.yaml
kind: NetworkPolicy
metadata: { name: default-deny-all, namespace: notes-prod }
spec:
  podSelector: {}                 # tous les pods du namespace
  policyTypes: [Ingress, Egress]  # aucune règle : rien n'entre, rien ne sort
---
kind: NetworkPolicy
metadata: { name: notes-allow-http, namespace: notes-prod }
spec:
  podSelector: { matchLabels: { app: notes } }
  policyTypes: [Ingress]
  ingress:
    - ports: [{ port: 8000, protocol: TCP }]
```

- L'application ne contacte aucun service externe : aucun flux sortant n'est autorisé, pas même le DNS.
- Test sur le cluster Kind (dont le CNI applique les #cmd[NetworkPolicy]), avec un pod #cmd[curl] dans le namespace #cmd[default] et un autre dans #cmd[notes-prod] :

#shot("11-netpol.png",
  [Entrée sur le port 8000 acceptée ; sortie refusée, par nom (DNS bloqué) comme par adresse IP],
)

== Résultat

#shot("12-iac-after.png",
  [Manifestes durcis : 0 mauvaise configuration #emph[High]/#emph[Critical] pour Trivy, 0 échec pour Checkov (code de sortie 0)],
)

- Reste un constat #emph[Medium] de Trivy (KSV-0125) : #cmd[ghcr.io] ne fait pas partie de sa liste de registres de confiance par défaut. La confiance ne repose pas ici sur le registre mais sur la signature de l'image, vérifiée par Kyverno (étape 4).

== Étape bloquante en CI

- Nouveau job #cmd[iac], juste après le scan de secrets.
- Les jobs qui construisent une image (#cmd[build and test], #cmd[image scan], puis #cmd[dast] qui dépend de #cmd[build and test]) en dépendent : un manifeste non conforme arrête le pipeline avant toute construction.

```yaml
iac:
  name: iac scan (trivy + checkov)
  needs: secret-scan
  steps:
    - name: trivy config (fails on High or Critical)
      run: |
        docker run --rm -v "$PWD/deploy":/src aquasec/trivy:0.76.2 \
          config --exit-code 1 --severity HIGH,CRITICAL /src
    - name: checkov (fails on any failed check; skips are annotated in the manifests)
      run: |
        docker run --rm -v "$PWD":/repo -w /repo bridgecrew/checkov:3.4.11 \
          -d deploy --compact --quiet -o cli -o json --output-file-path console,reports/checkov.json
test:
  needs: [secret-scan, iac]
image-scan:
  needs: [secret-scan, iac]
```

#info-box([Le scan de secrets ne doit lire que l'historique construit], [
  Par défaut, #cmd[gitleaks git] parcourt #emph[toutes] les branches. Après le test T1, la branche de test (avec sa fausse clé) faisait échouer le pipeline de #cmd[main]. Le scan est désormais limité à l'historique du commit construit (#cmd[--log-opts="--full-history HEAD"]) : chaque branche est analysée dans sa propre pull request.
])

// ═══════════════════════════════════════════
//  T2
// ═══════════════════════════════════════════
= T2 : conteneur privilégié dans le manifeste

- Sur une branche, le déploiement passe en #cmd[privileged: true] ; la pull request #4 lance le pipeline.

#shot("13-t2-diff.png",
  [La seule modification de la branche #cmd[test/t2-privileged]],
)

#shot("14-t2-checks.png",
  [PR \#4 : #cmd[iac scan] échoue ; build, scan d'image, DAST et publication ne sont pas lancés],
)

#shot("15-t2-log.png",
  [Journal du job : KSV-0017 #emph[High], #cmd[privileged] doit valoir #cmd[false]],
)

#success-box([
  Le pipeline échoue en 10 secondes, sans qu'aucune image n'ait été construite. Seuls tournent les jobs qui n'en construisent pas (scan de secrets, SAST, SCA).
])
