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

// ═══════════════════════════════════════════
//  ÉTAPE 3, SBOM ET SIGNATURE
// ═══════════════════════════════════════════
= Étape 3 : chaîne de confiance, SBOM et signature

== Principe

- Le pipeline vérifie le code et l'image ; il faut maintenant pouvoir prouver, au moment du déploiement, qu'une image #emph[est bien] celle qu'il a vérifiée.
- Deux pièces :
  - un #strong[SBOM] (#emph[Software Bill of Materials]) : la liste de tout ce que contient l'image, pour savoir en quelques secondes si elle est touchée par une nouvelle CVE ;
  - une #strong[signature] : une preuve cryptographique, liée au digest de l'image, que seul le détenteur de la clé privée a pu produire.

== Clés Cosign

- Paire générée une fois avec #cmd[cosign generate-key-pair] (ECDSA P-256), clé privée chiffrée par un mot de passe aléatoire.
- La clé privée et son mot de passe ne sont que dans les secrets GitHub (#cmd[COSIGN_PRIVATE_KEY], #cmd[COSIGN_PASSWORD]) et hors du dépôt (#cmd[~/.config/cosign], droits #cmd[600]) ; #cmd[\*.key] est dans #cmd[.gitignore].
- Seule la clé publique est versionnée (#cmd[policies/cosign.pub]) : elle sert à vérifier, jamais à signer.

== Le job de publication

- Il ne tourne que sur #cmd[main], après tous les contrôles (#cmd[needs] sur les 7 autres jobs).
- Il ne pousse plus #cmd[:latest] : seul le tag du commit, puis tout le reste se fait sur le #strong[digest] renvoyé par le registre.

```yaml
- name: build and push (immutable tag = commit SHA)
  run: |
    docker build -t $IMAGE:${{ github.sha }} app
    docker push $IMAGE:${{ github.sha }}
    ref=$(docker inspect --format '{{index .RepoDigests 0}}' $IMAGE:${{ github.sha }})
- name: sbom (syft, CycloneDX and SPDX)
  run: syft $ref -o cyclonedx-json=reports/sbom.cdx.json -o spdx-json=reports/sbom.spdx.json -o table
- name: sign the image and attach the SBOM (cosign)
  env:
    COSIGN_PRIVATE_KEY: ${{ secrets.COSIGN_PRIVATE_KEY }}
    COSIGN_PASSWORD: ${{ secrets.COSIGN_PASSWORD }}
  run: |
    legacy="--new-bundle-format=false --use-signing-config=false"
    cosign sign --yes $legacy --key env://COSIGN_PRIVATE_KEY -a commit=$SHA -a run=$RUN_ID $ref
    cosign attest --yes $legacy --key env://COSIGN_PRIVATE_KEY --type cyclonedx \
      --predicate reports/sbom.cdx.json $ref
- name: verify with the public key from the repository
  run: |
    cosign verify --new-bundle-format=false --key policies/cosign.pub $ref
    cosign verify-attestation --new-bundle-format=false --key policies/cosign.pub --type cyclonedx $ref
```

- Le SBOM est à la fois un artefact du build (CycloneDX et SPDX) et une #strong[attestation] signée attachée à l'image : il voyage avec elle et ne peut pas être modifié sans casser la signature.
- Les annotations #cmd[commit] et #cmd[run] relient la signature au commit et à l'exécution du pipeline qui l'a produite.

#info-box([Format de signature], [
  Cosign 3 publie par défaut ses signatures au nouveau format #emph[sigstore bundle] (référent OCI). Les #cmd[ClusterPolicy] de Kyverno ne le lisent pas : une image signée ainsi était refusée avec « no signatures found ». Le pipeline utilise donc le format classique (tags #cmd[.sig] et #cmd[.att] à côté de l'image), d'où les options #cmd[--new-bundle-format=false --use-signing-config=false], que Cosign signale comme dépréciées.
])

== Exécution

#shot("16-ci-run.png",
  [Pipeline complet sur #cmd[main] : 8 jobs réussis, dont le nouveau job de publication],
)

#shot("17-ci-sbom-log.png",
  [Syft analyse l'image #emph[par son digest] sur le registre (début de l'inventaire)],
)

#shot("18-ci-sign-log.png",
  [Vérification dans le pipeline : signature (avec les annotations #cmd[commit] et #cmd[run]) puis attestation CycloneDX],
)

== Vérification hors du pipeline

- N'importe qui peut vérifier, avec la seule clé publique du dépôt.

#shot("19-cosign-tree.png",
  [Artefacts attachés à l'image : une attestation (#cmd[.att]) et une signature (#cmd[.sig])],
)

#shot("20-sbom-attestation.png",
  [Le SBOM relu depuis l'attestation signée : 48 paquets (Wolfi #cmd[apk] et Python)],
)

// ═══════════════════════════════════════════
//  ÉTAPE 4, KYVERNO
// ═══════════════════════════════════════════
= Étape 4 : gouvernance au déploiement avec Kyverno

== Cluster et moteur de politiques

- Cluster Kind #cmd[supplychain] (Kubernetes 1.37, un nœud), Kyverno installé par Helm.
- Kyverno s'enregistre comme #emph[admission webhook] : l'API Kubernetes lui soumet chaque création ou modification d'objet avant de l'enregistrer, et refuse ce qu'il refuse.

#warn-box([
  Kyverno 1.20 (la dernière version) n'exécute plus les #cmd[ClusterPolicy] et refuse d'en créer : elles sont remplacées par #cmd[ImageValidatingPolicy] et #cmd[ValidatingPolicy] (CEL). Le sujet demandant des #cmd[ClusterPolicy], le cluster utilise Kyverno 1.19.2, dernière version qui les exécute (en les signalant comme dépréciées).
])

#shot("21-kyverno-policies.png",
  [Kyverno 1.19.2 et les deux politiques, prêtes],
)

== Politique 1 : images signées par le pipeline

```yaml
# policies/verify-image-signature.yaml (extrait)
kind: ClusterPolicy
metadata:
  name: verify-image-signature
spec:
  rules:
    - name: signed-by-ci-key
      match:
        any:
          - resources: { kinds: [Pod], namespaces: [notes-prod] }
      verifyImages:
        - imageReferences: ["*"]     # tous les registres, pas seulement ghcr.io
          failureAction: Enforce
          required: true
          verifyDigest: true
          mutateDigest: true
          attestors:
            - entries:
                - keys:
                    publicKeys: |-
                      -----BEGIN PUBLIC KEY-----
                      MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEisSHaTrlXkORPIWsjlxlaryWwKjC
                      ii5scSm4Afr1zmLyc3Og98b4yYbKIjI1+Eu+yRVWdCHPKIWOl5HZNtSGBw==
                      -----END PUBLIC KEY-----
                    rekor: { url: https://rekor.sigstore.dev }
```

- #cmd[imageReferences: ["\*"]] : une image d'un autre registre (Docker Hub, registre personnel…) n'échappe pas au contrôle.
- #cmd[mutateDigest] : un tag est remplacé par le digest vérifié ; ce qui s'exécute est exactement ce qui a été vérifié, même si le tag est déplacé ensuite.
- Règle écrite pour les #cmd[Pod] ; Kyverno la décline automatiquement (#emph[autogen]) pour les #cmd[Deployment], #cmd[StatefulSet], #cmd[Job]… : un #cmd[kubectl apply] de Deployment est refusé directement, au lieu de créer un Deployment dont les pods échoueraient ensuite.

== Politique 2 : durcissement des pods

- Une règle par exigence de l'étape 2, chacune avec son message :

#htable(
  columns: (auto, 1fr),
  header: ([Règle], [Exige]),
  [#cmd[no-privileged-containers]], [#cmd[privileged] absent ou #cmd[false]],
  [#cmd[run-as-non-root]], [#cmd[runAsNonRoot: true] et #cmd[runAsUser] > 0 (pod ou conteneurs)],
  [#cmd[no-privilege-escalation]], [#cmd[allowPrivilegeEscalation: false]],
  [#cmd[drop-all-capabilities]], [#cmd[ALL] dans #cmd[capabilities.drop]],
  [#cmd[read-only-root-filesystem]], [#cmd[readOnlyRootFilesystem: true]],
  [#cmd[no-latest-tag]], [ni #cmd[:latest] ni absence de tag],
  [#cmd[resource-limits]], [limites CPU et mémoire],
)

```yaml
- name: no-latest-tag
  validate:
    failureAction: Enforce
    message: "mutable tags are forbidden: reference the image by digest or by an immutable version, never :latest"
    pattern:
      spec:
        containers:
          - image: "!*:latest & !*:latest@* & *:*"
```

#info-box([Une faille trouvée en testant], [
  #cmd[verify-image-signature] s'exécute en premier et remplace #cmd[repo:latest] par #cmd[repo:latest\@sha256:…]. Avec le motif initial #cmd[!\*:latest], une image signée mais référencée par #cmd[:latest] passait donc la règle. Le motif refuse maintenant les deux formes ; le test est dans #cmd[tp4/tests/bad-latest.yaml].
])

- Testée avec une image #emph[signée par le pipeline] mais mal configurée, pour que seule cette politique soit en jeu :

#shot("27-hardening-policy.png",
  [Image signée, mais en #cmd[root], privilégiée, puis sur #cmd[:latest] : refusée par #cmd[pod-hardening], une raison par règle. Pod Security Admission (mode #cmd[warn]) le signale aussi.],
)

// ═══════════════════════════════════════════
//  T3
// ═══════════════════════════════════════════
= T3 : image construite et poussée à la main

== Scénario

- Un développeur veut livrer un correctif sans attendre le pipeline : il construit l'image sur son poste, la pousse sur un registre et l'applique sur le cluster.
- Registre utilisé : #cmd[ttl.sh], public, anonyme et à durée de vie limitée (2 h ici) ; aucun identifiant n'est nécessaire, comme pour un registre mal protégé.

#shot("22-t3-build-push.png",
  [Construction locale et push : rien ne l'en empêche],
)

== Refus à l'admission

#shot("23-t3-kubectl-apply.png",
  [#cmd[kubectl apply] refusé par l'API : aucune signature ; aucun Deployment ni pod créé],
)

== Et s'il signe lui-même ?

- Le développeur génère sa propre paire de clés et signe l'image.

#shot("24-t3-own-key.png",
  [Signature présente mais invalide : la clé publique ne correspond pas à celle du pipeline],
)

#success-box([
  Construire et pousser une image reste possible, mais l'API Kubernetes refuse de l'exécuter : seule une signature faite avec la clé privée du pipeline est acceptée, et cette clé n'existe que dans les secrets de la CI.
])

// ═══════════════════════════════════════════
//  T4
// ═══════════════════════════════════════════
= T4 : pipeline complet sur du code conforme

== Pipeline

- Le run #cmd[46167001281] (figure 16) a passé les 8 jobs : secrets, IaC, SAST, SCA, tests, scan d'image, DAST, puis publication, SBOM et signature.
- Le manifeste référence le digest produit et signé par ce run :

```yaml
image: ghcr.io/kacemmathlouthi/batch-tp-devsecops@sha256:890a1cb40a9e487f0b647f2092317f6dce82928be7a060d768a534d22b0eb71d
```

== Déploiement

- Le Secret est déchiffré au moment du déploiement, sans jamais être écrit en clair sur le disque :

```bash
sops decrypt deploy/secret.enc.yaml | kubectl apply -f -
```

#shot("25-t4-apply.png",
  [Déploiement accepté par les deux politiques],
)

#shot("26-t4-running.png",
  [Pod actif sur le digest signé ; rapports Kyverno : 8 règles réussies, 0 échec ; l'application répond],
)

#success-box([
  Déploiement autorisé, SBOM généré et attaché à l'image, pod actif. Les quatre scénarios de validation donnent le résultat attendu.
])

// ═══════════════════════════════════════════
//  SYNTHÈSE
// ═══════════════════════════════════════════
= Synthèse technique

== Vulnérabilités corrigées dans l'IaC

#htable(
  columns: (auto, 1fr, 1fr),
  header: ([Faille], [Risque], [Correction]),
  [Secret en clair dans le dépôt], [toute personne qui lit le dépôt (public) obtient les identifiants], [rotation, chiffrement SOPS/Age, Gitleaks en local et en CI],
  [Conteneur privilégié], [accès aux périphériques et au noyau de l'hôte : une compromission du conteneur devient une compromission du nœud], [#cmd[privileged: false], #cmd[drop: ["ALL"]], seccomp #cmd[RuntimeDefault]],
  [Exécution en #cmd[root]], [un attaquant dans le conteneur a tous les droits sur ses fichiers, et plus de leviers pour s'en échapper], [UID 65532, #cmd[runAsNonRoot], #cmd[allowPrivilegeEscalation: false]],
  [Racine modifiable], [dépôt d'outils ou de binaires modifiés dans le conteneur], [#cmd[readOnlyRootFilesystem], seul #cmd[/app/data] inscriptible],
  [Tag #cmd[:latest]], [l'image exécutée peut changer sans modification du manifeste ; impossible de savoir ce qui tourne], [digest #cmd[sha256] de l'image signée],
  [Ni requêtes ni limites], [un pod peut épuiser le CPU ou la mémoire du nœud], [requêtes et limites CPU/mémoire],
  [Aucune #cmd[NetworkPolicy]], [un pod compromis joint tout le cluster et Internet (exfiltration, mouvement latéral)], [refus par défaut, seul le port 8000 entrant est ouvert],
  [Jeton de service monté], [accès à l'API Kubernetes depuis le conteneur], [#cmd[automountServiceAccountToken: false]],
)

== Pourquoi la CI ne peut pas être contournée

#figure(
  image("diagrams/trust-chain.svg", width: 100%),
  caption: [Chaîne de confiance : seul le chemin qui traverse la CI aboutit à un pod],
)

- La signature est calculée sur le #strong[digest] de l'image, c'est-à-dire sur son contenu : modifier un seul octet de l'image change le digest et invalide la signature.
- La clé privée n'existe que dans les secrets GitHub ; elle n'est utilisée que par le job #cmd[publish], qui ne s'exécute que sur #cmd[main] et seulement si tous les contrôles ont réussi. Être capable de signer revient donc à avoir passé le pipeline.
- Kyverno vérifie la signature avec la clé publique, à l'admission, pour #emph[toute] image du namespace et quel que soit son registre. Une image construite à la main n'a pas de signature (T3) ; une image signée avec une autre clé est refusée de la même façon.
- Kyverno remplace le tag par le digest vérifié : on ne peut pas faire vérifier une image puis exécuter une autre image sous le même tag.
- La seconde politique empêche qu'une image signée soit lancée avec une configuration dangereuse : la signature garantit #emph[ce qui] s'exécute, la politique de durcissement #emph[comment] il s'exécute.
- La signature est aussi enregistrée dans le journal de transparence public Rekor : une signature faite en dehors du pipeline avec la clé volée laisserait une trace.

#warn-box([
  La chaîne repose sur deux secrets : la clé privée Cosign et les droits d'administration du cluster. Qui peut modifier ou supprimer les #cmd[ClusterPolicy] (ou exclure un namespace) peut désactiver le contrôle ; ces droits doivent rester limités à très peu de comptes, et les modifications de politiques passer elles-mêmes par Git et la revue de code.
])

// ═══════════════════════════════════════════
//  CONCLUSION
// ═══════════════════════════════════════════
= Conclusion

== Bilan des tests

#htable(
  columns: (auto, 1.4fr, 1fr, 1fr),
  header: ([Test], [Action], [Contrôle], [Résultat]),
  [T1], [fausse clé AWS, puis clé d'API générique, hook contourné], [hook, push protection, Gitleaks CI], [rejet du commit, du push, échec du pipeline],
  [T2], [#cmd[privileged: true] dans le manifeste], [Trivy + Checkov en CI], [échec avant toute construction d'image],
  [T3], [image construite et poussée à la main, puis signée avec une autre clé], [Kyverno #cmd[verifyImages]], [refus de l'API dans les deux cas],
  [T4], [pipeline complet sur du code conforme], [CI + Cosign + Kyverno], [SBOM généré, image signée, pod actif],
)

== Limites et pistes

- #strong[Kyverno 1.19 et les #cmd[ClusterPolicy]] : elles ne sont plus exécutées par Kyverno 1.20. La migration vers #cmd[ImageValidatingPolicy] et #cmd[ValidatingPolicy] (CEL) permettrait aussi de lire le nouveau format de signature de Cosign 3.
- #strong[Clé longue durée] : une clé Cosign volée permet de signer n'importe quoi jusqu'à sa révocation. La signature #emph[keyless] (OIDC de GitHub Actions et certificat Fulcio éphémère) supprime la clé : Kyverno vérifierait alors l'identité du workflow (dépôt, branche) plutôt qu'une clé.
- #strong[Déploiement] : le cluster Kind est local et injoignable depuis GitHub ; le déploiement est fait à la main avec le digest publié par la CI. Un outil GitOps (Argo CD, Flux) appliquerait le manifeste depuis Git, sans droits d'écriture sur le cluster pour les développeurs.
- #strong[SBOM] : il est produit et signé, mais pas encore exploité. Kyverno peut exiger sa présence (#cmd[attestations] dans #cmd[verifyImages]), et un outil comme Grype ou Dependency-Track peut le réanalyser quand une nouvelle CVE est publiée, sans reconstruire l'image.
- #strong[Gestion des secrets] : SOPS chiffre les secrets dans Git, mais la clé Age privée reste sur le poste de celui qui déploie. Vault ou un opérateur (External Secrets, SOPS operator) permettrait de les injecter dans le cluster sans qu'aucun humain ne les déchiffre.

#info-box([Dépôt], [
  #link("https://github.com/KacemMathlouthi/batch-tp-devsecops")[github.com/KacemMathlouthi/batch-tp-devsecops] : #cmd[.github/workflows/ci.yml], #cmd[deploy/] (manifestes durcis, #cmd[secret.enc.yaml]), #cmd[policies/] (politiques Kyverno, #cmd[cosign.pub]), #cmd[.pre-commit-config.yaml], #cmd[.sops.yaml], #cmd[.gitleaksignore].
])
