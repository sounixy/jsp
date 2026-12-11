# OmeTv Tracker v1.0.0

Outil OSINT / C-SINT autonome pour sessions OmeTV. Un seul `.exe`, aucune installation, aucune dépendance externe.

```
dist\OmeTvTracker.exe
```

Double-clic → serveur local sur `http://127.0.0.1:8765` → UI dans le navigateur.
Données écrites à côté de l'exe, dans `ometv_data\`.

---

## 1. Ce que l'outil fait réellement

| Module | Ce qu'il produit |
|---|---|
| Hook navigateur | capture `RTCPeerConnection`, ICE candidates, SDP local/remote, frames vidéo, audio WebM, config ICE |
| Suivi de skip | nouveau PC ou nouvelle empreinte DTLS = nouveau pair ; l'ancien est fermé, sa fiche archivée, ses recherches annulées |
| Accès réseau du pair | LAN, cellulaire (4G/5G, CGNAT), VPN/proxy, datacenter, chemin TURN — avec les preuves |
| Appareil & box | IP LAN, passerelle probable, IP publique, marque de box déduite, opérateur, nom d'annuaire — email marqué non transmis |
| Hébergeur local | `--host` : proxy HTTP/CONNECT + cache disque, SOCKS5, STUN, DNS — l'outil ne dépend plus d'un service tiers |
| Capture réseau CDP | WebSocket, frames et requêtes — seulement si un port de debug existe (mode `--profile-debug`) |
| **Capture en clair** | enveloppe `TextEncoder`/`TextDecoder` : le JSON du client avant chiffrement, sans toucher à la clé |
| Extraction ICE | IP publique du pair (srflx), IP LAN si exposée, mDNS `.local`, relais TURN |
| Géolocalisation | pays, ville, lat/lon, FAI, AS, timezone, proxy/hosting/mobile, PTR |
| Multi-géo croisée | ip-api + ipwho.is + ipapi.co, vote majoritaire sur la ville |
| RDAP + BGP | bloc réseau officiel, registrant, abuse, préfixe annoncé, AS propriétaire |
| Scan ports | 21 ports TCP courants sur l'IP du pair |
| Empreinte de session | hash stable des candidats → reconnaître la même personne sur deux sessions |
| Forensique frame | décodeur PNG stdlib, dHash/aHash, % de peau, netteté, palette, score de meilleure frame |
| Reverse image | upload auto de la frame vers Yandex + Google Lens, URL de résultats retournée |
| Pivots IP | Shodan, Censys, FOFA, GreyNoise, AbuseIPDB, BGP.he.net, SecurityTrails, Maps, Street View, Wikimapia |
| Pseudo | scan 24 plateformes (GitHub, Reddit, Insta, TikTok, Twitch, Steam, Telegram, VK, Bluesky…) |
| **Moyen de connexion** | sonde les portes OAuth réelles d'OmeTV, détecte le provider dans les frames, ouvre les pivots |
| **Forme du UserId** | décode base64url / hex24 / UUID texte, dit s'il porte un horodatage et un nœud |
| **Chaîne email** | Gravatar (profil + comptes liés), SMTP `RCPT TO`, emailrep.io — verdict par étape |
| **Annuaire OmeTV** | `api.ometv.chat/api/v1/users`, filtre ville, profondeur 150 |
| **Compte OmeTV** | `UserId` du lobby → 16 octets → UUID d'avatar → profil exact, nom, âge, ville, avatar |
| **Chasse au visage** | dHash de l'avatar JPEG (décodeur DC maison) vs dHash de sa frame, distance de Hamming |
| Permutations email | prénom/nom → 210 variantes sur 10 domaines |
| Chaîne identité | pseudo → plateformes, nom → boîtes plausibles, Gravatar pour trancher ; lancé en fond depuis la fiche |
| Contacts réseau | WHOIS port 43 + RDAP + ASN → boîtes du réseau qui l'héberge, classées par nature et fiabilité |
| Dossier personne | structure agrégée par session, avec niveau de certitude par bloc |
| Heure locale | zoneinfo, sinon API de fuseau, sinon longitude — la méthode est affichée |
| Téléphone | 6 pivots (Truecaller, Sync.me, WhatsApp, Telegram…) |
| Recon serveurs | résolution + headers + TLS + STUN binding sur 20 hôtes OmeTV |
| Rapport | Markdown + HTML autonome + JSON complet, horodaté, dossier en premier |

---

## 1bis. La fiche personne — uniquement celui d'en face

L'UI n'affiche qu'une chose : la fiche de la personne en face. Candidats locaux, IP perso et bruit de ta propre machine sont filtrés côté serveur : `add_candidate` retire toute adresse qui apparaît dans tes candidats `local:` ou qui est ton IP publique.

Une fiche apparaît dès qu'il y a **quelque chose à dire** : une connexion, une frame, un moyen de connexion déclaré, un nom, ou une chasse au visage. Pas besoin d'attendre une IP.

La carte signalisation, les hôtes contactés, le hook manuel et le bloc certitude sont derrière la case **technique** dans l'en-tête. Rien n'est supprimé — la capture continue, les données restent dans le JSON et dans le rapport.

**Mise en page dense** : une bande de pastilles en haut (jusqu'à 9 sessions, clic pour basculer), la fiche de la session choisie seule à l'écran, ses blocs en deux colonnes, et tout le reste en accordéons `+/-`. Mesuré : fiche complète — IP, connexion, moyen de connexion, compte OmeTV, identité, annuaire, contacts, visage — **899 px de haut**, sans défilement sur un écran 1080p. Avant : quatre fiches empilées, plusieurs milliers de pixels.

| Champ | Source | Fiabilité |
|---|---|---|
| IP publique du pair | candidats ICE `srflx` de sa description | certaine |
| Type de chemin | `candidate-pair` sélectionné dans `getStats` | certaine |
| Relais TURN utilisé | `remote-candidate.url` du pair sélectionné | certaine |
| Port, protocole | stats pair | certaine |
| RTT, jitter, perte | `candidate-pair` + `remote-inbound-rtp` | certaine, mesure réelle |
| Débit sortant estimé | `availableOutgoingBitrate` | estimation Chrome |
| Résolution / fps reçus | `inbound-rtp` kind=video | certaine |
| Codecs négociés | `codec` stats + `a=rtpmap` de son SDP | certaine |
| Empreinte certificat DTLS | `a=fingerprint` de son SDP | certaine, unique par session |
| ICE ufrag | `a=ice-ufrag` de son SDP | certaine |
| Type de client | déduction depuis l'ordre des codecs | **inférence**, pas certitude |

Forçage de chemin, dans l'ordre : `relay` → il sort par un serveur TURN (tu vois le relais, pas lui) ; `srflx` → P2P direct, tu vois son IP publique ; `host` → réseau local partagé (rare, mDNS).

Les stats sont rafraîchies toutes les 2 s côté page, remontées par le relais de l'extension, fusionnées côté serveur. En cas de `address_hidden: true`, Chrome masque l'adresse dans `getStats` — l'IP reste disponible dans les candidats ICE du SDP, c'est la source primaire.

---

## 2. Lancement

1. Lance `OmeTvTracker.exe`.
2. Clique **extension** dans l'UI, une seule fois : `chrome://extensions` s'ouvre, mode développeur, « Charger l'extension non empaquetée », choisis le dossier affiché.
3. Clique **Chrome** (ou ouvre `ome.tv` toi-même). L'UI `127.0.0.1:8765` se remplit au premier match.

Ton Chrome, ton profil, ta caméra. Aucun `--user-data-dir`, aucun `--remote-debugging-port`, aucun `--disable-*` : la permission caméra déjà accordée à `ome.tv` reste valable, la session reste la tienne, les réglages de confidentialité ne sont pas touchés.

**Ce qui se passe en coulisses**

```
exe
 ├── écrit l'extension dans ometv_data\extension
 ├── ouvre ome.tv dans le Chrome déjà lancé (simple onglet)
 └── l'extension, au document-start :
       bridge.js (monde isolé)  <-- CustomEvent <-- hook.js (monde MAIN)
            └── service worker chrome-extension://
                  └── POST http://127.0.0.1:8765/api/*
```

Le relais passe par le **service worker de l'extension**, pas par un `fetch` de page. Mesuré : depuis une page `https://ome.tv`, un `fetch` vers `127.0.0.1` échoue — même en `mode:"no-cors"`, même avec la permission LNA accordée côté navigateur. Le service worker, lui, a l'origine `chrome-extension://` et une `host_permissions` sur `127.0.0.1` : hors du champ LNA, sans port de debug, sans profil dédié.

Le monde isolé et le monde de la page ne partagent pas leurs variables. Le seul canal fiable entre `bridge.js` et `hook.js` est le DOM : l'extension pose `data-ometv-bridge="1"` sur `<html>`, le hook le lit et se tait sur son `fetch` direct.

Le service worker ne dépend pas du port : il essaie `8765` → `8781`, se verrouille sur celui qui répond, et rescanne si le serveur a bougé. Une réinstallation par port n'existe pas.

**Mode historique, si tu y tiens** : `--profile-debug` (ou `OmeTvTracker.exe --profile-debug --launch`) relance l'ancien chemin — profil dédié + `--remote-debugging-port` + injection CDP. Utile si l'extension est bloquée par une stratégie d'entreprise. Ça rouvre une fenêtre Chrome séparée et redemande la caméra : c'est le compromis, pas le défaut.

Le mode `own` tente quand même `--load-extension` **si Chrome n'est pas déjà lancé**. Chrome 137+ l'ignore (testé sur la v158, headless et fenêtré, avec et sans `--enable-unsafe-extension-debugging`) : l'installation manuelle est la seule voie. Elle prend trente secondes, une fois.

---

## 3. CLI

```
OmeTvTracker.exe                     # serveur + UI + extension + Chrome habituel
OmeTvTracker.exe --no-auto           # UI seulement, pas d'injection
OmeTvTracker.exe --port 9000         # autre port UI
OmeTvTracker.exe --launch            # ouvre ome.tv dans ton Chrome
OmeTvTracker.exe --profile-debug     # ancien mode : profil dedie + port de debug
OmeTvTracker.exe --debug-port 9333   # port de debug (mode --profile-debug)
OmeTvTracker.exe --extension         # installe l'extension (dossier + chrome://extensions)
OmeTvTracker.exe --no-browser        # serveur seul, sans ouvrir l'UI
OmeTvTracker.exe --recon             # recon des serveurs OmeTV
OmeTvTracker.exe --ip 1.2.3.4 --scan # géo + ports d'une IP
OmeTvTracker.exe --sdp capture.txt   # analyse d'un SDP exporté
OmeTvTracker.exe --hook              # hook prêt à coller sur stdout
OmeTvTracker.exe --export            # rapport Markdown
OmeTvTracker.exe --export-html       # rapport HTML autonome, images inline
OmeTvTracker.exe --export-json       # tout le store + signalisation + geocache
OmeTvTracker.exe --ip 1.2.3.4 --deep # RDAP + BGP + multi-geo + ports
OmeTvTracker.exe --purge             # vide le store
OmeTvTracker.exe --host              # heberge proxy, SOCKS5, STUN et DNS sur ce PC
OmeTvTracker.exe --host --host-bind 0.0.0.0    # services joignables depuis le LAN
OmeTvTracker.exe --host --host-ports 0,0,0,0   # ports choisis par l'OS
OmeTvTracker.exe --selftest          # 29 vérifications, sans réseau obligatoire
```

---

## 4. Leur connexion aux serveurs OmeTV — capturée, pas devinée

`--recon` sur une liste de sous-domaines trouvait NXDOMAIN parce qu'il cherchait au mauvais endroit. La capture réseau de la page donne la vraie réponse en 20 secondes :

```
wss://point-of-entry.com/ws        <- signalisation + matchmaking
104.17.252.46   AS13335 Cloudflare
status 101 (Switching Protocols)
```

**Ce que l'outil capture au niveau réseau** — seulement en mode `--profile-debug`, quand un port de debug existe. Dans le mode normal (extension seule), le hook lit la même chose depuis la page : `RTCPeerConnection`, SDP, candidats, frames.

| Événement CDP `Network` | Ce qu'on en tire |
|---|---|
| `Network.webSocketCreated` | endpoint, initiateur, horodatage |
| `Network.webSocketHandshakeResponseReceived` | statut HTTP, en-têtes, cookies de session |
| `Network.webSocketFrameSent` / `Received` | chaque frame, sens, taille, opcode |
| `Network.requestWillBeSent` | toutes les requêtes de la page, avec `postData` |
| `Network.responseReceived` | statut, MIME, par hôte |

### 4bis. Les frames sont chiffrées — et l'outil lit quand même

Mesure sur les frames réelles : entropie de Shannon **7,97 bits/octet** sur la frame sortante de 6 776 octets, 6,80 sur l'entrante de 220. Chiffrement ou compression : le contenu n'est pas lisible sur le fil.

Le client, lui, construit du JSON **avant** de le chiffrer. Le hook enveloppe donc `TextEncoder.prototype.encode` et `TextDecoder.prototype.decode` : tout ce que la page encode et tout ce que le serveur lui rend passe en clair par la fonction. Aucune clé n'est cherchée, aucun chiffre n'est cassé — on prend le texte une fonction plus tôt.

Frames réelles obtenues par ce chemin :

```
IN  {"UserId":"uSvvyjmj3azLC8tQvV7C_w","CreatedAt":"...","InitalAddr":"86.249.98.222","Hmac":"..."}
OUT L{"FirstLogin":true,"UserId":...,"OriginId":1001,"Fingerprint":"01dd...",
       "Fingerprint2":"0295...","Room":"world","Gender":1,"Version":293,
       "VersionCode":293,"ExtraUserData":{...}}
IN  {"Error":5,"Online":399683,"Country":"FR","Details":3}
```

Champs extraits automatiquement : `UserId`, `Gender`, `Country`, `Room`, `Fingerprint`, `Fingerprint2`, `InitalAddr`, `Version`, `Online`, `Error`, `Hmac`, et tout ce qui ressemble à un provider ou un email.

---

## 5. Moyen de connexion — la carte d'authentification

`window.config` de la page, lu en direct, donne les vraies portes :

| Clé de config | Valeur réelle |
|---|---|
| `api_url` | `https://null-point-v2.com` (racine 404, `/api/v1/` → 302 `sign_in`, Rails) |
| `sn_api_url` | `https://api.ometv.chat/api/v1/` |
| `sn_ws_url` | `wss://api.ometv.chat/cable` (ActionCable, GET nu → 400) |
| `fb_login_url` | `https://api.ometv.chat/auth/facebook1` |
| `google_login_url` | `https://api.ometv.chat/auth/google1` |
| `vk_login_url` | `https://api.ometv.chat/auth/vkontakte` |
| `lobby_url` | `wss://point-of-entry.com/ws` |

L'outil ouvre chaque porte sans la suivre (sonde 302) et lit ce qu'elle demande :

| Provider | Statut | `client_id` | `redirect_uri` |
|---|---|---|---|
| Facebook | 302 | `230299907100419` (v21.0) | `https://api.ometv.chat/auth/facebook1/callback` |
| Google | 302 | `405862801829-82i8pv4rme23ng1aamevjeo589c77lva.apps.googleusercontent.com` | `.../google1/callback` |
| VK | 302 | `6841162` | `.../vkontakte/callback` |

Trois portes, trois identifiants clients, vérifiés en direct. **Ce sont les moyens de connexion que leur backend accepte.**

Ensuite, la fiche :

- **détection automatique** — les frames en clair sont passées au crible des marqueurs (`facebook`, `google_id`, `vkontakte`, `apple`, `telegram`, `email`, `phone`…). Si le provider apparaît, il est listé avec son nombre d'occurrences et la mention « vu dans les frames en clair du pair ».
- **déclaration manuelle** — un sélecteur de provider par fiche. Dès qu'il est posé, l'outil dérive les pivots correspondants.
- **pivots Facebook** — recherche par nom, annuaire public, recouvrement par email, page du pseudo, bibliothèque de publicités.
- **forme du UserId** — base64url 22 caractères → 16 octets ; on lit la version UUID. v1 = horodatage + nœud MAC lisibles. v4/v13/opaque = rien à en tirer, et l'outil le dit.
- **chaîne email** — Gravatar (profil, `aboutMe`, comptes liés), SMTP `RCPT TO` (verdict `accepte`/`refuse`/`temporaire`/`bloque`), emailrep.io.

Rien n'est deviné : le provider vient d'une frame ou de la main de l'utilisateur. Le rapport écrit la preuve à côté du résultat.

---

## 6. Annuaire OmeTV — la couche profil que le lobby cache

`api.ometv.chat/api/v1/users` est public. C'est une vraie base de profils, séparée du lobby temps réel.

| Route | Réponse |
|---|---|
| `GET /api/v1/users?limit=50&offset=0` | `{"users":[…],"meta":{}}` |
| `GET /api/v1/users?city_id=264341084` | les profils de cette ville |
| `GET /api/v1/users/<id>` | fiche complète |
| `GET /api/v1/users/<id>/photos` | galerie |
| `GET /api/v1/users/<id>/socials`, `/email` | 404 — non exposé |

Champs d'un profil : `id`, `firstName`, `lastName`, `sex`, `age`, `city`, `cityId`, `country`, `profile_path`, `premium`, `imageCount`, `hasAvatar`, `croppedAvatar`.

**Deux contraintes réelles, mesurées :**

1. **Profondeur anonyme = 150.** `offset + limit ≤ 150` ; au-delà, `422 {"error":"Token is invalid or not set"}`. Toute la pagination est donc bornée à 150 profils, et le filtre `city_id` devient le vrai levier. Si une frame a laissé passer un `Token`/`Hmac`, il est réutilisé et la profondeur devient la sienne.
2. **Cloudflare 429.** L'annuaire punit les rafales : un appel toutes les 1,2 s, cache de 5 min par URL. Si Python reste bloqué (429 sur l'empreinte TLS), l'outil **emprunte le Chrome du tracker** : un onglet, une navigation, lecture du JSON, fermeture. Chrome a la vraie signature TLS et résout le challenge tout seul.

**Table ville → `cityId`** : l'endpoint `cities` ignore `q`/`search` et renvoie toujours les mêmes 5 villes. La table est donc apprise en lisant les profils, puis persistée dans `ometv_data\cache\cities.json` (79 villes après 3 pages, `Paris → 264341084`).

### 6bis. Chasse au visage — sans PIL

Le visage du pair est une frame PNG ; un avatar d'annuaire est un JPEG. Sans Pillow, l'outil décode le JPEG **en ne gardant que les coefficients DC** : le DC d'un bloc 8×8 déquantifié *est* la moyenne du bloc. Résultat : une miniature W/8 × H/8 sans jamais faire d'IDCT, cent fois moins de calcul qu'un décodage complet.

Ce que le décodeur gère : baseline SOF0/SOF1, quant tables 8/16 bits, tables Huffman DC et AC, **saut des AC** (obligatoire, sinon le lecteur de bits se décale dès le premier bloc), bourrage `FF00`, marqueurs de restart, flux tronqué (padding à zéro) et en-tête tronqué (refus propre).

Puis dHash 64 bits identique à celui des frames, et distance de Hamming :

| Distance | Lecture |
|---|---|
| 0–6 | correspondance visuelle forte |
| 7–10 | moyenne — à ouvrir |
| 11–14 | faible — piste |

Mesures réelles : 20/20 avatars décodés, ~720 ms/image, 0 échec sur 150 profils, **graine retrouvée à distance 0** en 2,4 s sur une ville.

Un résultat n'est **pas** une identité : c'est une correspondance visuelle à ouvrir à la main. Le rapport l'écrit comme ça.

### 6ter. Jointure exacte — le UserId du lobby *est* le profil

C'est la réponse directe à « avec quel compte il se connecte ». Pas besoin du visage, pas besoin du pseudo.

Le lobby transmet un `UserId` de 22 caractères base64url. Décodé : 16 octets. L'avatar d'annuaire vit à cette adresse :

```
cdn.ometv.chat/uploads/users/<uuid>/thumb_<horodatage>.jpg
```

Le `<uuid>` de l'URL, une fois ses tirets retirés, est **exactement** ces 16 octets. Vérifié en aller-retour :

```
feffad5b-7940-4bdd-8e4d-9053f6392164
  -> base64url : _v-tW3lAS92OTZBT9jkhZA   (22 car)
  -> retour    : feffad5b-7940-4bdd-8e4d-9053f6392164
```

Donc : `UserId` du pair → 16 octets → index des profils déjà vus → profil. Quand la clé est dans l'index, le profil **est** le sien — pas « ressemble à », pas « probable ». Quand elle n'y est pas, l'outil le dit aussi (`absent-index`) et propose de balayer sa ville pour remplir l'index ; ensuite la jointure devient exacte.

Trois états, jamais confondus :

| Statut | Signification |
|---|---|
| `exact` | le profil est trouvé par l'identifiant, sans ambiguïté |
| `absent-index` | l'identifiant est valide mais absent de l'index — balaie sa ville |
| `sans-identifiant` | aucune frame `UserId` encore capturée |

Ce que ça donne dans la fiche : un bloc **COMPTE OmeTV — JOINTURE PAR ID** avec nom, âge, sexe, ville, lien de profil, avatar, et la mention de méthode. Le même bloc part dans les rapports HTML et Markdown, avec le balayage et la progression de l'index.

**Ce que la jointure ne dit pas** : le provider de connexion (Facebook / Google / VK). Le `UserId` identifie le profil, pas la porte d'entrée. Le bloc « moyen de connexion » le dit alors explicitement — « Compte enregistré #510252508 · provider non transmis » — au lieu d'afficher « Invité » à côté d'un profil trouvé.

### 6quater. Un skip ferme l'ancien pair — la fiche suit le nouveau

Le pair change sans que la page se recharge. Deux signaux le disent, et l'outil écoute les deux :

| Signal | Ce que le hook envoie | Effet serveur |
|---|---|---|
| Nouveau `RTCPeerConnection` | `pc` avec un identifiant neuf (`pc3-k2m9`) | l'ancienne session de cet onglet est fermée, la nouvelle prend le premier plan |
| Même PC réutilisé | `sdp` distant avec un autre `a=fingerprint` / `a=ice-ufrag` | rotation : nouvelle session `pc3-k2m9~2`, l'ancienne fermée |

Chaque message porte un identifiant d'onglet (`pg…`, posé par le hook à `document_start`). C'est lui qui relie un skip à la session précédente — sans lui, un onglet rouvert passerait pour un nouveau pair.

Quand la bascule se fait :

- la session précédente reçoit `closed_at`, `closed_reason: "skip"`, `cancelled: true` ;
- les résultats de fond encore en vol (annuaire, visage, identité, email, reverse) sont **jetés** à l'arrivée au lieu d'être écrits sur le nouveau ;
- le `UserId` du pair précédent est effacé de la capture en clair — le nouveau démarre sans identité héritée ;
- l'ancienne fiche sort de la bande de pastilles et du rendu ; elle reste dans le `state.json` et dans les exports (archive), mais ne se mêle plus à la personne en face.

Vérifié de bout en bout dans un vrai Chrome sur `ome.tv`, hook réel injecté, deux matchs puis un skip :

```
match 1  pc1-0f8jcu   IP 198.51.100.7   UserId _v-tW3lAS92OTZBT9jkhZA
skip     pc2-p1z58z   IP 198.51.100.8   UserId uSvvyjmj3azLC8tQvV7C_w
         -> pc1 ferme (closed_reason=skip), UserId du pair 1 efface
meme pc  pc2-p1z58z~2 IP 198.51.100.9   UserId (aucun, en attente)
         -> pc2 ferme, fiche precedente archivee
```

Une trame tardive de l'ancien PC (stats, frame, ICE) est archivée avec lui : elle ne peut pas ramener sa fiche au premier plan. Testé aussi.

### 6quinquies. Comment son appareil entre : le transport, pas le compte

La question « comment il se connecte » a deux réponses distinctes : la porte (compte Facebook/Google/VK, section 6ter) et le tuyau (Wi-Fi, 4G, VPN, datacenter). Le tuyau se lit dans les candidats ICE et la géoloc IP, pas dans le compte.

| Signal | Ce qu'il dit | Certitude |
|---|---|---|
| `host` en 192.168/10/172.16 dans son SDP | sa machine a un réseau local : box, Wi-Fi ou Ethernet | forte |
| `host` en `<uuid>.local` | idem, IP masquée par Chrome (mDNS) | forte |
| **aucun** candidat `host` | pas de LAN exposé : accès direct mobile ou réseau public | moyenne |
| `srflx` dans `100.64.0.0/10` | CGNAT opérateur : 4G/5G quasi certain | forte |
| `mobile: true` (ip-api) | opérateur cellulaire | probable |
| `proxy: true` | VPN ou proxy déclaré | forte |
| `hosting: true` | datacenter / VPS : sortie par une machine distante | forte |
| paire active en `relay` | TURN : NAT strict ou réseau mobile, l'adresse directe ne passe pas | forte |
| `as_holder` / `isp` | opérateur de sortie nommé | indicatif |

Le verdict est un seul mot — `lan`, `cellular`, `vpn`, `datacenter`, `direct`, `unknown` — plus une liste de preuves, chacune lisible. Exemple réel mesuré en test :

```
reseau local derriere une box - Wi-Fi ou Ethernet   (probable)
candidat host LAN annonce par sa machine (192.168.1.24)
1 candidat(s) srflx : NAT traverse
candidats host 1 - srflx 1 - relay 0 - LAN 192.168.1.24
```

Et un partage de connexion se voit : `cellular` + candidat LAN donne « cellulaire avec partage de connexion (hotspot ou box 4G) ».

**Ce que ça ne peut pas dire** : Wi-Fi contre Ethernet — le type d'interface ne quitte jamais son appareil ; le modèle du téléphone ; l'OS, sauf indice indirect par les codecs négociés (`client` de la fiche). Ces trois-là sont écrits comme inconnus, pas devinés.

### 6sexies. Appareil, box, identité : ce que la connexion donne vraiment

Question posée : la box, l'opérateur, l'IP du routeur, l'IP de l'appareil, l'email, le nom. Voilà ce qui sort de la connexion seule, champ par champ, avec la source et le niveau de preuve.

| Champ demandé | Ce que l'outil sort | Source | Statut |
|---|---|---|---|
| IP de l'appareil | `192.168.1.24` | candidat `host` dans son SDP, ou `raddr` d'un `srflx` | certaine si présente |
| IP de l'appareil (Chrome récent) | `<uuid>.local` | mDNS : Chrome masque l'IP LAN | certaine, mais pas une IP |
| IP du routeur (côté Internet) | IP publique de sa box | candidat `srflx` (STUN) | certaine |
| IP du routeur (côté LAN) | `192.168.1.1` | déduite du /24 de son IP LAN | **probable** |
| Opérateur | `Orange SAS` / ASN | géoloc IP + RDAP | certaine |
| Box Wi-Fi | `Livebox (Orange)` | déduite du FAI et du PTR | **probable** |
| SSID Wi-Fi | *non transmis* | aucun protocole WebRTC ne le porte | impossible |
| Modèle de box | *non transmis* | idem | impossible |
| Prénom / nom | `Dylan`, âge, ville | profil d'annuaire joint par `UserId` (section 6ter) | certaine si profil public indexé |
| Email | *non transmis* | aucune trame OmeTV ne le porte | impossible par la connexion |

La règle est écrite dans le code comme dans la fiche : ce qui est déduit est étiqueté `probable`, ce qui n'est jamais transmis est écrit `non transmis`. Pas de case remplie au hasard.

Le bloc **APPAREIL & BOX** affiche : `IP LAN - passerelle probable - marque` en résumé, puis les preuves ligne par ligne (IP LAN, IP publique, PTR, opérateur, box déduite, passerelle, IPv6), le nom d'annuaire quand la jointure est exacte, et la ligne email en `non transmis`. Les rapports HTML et Markdown portent la même section.

Exemple mesuré en test :

```
APPAREIL & BOX
192.168.1.24 - box inconnue - 8.8.8.8
appareil 192.168.1.24 - passerelle 192.168.1.1
IP LAN de son appareil : 192.168.1.24 (candidate host) | IP publique de sa box : 8.8.8.8
```

Et avec un FAI français reconnu : `192.168.1.24 - Livebox (Orange) - 90.x.x.x`, passerelle `192.168.1.1`, PTR `*.abo.orange.fr` marqué « ligne résidentielle probable ».

**Pourquoi l'email et le nom ne sortent pas de la connexion** : OmeTV transmet un `UserId`, un genre, un pays, un âge déclaré, parfois un pseudo. Le profil d'annuaire associé contient prénom, âge, ville, avatar — jamais d'adresse mail. Tout le reste demande un pivot externe (nom → Gravatar/SMTP, pseudo → plateformes), et c'est déjà dans l'outil, mais ce n'est plus « juste la connexion ».

### 6septies. Le PC devient l'hébergeur : proxy, SOCKS5, STUN, DNS

Quand quelque chose doit être servi, le PC le sert. `--host` démarre quatre services locaux et un cache disque, sans dépendre d'un tiers :

| Service | Défaut | Rôle | Preuve dans l'outil |
|---|---|---|---|
| Proxy HTTP/CONNECT | `8899` | le navigateur ou les pivots sortent par la machine ; chaque hôte est journalisé ; les GET `http` sont gardés et resservis | `--selftest` [29] : miss, coupure de l'amont, hit depuis le cache |
| SOCKS5 | `8898` | même rôle pour les clients qui ne parlent pas HTTP | [29] : poignée de main, CONNECT, réponse traversée |
| STUN | `3478` | répond aux binding requests (XOR-MAPPED-ADDRESS, RFC 5389) | [29] : tid renvoyé, attribut `0x0020` présent |
| DNS | `5353` | relaie et journalise les résolutions ; répond en local pour `host.local`, `tracker.local`, `stun.local`, `proxy.local` | [29] : A `127.0.0.1`, ANCOUNT=1 |

```bat
OmeTvTracker.exe --host                 :: 127.0.0.1, ports par défaut
OmeTvTracker.exe --host --host-bind 0.0.0.0   :: accessible depuis le LAN
OmeTvTracker.exe --host --host-ports 0,0,0,0  :: ports choisis par l'OS
OmeTvTracker.exe --host --host-ports 8899,8898,3478,5353
```

**Le cache est la partie qui compte.** Une réponse `http://` en 200, JSON/texte/JS, ≤ 4 Mo, est écrite dans `ometv_data\cache\proxy\` (15 min de fraîcheur). Si l'amont tombe, la même URL ressort du disque avec `X-Host-Cache: hit` et son âge en secondes. Testé en coupant le serveur d'origine : la deuxième requête rend le corps exact, sans réseau.

**https n'est pas mis en cache** : le proxy ouvre le tunnel `CONNECT` et le laisse chiffré. Il journalise l'hôte et le volume, jamais le contenu. C'est écrit dans le statut, pas caché dans une note.

**DNS** : les résolveurs système sont lus dans le registre (`NameServer`, `DhcpNameServer`), avec `1.1.1.1` / `9.9.9.9` en secours ; réponses gardées 60 s ; un amont mort donne un `SERVFAIL` immédiat au lieu d'un client pendu. Les noms locaux évitent d'écrire `127.0.0.1` dans un PAC ou une config STUN.

**Dans l'UI**, bouton `héberger` et panneau `HÉBERGEUR LOCAL` : état des quatre services, port réel, entrées de cache, hits, et les dernières lignes du journal. `GET /api/host` renvoie la même chose en JSON, `POST {"action":"start"|"stop"|"restart"}` pilote la pile, `GET /proxy.pac` sert le PAC prêt pour Chrome.

```
actif  proxy 22075  socks 22076  stun 52525  dns 52526  cache 3 / 1 hits
21:24:27 proxy GET http://127.0.0.1:22075/stub.json -> 200, 36 o
21:24:27 dns host.local -> 127.0.0.1 (local)
```

Limites assumées : pas d'authentification sur le proxy (d'où le bind `127.0.0.1` par défaut) ; un port < 1024 demande les droits administrateur, les défauts sont choisis au-dessus ; le cache ne couvre que `http` en GET.

---

## 7. Forensique des frames — le visage, mesuré

Chaque frame PNG reçue passe dans un décodeur PNG écrit en stdlib pure (zlib + défiltrage Sub/Up/Average/Paeth, RGB/RGBA/gris/palette), puis :

| Mesure | Calcul | À quoi ça sert |
|---|---|---|
| **dHash 64 bits** | gradient horizontal sur 9×8 niveaux de gris | reconnaître la même personne entre deux sessions, dédupliquer |
| **aHash 64 bits** | seuil sur la moyenne 8×8 | second point de comparaison |
| **peau %** | règle YCbCr (Cb 77–127, Cr 133–173, luma > 40) | présence probable d'un visage vs décor |
| **netteté** | écart moyen entre pixels voisins 32×32 | écarter les frames floues (mouvement) |
| **palette** | histogramme 4 bits/canal, top 5 | teinte dominante, cohérence de session |
| **score** | netteté × bonus visage × facteur résolution | choisir la meilleure frame pour le reverse image |

La meilleure frame de chaque session est marquée `[meilleure]` dans le rapport HTML, et son dhash est stocké : deux sessions avec un hamming ≤ 3 sur le dhash, c'est la même personne qui est repassée.

---

## 8. Renseignement IP profond

Quatre sources en parallèle :

- **multi-géo** — `ip-api`, `ipwho.is`, `ipapi.co` croisés. Désaccord sur la ville = ville incertaine, pas un bug ; le champ `consensus_city` porte le vote majoritaire.
- **RDAP** (`rdap.org`) — bloc réseau officiel, entité registrante, contact abuse, dates d'enregistrement et de modification.
- **BGP** (`RIPEstat`) — préfixe annoncé et AS propriétaire avec son nom d'opérateur.
- **PTR + scan de ports + pivots** — reverse DNS, 21 ports, et la liste de liens (Shodan, Censys, ipinfo, AbuseIPDB).

---

## 9. Du visage au compte — la chaîne qui marche

**Étage réseau — ce que sa connexion révèle**

| Levier | Ce que ça sort | Force |
|---|---|---|
| Candidat ICE `srflx` | son IP publique | certaine |
| geo + multi-géo | pays, ville, FAI, AS, coordonnées | fiable à l'échelle ville |
| WHOIS 43 / RDAP / AS | `netname`, bloc, titulaire, boîtes abuse | certaine, mais c'est le réseau |
| heure locale | fuseau + heure chez lui (zoneinfo → API → longitude) | exacte si API, approximative sinon |
| ports | 21 ports TCP sur son IP | indicative |

**Étage personne**

- **moyen de connexion** — les portes OAuth d'OmeTV, le provider détecté ou déclaré, les pivots.
- **visage → annuaire** — dHash de sa frame contre les avatars JPEG de sa ville, 150 profils.
- **pseudo → plateformes** — 24 sites, avec un filtre qui exige que le pseudo apparaisse dans la page. Un site qui répond 200 sur n'importe quelle URL est `ambigu`, pas `present`.
- **nom → boîtes plausibles** — 210 permutations sur 10 domaines, les 24 plus plausibles contrôlées sur Gravatar. Un avatar existant veut dire « cette boîte est utilisée avec Gravatar » — pas « elle appartient à la personne en face ». Le rapport écrit exactement ça.
- **email → chaîne** — Gravatar, SMTP, emailrep : trois verdicts indépendants.

Chaîne réelle : `match → IP → FAI + ville → frames en clair → moyen de connexion → frame → dHash → annuaire de sa ville → profil candidat → pseudo → 24 plateformes → email vérifié`.

---

## 10. Ce que la couche compte ne donne pas

- **Aucun email personnel ne transite par OmeTV.** Le protocole ne transporte pas ce champ. Un email trouvé vient d'une permutation, d'un WHOIS, ou d'un profil public — jamais du lobby.
- **L'UserId du lobby n'est pas l'id de l'annuaire.** `uSvvyjmj3azLC8tQvV7C_w` est un identifiant opaque de 16 octets ; l'annuaire utilise des entiers (`510252508`). Aucune jointure directe. Le seul pont est le visage, le pseudo affiché ou le nom.
- **`/socials` et `/email` répondent 404.** L'API ne sert pas les comptes liés.
- **La profondeur anonyme est 150.** Une ville est un échantillon, pas une population.

Ces quatre phrases sont dans le rapport, à côté des résultats. Elles évitent de confondre une piste avec une preuve.

---

## 11. Limites honnêtes du hook

- **Canal** : une page publique ne peut plus poster vers `127.0.0.1` (Local Network Access). Le hook passe par le service worker de l'extension ; le mode « coller dans la console » ne remonte rien sur Chrome récent. L'extension doit être installée une fois.
- **Extension** : Chrome ignore `--load-extension` sur une instance déjà lancée, et le refuse sur le profil par défaut dans les versions récentes. D'où l'installation manuelle via `chrome://extensions` — une fois, ensuite c'est automatique.
- **mDNS** : Chrome masque les IP LAN derrière `<uuid>.local`. Les candidats `srflx` gardent l'IP publique.
- **TURN relay** : si le pair est derrière un TURN, tu vois l'IP du relais, pas la sienne.
- **Reverse image** : un visage inconnu sans présence web ne donne rien. Taux réel : faible sur des inconnus, élevé sur les profils qui se montrent ailleurs.
- **Pseudo** : beaucoup de sites renvoient 403/429 aux requêtes automatisées (Reddit, Steam, DeviantArt). Marqués `bloque` — pas `absent`.
- **Ports** : 21 ports, timeout 0,9 s. Ne pas confondre « fermé » et « filtré ».
- **Annuaire** : 429 Cloudflare possible après une rafale ; le fallback Chrome prend le relais, sinon patienter.

---

## 12. Audio → texte (optionnel)

```
ffmpeg -i ometv_data\audio\audio_xxx.webm -ar 16000 -ac 1 voix.wav
whisper voix.wav --model medium --language fr --output_format txt
```
`ffmpeg` et `whisper` (openai-whisper) à installer séparément. Le WebM par défaut est de l'Opus mono, 8 s, largement suffisant pour une phrase.

---

## 13. Build depuis les sources

```
build.bat
```

Double-clic suffit. Le script est autonome sur un PC Windows 10/11 vierge :

| Situation | Ce que `build.bat` fait |
|---|---|
| Python 3.9+ présent | le trouve via `py`, `python`, `python3`, puis `%LOCALAPPDATA%\Programs\Python`, `%ProgramFiles%\Python3*`, `C:\Python3*` |
| Python absent | l'installe via winget (`Python.Python.3.12`), puis le retrouve dans les dossiers standards |
| Python trop vieux | s'arrête avec la version trouvée et la version minimale |
| pip absent | `ensurepip --upgrade` |
| PyInstaller absent | `pip install --upgrade pyinstaller`, repli `--user` si le global est refusé |
| winget absent | message clair avec le lien python.org, code de sortie 1 |

Options :

```
build.bat                   build + selftest, pause finale (double-clic)
build.bat --no-pause        pour un script ou une CI
build.bat --no-install      n'installe rien, échoue proprement si un outil manque
build.bat --no-selftest     compile seulement
build.bat --port 8810       port du selftest (défaut 8802)
build.bat --help
```

Le selftest du binaire est lancé automatiquement : un binaire qui ne passe pas le test n'est pas annoncé comme prêt (code retour 1). Le fichier est écrit en CRLF, obligatoire pour que `goto` et les labels fonctionnent sous `cmd`.

Le `build.bat` est déjà en mode compact : `--optimize 2` plus une liste d'exclusions stdlib prouvées inutilisées (tkinter, unittest, asyncio, sqlite3, logging, xml, csv, decimal, inspect, difflib…). Équivalent en une ligne :

```
python -m pip install pyinstaller
python -m PyInstaller --onefile --clean --noconfirm --optimize 2 ometv_tracker.py
```

Résultat : `dist\OmeTvTracker.exe`, **9 448 313 octets** au dernier build (le chiffre varie de quelques centaines d'octets d'une compilation à l'autre), un seul fichier, stdlib uniquement.

### 13bis. Où partent les 9,45 Mo — et ce qui reste à couper

| Poste | Octets | Compressible ? |
|---|---|---|
| `python315.dll` | 3 106 818 | non — c'est l'interpréteur |
| `libcrypto-3.dll` | 2 087 419 | non — OpenSSL, obligatoire pour HTTPS |
| `libssl-3.dll` + `_ssl.pyd` | 561 340 | non |
| `PYZ.pyz` (stdlib compilée) | 1 417 413 | oui, par exclusion — déjà fait |
| `base_library.zip` | 377 709 | oui, partiellement |
| code de l'outil | 425 000 | non |
| divers `.pyd` + CRT | ~600 000 | marginal |

Les trois premiers postes font **5,7 Mo** et ne se touchent pas. Le reste a été réduit de 678 Ko en excluant les modules inutilisés et en désactivant les docstrings (`--optimize 2`). Descendre plus bas demande UPX — qui casse régulièrement les DLL CPython et fait gagner ~30 % sur un binaire qui doit rester stable. Pas fait.

Vérification après build :

```
dist\OmeTvTracker.exe --selftest      -> 29/29, SELFTEST OK
```


---

## 14. Dépannage

| Symptôme | Cause | Fix |
|---|---|---|
| `ext OFF` | extension pas installée, ou onglet jamais rechargé | bouton **extension**, puis recharge `ome.tv` |
| Deux fenêtres Chrome | ancien mode `--profile-debug` | relance sans ce drapeau |
| UI vide, sessions 0 | page ome.tv pas encore matchée | attends un match, le hook est déjà posé |
| Pas d'IP pair | pair en TURN | normal, candidat étiqueté `relay` |
| Géoloc fausse | IP du FAI / CGNAT | normal, limite de la source |
| `absent-index` sur le compte | profil jamais vu dans l'annuaire | bouton **résoudre le compte** (balaie sa ville) |
| `annuaire bloque par Cloudflare` | 429 sur l'empreinte TLS de Python | attendre, ou lancer le Chrome du tracker (fallback auto) |
| Annuaire `422 Token is invalid` | `offset+limit > 150` | filtre ville, ou laisser l'outil borner |
| `aucune frame nette a comparer` | capture pas encore passée | laisser tourner pendant le match |
| Chasse au visage : 0 résultat | 150 profils seulement, ou avatar absent | élargir la ville, baisser le seuil à 16 |
| `--recon` tout NXDOMAIN | sous-domaine inexistant, pas une erreur | le rapport le dit, c'est le résultat |
| Frames dhash `0` | image uniforme (écran noir, mur) | normal, `sharpness` vaut 0 aussi |
| Port occupé | ancienne instance | `--port 9000` |

---

## 15. Fichiers produits

```
ometv_data\
  sessions\state.json       état complet des sessions (dossier par session)
  frames\frame_*.png        frames vidéo capturées
  audio\audio_*.webm        audio des matchs
  reports\rapport_*.md      rapport Markdown, dossier en premier
  reports\rapport_*.html    rapport HTML autonome, images inline
  reports\rapport_*.json    dump complet + signalisation + geocache
  reports\auth_*.json       carte des portes OAuth + annuaire + cable
  reports\recon_*.json      recon serveurs
  cache\geo.json            cache géo (évite le rate limit ip-api)
  cache\cities.json         table ville -> cityId apprise
  cache\uuids.json          index UserId -> profil (jointure exacte)
  extension\                hook.js, bridge.js, sw.js, manifest.json
```

Rate limit ip-api : 45 requêtes/minute en gratuit. Le cache absorbe tout ; chaque IP n'est interrogée qu'une fois.

L'index `uuids.json` grossit à chaque page d'annuaire lue : une entrée par profil vu, plafonné à 60 000. C'est lui qui rend la jointure exacte pour les matchs suivants.

---

## 16. Routes internes de l'UI

| Route | Rôle |
|---|---|
| `GET /api/state` | état complet + dossiers par session |
| `POST /api/identity` | prénom/nom/pseudo → chaîne identité en fond |
| `POST /api/provider` | moyen de connexion déclaré → pivots |
| `POST /api/email` | lance la chaîne email en fond |
| `POST /api/email/check` | Gravatar + SMTP + emailrep, en direct |
| `POST /api/auth` | portes OAuth + annuaire + ActionCable (cache) |
| `POST /api/directory` | recherche par prénom + ville dans l'annuaire |
| `POST /api/facehunt` | dHash de sa frame contre les avatars de sa ville |
| `POST /api/account` | UserId → profil d'annuaire, via balayage de sa ville |
| `POST /api/export/html\|json` | rapport autonome / dump complet |
| `POST /api/enrich` | RDAP + BGP + multi-géo sur une IP |
| `POST /api/purge` | vide le store |

Toutes les réponses portent `Cache-Control: no-store` : l'UI est un seul document inline, une copie en cache servirait une version morte du script.
