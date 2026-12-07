<<<<<<< HEAD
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
| Capture réseau CDP | chaque WebSocket, chaque frame, chaque requête de la page — endpoint réel de signalisation |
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
| Email | Gravatar (présence réelle via hash MD5), HIBP, dorks, GitHub code search |
| Permutations email | prénom/nom → 210 variantes sur 10 domaines |
| Chaîne identité | pseudo → plateformes, nom → boîtes plausibles, Gravatar pour trancher ; lancé en fond depuis la fiche |
| Contacts réseau | WHOIS port 43 + RDAP + ASN → boîtes du réseau qui l'héberge, classées par nature et fiabilité |
| Dossier personne | structure agrégée par session, avec niveau de certitude par bloc |
| Heure locale | zoneinfo, sinon API de fuseau, sinon longitude — la méthode est affichée |
| Téléphone | 6 pivots (Truecaller, Sync.me, WhatsApp, Telegram…) |
| Recon serveurs | résolution + headers + TLS + STUN binding sur 20 hôtes OmeTV |
| Rapport | Markdown + HTML autonome + JSON complet, horodaté |

---

## 1bis. La fiche personne — uniquement celui d'en face

L'UI n'affiche qu'une chose : la fiche de la personne en face. Candidats locaux, IP perso et bruit de ta propre machine sont filtrés côté serveur : `add_candidate` retire toute adresse qui apparaît dans tes candidats `local:` ou qui est ton IP publique.

La carte signalisation, les hôtes contactés et le hook manuel ne sont plus visibles : la case **technique** dans l'en-tête les révèle. Rien n'est supprimé — la capture continue et les données restent dans le JSON et dans le rapport.

Ce que la fiche pair contient, et d'où ça vient :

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

Les stats sont rafraîchies toutes les 2 s côté page, remontées par le binding, fusionnées côté serveur. En cas de `address_hidden: true`, Chrome masque l'adresse dans `getStats` — l'IP reste disponible dans les candidats ICE du SDP, c'est la source primaire.

---


1. Lance `OmeTvTracker.exe`.
2. Il ouvre son propre Chrome (profil dédié) sur `ome.tv`, **hook déjà injecté**.
3. L'UI `127.0.0.1:8765` se remplit toute seule au premier match.

Rien à coller, rien à activer. Le hook est posé au `document-start`, avant le JS de la page, et se réinstalle à chaque chargement, reload et navigation.

**Ce qui se passe en coulisses**

```
exe
 ├── écrit l'extension dans ometv_data\extension   (fallback, versions anciennes)
 ├── lance Chrome --remote-debugging-port=9222 --user-data-dir=<profil dédié>
 └── boucle toutes les 3 s :
       /json/list  ->  toute page ome.tv
            └── WebSocket CDP
                  ├── Runtime.addBinding("__omeTvTrackerSend")
                  ├── Page.addScriptToEvaluateOnNewDocument(hook)
                  └── Runtime.evaluate(hook)
```

Le canal de remontée est `Runtime.bindingCalled` — un binding CDP, pas un `fetch`. C'est le point critique : Chrome récent bloque les requêtes d'une page publique vers `127.0.0.1` (Local Network Access), donc un hook qui poste en `fetch` depuis la console rend le silence. Le binding, lui, passe par le socket de debug et ignore CSP et LNA. Validé sur Chrome 158 : frame PNG de 235 Ko transmise intacte.

À chaque navigation, `Runtime.executionContextCreated` déclenche la repose du binding et la réinjection du hook. Tu peux recharger `ome.tv` autant que tu veux, ça recolle tout seul.

**Si tu préfères ton Chrome habituel** — impossible d'y injecter sans le lancer nous-mêmes : Chrome refuse le debug distant sur le profil par défaut depuis la v136. Le profil dédié est donc obligatoire, mais il est propre, persistant et sans conflit avec ton navigateur perso.

**Mode manuel (anciens Chrome uniquement)** : bouton *Copier le hook*, `F12` → Console → coller. Sur Chrome récent ce chemin ne remonte rien — LNA bloque.

---

## 3. CLI

```
OmeTvTracker.exe                     # serveur + UI + injection auto + Chrome
OmeTvTracker.exe --no-auto           # UI seulement, pas d'injection
OmeTvTracker.exe --port 9000         # autre port UI
OmeTvTracker.exe --debug-port 9333   # autre port de debug Chrome
OmeTvTracker.exe --launch            # lance/se relance le Chrome OmeTv
OmeTvTracker.exe --extension         # ecrit l'extension et affiche son chemin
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
OmeTvTracker.exe --selftest          # vérifie parseurs, STUN, CDP, UI
```

---

## 4. Réalité technique — compte, appareil, email

Question posée : *« se connecter aux serveurs OmeTV pour retrouver le compte sur lequel la personne est connectée, son appareil et son adresse mail »*.

Réponse de terrain, vérifiée par `--recon` :

- `api.ome.tv`, `ws.ome.tv`, `stun.ome.tv`, `turn.ome.tv` → **NXDOMAIN**. OmeTV n'expose pas de sous-domaines d'API sous `ome.tv` — la vraie signalisation est sur `point-of-entry.com` (voir §4bis).
- `ome.tv` et `cdn.ome.tv` → 200 derrière Cloudflare (AS13335). Stack : statique + Cloudflare, pas d'endpoint de compte public.
- OmeTV est un chat **invité** : le handshake WebSocket transporte un identifiant de session éphémère, pas un compte. Il n'existe aucune couche d'authentification à interroger — donc aucun « appareil », « nom d'appareil » ni « email » à récupérer. Ces champs n'existent pas dans le protocole. Ce n'est pas un verrou, c'est une absence de colonne dans la base.

Ce que la couche réseau donne vraiment, et qui suffit à identifier quelqu'un :

1. **IP publique du pair** — dans les candidats ICE `srflx` de sa description. C'est de la donnée réseau réelle, pas une inférence.
2. **Géolocalisation FAI** — l'adresse est souvent celle du FAI, pas du domicile (CGNAT, mobile). Précision ville, pas rue.
3. **Empreinte de session** — les fondations/priorités ICE d'un client sont stables. Deux sessions avec la même empreinte = même machine, même navigateur.
4. **Frame vidéo** — le visage. C'est le pivot le plus direct vers une identité : reverse image.
5. **Audio** — la voix. WebM 8 s par match, à passer dans `whisper` en local (nom du modèle requis, voir §6).
6. **Ports ouverts / PTR / Shodan** — si l'IP est un serveur (VPN, VPS, résidentiel en port forwarding), le profil services donne le contexte.

Chaîne réelle : `match → IP → FAI + ville → Shodan/PTR → frame → reverse image → visage → pseudo → 24 plateformes → email par permutation → Gravatar/HIBP`.

C'est la chaîne complète. Elle est dans l'outil, elle tourne.

---

## 4bis. Leur connexion aux serveurs OmeTV — capturée, pas devinée

`--recon` sur une liste de sous-domaines trouvait NXDOMAIN parce qu'il cherchait au mauvais endroit. La capture réseau de la page donne la vraie réponse en 20 secondes :

```
wss://point-of-entry.com/ws        <- signalisation + matchmaking
104.17.252.46   AS13335 Cloudflare
status 101 (Switching Protocols)
```

Tout le stack est derrière Cloudflare — `ome.tv`, `cdn.ome.tv`, `pages.ome.tv`, `video-delivery.x-point-of-entry.com` résolvent tous vers des plages Cloudflare. L'endpoint de signalisation n'est pas un sous-domaine d'`ome.tv` : c'est `point-of-entry.com`. C'est pour ça qu'aucune énumération de sous-domaines ne le trouvait.

**Ce que l'outil capture, par CDP `Network` :**

| Événement CDP | Ce qu'on en tire |
|---|---|
| `Network.webSocketCreated` | endpoint, initiateur, horodatage |
| `Network.webSocketHandshakeResponseReceived` | statut HTTP, en-têtes, cookies de session |
| `Network.webSocketFrameSent` / `Received` | chaque frame, sens, taille, opcode |
| `Network.requestWillBeSent` | toutes les requêtes de la page, avec `postData` |
| `Network.responseReceived` | statut, MIME, par hôte |

**Le protocole est chiffré.** Mesure sur les frames réelles : entropie de Shannon 7,97 bits/octet sur la frame sortante de 6 776 octets, 6,80 sur l'entrante de 220. Une entropie proche de 8 signifie chiffrement ou compression : le contenu n'est pas lisible sans la clé de session, et l'outil le dit au lieu de prétendre le contraire. Les frames JSON en clair — s'il y en a — sont décodées et leurs champs `id`, `peerId`, `sessionId`, `country`, `gender`, `token`, `sdp`, `ice` extraits automatiquement.

Ce que ça donne concrètement : le chemin réseau réel, l'endpoint exact, la taille et le rythme du handshake, les hôtes contactés avec leur compteur de requêtes. C'est la carte de sa connexion.

---

## 4ter. Forensique des frames — le visage, mesuré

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

## 4quater. Renseignement IP profond

Au-delà du geo simple, `--enrich` lance quatre sources en parallèle :

- **multi-géo** — `ip-api`, `ipwho.is`, `ipapi.co` croisés. Désaccord sur la ville = ville incertaine, pas un bug ; le champ `consensus_city` porte le vote majoritaire.
- **RDAP** (`rdap.org`) — bloc réseau officiel, entité registrante, contact abuse, dates d'enregistrement et de modification.
- **BGP** (`RIPEstat`) — préfixe annoncé et AS propriétaire avec son nom d'opérateur.
- **PTR + scan de ports + pivots** — reverse DNS, 21 ports, et la liste de liens (Shodan, censys, ipinfo, abuse).

---

## 4quinquies. Du visage au compte — la chaîne qui marche

L'objectif est la personne, pas le réseau. Le réseau ne donne jamais d'email personnel : OmeTV est un chat invité, aucun champ « email » dans le handshake. La fiche a donc deux étages, et chaque ligne dit d'où elle vient.

**Étage réseau — ce que sa connexion révèle**

| Levier | Ce que ça sort | Force |
|---|---|---|
| Candidat ICE `srflx` | son IP publique | certaine |
| geo + multi-géo | pays, ville, FAI, AS, coordonnées | fiable à l'échelle ville |
| WHOIS 43 / RDAP / AS | `netname`, bloc, titulaire, boîtes abuse | certaine, mais c'est le réseau |
| heure locale | fuseau + heure chez lui (zoneinfo → API → longitude) | exacte si API, approximative sinon |
| ports | 21 ports TCP sur son IP | indicative |

**Étage personne — ce qu'il faut remplir à la main**

La fiche a trois champs : prénom, nom, pseudo. Un bouton, et l'outil lance en fond :

- **pseudo → plateformes** — 24 sites vérifiés, avec un filtre qui exige que le pseudo apparaisse dans la page. Un site qui répond 200 sur n'importe quelle URL est marqué `ambigu`, pas `present`.
- **nom → boîtes plausibles** — 210 permutations sur 10 domaines, les 24 plus plausibles contrôlées sur Gravatar. Un avatar existant veut dire « cette boîte est utilisée avec Gravatar » — pas « elle appartient à la personne en face ». C'est écrit comme ça dans le rapport.
- **Gravatar / HIBP / dorks** — pour chaque boîte vérifiée, les liens de contrôle.

Le nom se récupère par la chaîne normale : frame → reverse image → profil public → nom affiché. Le dossier conserve l'empreinte du visage (`dhash`), donc la même personne repérée dans une autre session est signalée avec la distance de Hamming.

---

## 5. Limites honnêtes du hook

- **Canal** : une page publique ne peut plus poster vers `127.0.0.1` (Local Network Access). Le hook passe donc par le binding CDP, pas par `fetch`. Conséquence : le mode manuel « coller dans la console » ne remonte rien sur Chrome récent. L'injection auto est le chemin, pas une option.
- **mDNS** : Chrome masque les IP LAN derrière `<uuid>.local`. Les candidats `srflx` gardent l'IP publique — c'est ce qui compte. Désactiver l'anonymisation mDNS de Chrome fait apparaître les IP LAN internes.
- **TURN relay** : si le pair est derrière un TURN, tu vois l'IP du relais, pas la sienne. Les candidats `relay` sont étiquetés comme tels.
- **Reverse image** : Yandex et Lens renvoient des résultats, mais un visage inconnu sans présence web ne donne rien. Taux de réussite réel : faible sur des inconnus, élevé sur des profils qui se montrent ailleurs.
- **Pseudo** : beaucoup de sites renvoient 403/429 aux requêtes automatisées (Reddit, Steam, DeviantArt). Marqués `bloque` — pas `absent`. Ouvre l'URL à la main dans ce cas.
- **Ports** : scan de 21 ports seulement, timeout 0,9 s. Un hôte qui filtre renvoie tout en fermé. Ne pas confondre « fermé » et « filtré ».

---

## 6. Audio → texte (optionnel)

```
ffmpeg -i ometv_data\audio\audio_xxx.webm -ar 16000 -ac 1 voix.wav
whisper voix.wav --model medium --language fr --output_format txt
```
`ffmpeg` et `whisper` (openai-whisper) à installer séparément. Le WebM par défaut est de l'Opus mono, 8 s, largement suffisant pour une phrase.

---

## 7. Build depuis les sources

```
build.bat
```
ou
```
python -m pip install pyinstaller
python -m PyInstaller --onefile --clean --noconfirm --name OmeTvTracker ometv_tracker.py
```

Résultat : `dist\OmeTvTracker.exe` (~9,8 Mo, un seul fichier, stdlib uniquement).

---

## 8. Dépannage

| Symptôme | Cause | Fix |
|---|---|---|
| `auto OFF` / `attached 0` | Chrome pas lancé, ou port debug occupé | bouton **Lancer le navigateur**, ou `--debug-port 9333` |
| Deux fenêtres Chrome | profil dédié, séparé du Chrome perso | normal, ferme celle que tu n'utilises pas |
| UI vide, sessions 0 | page ome.tv pas encore matchée | attends un match, le hook est déjà posé |
| Pas d'IP pair | pair en TURN | normal, candidat étiqueté `relay` |
| Géoloc fausse | IP du FAI / CGNAT | normal, c'est la limite de la source |
| `--recon` tout NXDOMAIN | sous-domaine inexistant, pas une erreur | le rapport le dit, c'est le résultat |
| `signals` vide | page ome.tv pas encore chargée | attends, la capture démarre au premier `Network.webSocketCreated` |
| Frames dhash `0` | image uniforme (écran noir, mur) | normal, le champ `sharpness` vaut 0 aussi |
| Port occupé | ancienne instance | `--port 9000` |

---

## 9. Fichiers produits

```
ometv_data\
  sessions\state.json      état complet des sessions (dont forensics par frame)
  frames\frame_*.png       frames vidéo capturées
  audio\audio_*.webm       audio des matchs
  reports\rapport_*.md     rapport Markdown
  reports\rapport_*.html   rapport HTML autonome, images inline
  reports\rapport_*.json   dump complet + signalisation + geocache
  reports\recon_*.json     recon serveurs
  cache\geo.json           cache géo (évite le rate limit ip-api)
```

Rate limit ip-api : 45 requêtes/minute en gratuit. Le cache absorbe tout ; chaque IP n'est interrogée qu'une fois.
=======
# jsp
dzq
>>>>>>> 683cf88a25aff16bc47c9ccd5c5c0aaca12dd8be
