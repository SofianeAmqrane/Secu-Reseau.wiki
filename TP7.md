# TP7 Défendre (blue team / détection / forensic) (Sofiane Amqrane HE202525)
 
On passe côté défenseur. Deux cadres MITRE : **ATT&CK** (les attaques) et son pendant défensif **D3FEND** (les parades, 7 tactiques : Model, Harden, Detect, Isolate, Deceive, Evict, Restore). Question du jour : *toute l'année on a attaqué — qu'est-ce qui nous aurait arrêtés ?*
 
---
 
## Vérification d'intégrité (SHA-256)
Avant d'ouvrir `capture.pcapng` : `sha256sum capture.pcapng` (ou `Get-FileHash` sous Windows). Valeur attendue :
`3ef7a9011bcc2901080d3800d52fd5bb5cbcc1aeb8b5943bed3810868400aa58`
**Ce que ça prouve :** que j'ai **le même fichier** que celui qui a servi au calcul (celui du prof) — **intégrité**, pas authenticité. Ça ne prouve PAS que c'est le fichier de l'auteur (Chris Sanders), car l'empreinte vient du prof, pas de l'auteur. Pour prouver l'origine, il faudrait une empreinte **signée** venue de l'auteur, par un autre canal. *(Un seul bit qui change → toute l'empreinte change.)*
 
Vérification de l'empreinte : 
 
<img width="527" height="22" alt="tp7-sha256" src="https://github.com/user-attachments/assets/0c04e832-3ffe-43bf-8625-67bc99114546" />

## Mission 1 — Lire une capture comme un défenseur
Méthode Wireshark : **Statistics > Conversations** puis **Statistics > Endpoints** (qui parle à qui, combien, ce qui revient).
- **Machines :** `172.16.0.8` (port source 36050) → `64.13.134.52`. C'est **172.16.0.8** qui a commencé (elle émet tous les paquets).
- **Ce qu'elle fait :** un **scan de ports** (SYN scan) — elle envoie un paquet **SYN** vers des dizaines de ports de la cible. Preuve : dans *Conversations*, une seule source, 1 paquet (58 octets) par port, chaque port une ligne.
- **Combien de ports / temps :** **des dizaines de ports** (443, 143, 3306, 80, 53, 21, 3389, 8080…) en **~0,13 seconde** (paquets 1 à 15+ entre t=0 et t≈0,13 s).
- **Qui répond / sens :** ports avec >1 paquet (**53, 80** = 5 paquets ; **25, 113** = 2 paquets) → **ont répondu** (SYN/ACK = ouvert, RST = fermé) ; ports à **1 seul SYN** sans retour → **pas de réponse** (filtré/pare-feu).
- **Tactique ATT&CK :** deux possibles selon **d'où part** le scan — **Reconnaissance** (T1595 Active Scanning) si une machine scanne une cible **avant l'intrusion**, ou **Discovery** (T1046 Network Service Discovery) si c'est une machine **déjà compromise à l'intérieur** qui cartographie le réseau. **Ici : Reconnaissance** — `172.16.0.8` énumère les services d'**un hôte cible** (`64.13.134.52`) depuis sa propre machine, en balayage rapide : c'est de la reconnaissance active préalable, pas une découverte interne depuis une machine déjà piratée.
- **D3FEND (parade qui l'aurait vu) :** *Network Traffic Analysis* (tactique **Detect**) repère un balayage de ports ; *Inbound Traffic Filtering* (tactique **Harden/Isolate**) le bloque.
 
Scan vu dans Wireshark (Statistics → Conversations) : 
 
<img width="1210" height="852" alt="tp7-conversations" src="https://github.com/user-attachments/assets/aec81acb-8bb2-4875-b6a5-a390d1d1ef7c" />

---
 
## Mission 2 — Parades D3FEND pour Colonial Pipeline 
**Incident (mai 2021) :** le ransomware **DarkSide** entre par un **compte VPN inutilisé**, avec un **mot de passe compromis**, **sans MFA**, puis chiffre l'informatique de gestion. L'oléoduc est arrêté 5 jours, ~4,4 M$ de rançon payée.
 
**4 parades D3FEND (≥ 3 tactiques) :**
 
| # | Parade D3FEND | Tactique | Étape de l'attaque qu'elle casse |
|---|---------------|----------|----------------------------------|
| 1 | **Multi-factor Authentication** | **Harden** | L'**entrée** : un mot de passe volé seul devient inutile sans le 2ᵉ facteur. |
| 2 | **Account Locking / désactivation des comptes inutilisés** | **Harden** | Le **point d'entrée dormant** : le compte VPN qui ne servait plus n'aurait pas dû exister/être actif. |
| 3 | **Network Isolation (segmentation IT ↔ OT)** | **Isolate** | La **propagation / l'impact** : empêche le ransomware de passer de la gestion vers les systèmes critiques. |
| 4 | **File Access Pattern Analysis** (détection du chiffrement de masse) | **Detect** | L'**exécution du ransomware** : repère tôt le chiffrement massif de fichiers pour réagir avant l'arrêt total. |
 
**La parade qui, à elle seule, aurait bloqué l'entrée : la MFA (Multi-factor Authentication).**
*Pourquoi :* toute l'intrusion repose sur **un mot de passe volé sur un compte sans MFA**. Avec une MFA, ce mot de passe seul ne suffit plus à se connecter au VPN → l'attaquant n'entre pas, et toute la suite (chiffrement, rançon, arrêt) n'a pas lieu. C'est la réponse à la question « qu'est-ce qui aurait rendu le mot de passe volé inutile ? ».
 
**Comparaison avec le graphe MITRE** (d3fend.mitre.org/domain/ot/ → « Colonial Pipeline Incident ») :
- **Mes parades présentes dans le graphe :** *Multi-factor Authentication* et *Account Locking* y figurent (+ mes mesures d'isolation rejoignent *Directional Network Link*, *IO Port Restriction*, *Kernel-based Process Isolation*).
- **Une parade MITRE qui m'a échappé :** *Executable Allowlisting* (empêche l'exécution du fichier malveillant/ransomware) — et *Administrative Network Activity Analysis* (détection).
- **Une des miennes absente mais pertinente :** ma *File Access Pattern Analysis* n'est pas explicitement dans le graphe (MITRE met plutôt *Administrative Network Activity Analysis* pour la détection), mais détecter le chiffrement de masse garde tout son sens.
 
---
 
## Pour l'examen
- **D3FEND face à ATT&CK :** une parade se place face à une étape d'attaque, avec sa **tactique** (Model/Harden/Detect/Isolate/Deceive/Evict/Restore) et **ce qu'elle casse**.
- **Lire une capture :** qui fait quoi, combien, avec la **preuve** (ce qui part / ce qui revient) ; ranger dans la bonne **tactique ATT&CK** selon **d'où part** l'action (Recon si externe, Discovery si interne).
- **D3FEND relie attaque → parades par les artefacts** (un compte, un fichier, du trafic). **Limites :** une technique peut n'avoir aucune parade ; un lien automatique peut rater l'essentiel ; aucune priorité n'est donnée entre les parades.
- **SHA-256 :** comparer les 64 caractères prouve le **même fichier** que celui qui a servi au calcul ; l'**origine** (l'auteur) n'est prouvée que si l'empreinte vient de l'auteur, par un autre canal, idéalement **signée**.