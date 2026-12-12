# TP3 — Attaques réseau : ARP, DNS, TCP (Sofiane Amqrane HE202525)
 
Labos SEED en Docker, réseau `10.9.0.0/24`. Tout en local dans la VM. Question fil rouge à chaque attaque : **sur quoi repose la confiance, et l'attaquant peut-il l'imiter ?**
 
---
 
## Exercice 1 — ARP cache poisoning + MITM
**ATT&CK :** T1557.002 (ARP Cache Poisoning), T1040 (Network Sniffing) — Credential Access, Collection. **Pilier CIA menacé :** confidentialité (+ intégrité).
 
**Ce que j'ai fait :**
- Task 1 : empoisonnement du cache ARP de la victime (variante A = **request** forgée, à fond ; B = **reply** non sollicitée ; C = **gratuitous ARP** — testées et observées).
- Task 2 : MITM sur **Telnet** (attaquant au milieu + IP forwarding), capture Wireshark des échanges.
 
**Observé :**
- Machines : A victime `10.9.0.5` (`12:f4:d5:9f:12:f0`), B serveur `10.9.0.6` (`5e:b2:25:21:f7:d3`), M attaquant `10.9.0.105` (`06:3f:de:03:82:e9`).
- `arp -n` sur A : **avant** → `10.9.0.6` = `5e:b2:25:21:f7:d3` (vraie MAC de B) ; **après** l'attaque → `10.9.0.6` = `06:3f:de:03:82:e9` (**MAC de M**, l'attaquant).
- Wireshark (filtre `telnet`) : **identifiant et mot de passe lisibles en clair**. ⟨noter login/mdp vus⟩
- Les 3 variantes : ⟨A a marché ? B ? C ? ce qui diffère⟩
 
**Compris :**
- ARP n'a **aucune authentification** : un hôte met en cache ce qu'on lui annonce (IP→MAC). L'attaquant n'a qu'à forger l'association.
- **Request forgée ≠ reply non sollicitée :** une *request* forgée fait que la cible enregistre le couple IP/MAC de l'émetteur (elle traite l'expéditeur pour pouvoir répondre) → effet fiable. Une *reply* non sollicitée n'est souvent prise en compte que si une entrée existe déjà dans le cache (certains OS l'ignorent sinon).
- Ce qui aurait empêché la Task 2 de montrer le mot de passe : **un protocole chiffré** (SSH/TLS au lieu de Telnet) → l'attaquant resterait au milieu mais ne lirait rien.
- **Défense :** entrées ARP statiques, Dynamic ARP Inspection (DAI) sur le switch, et chiffrement du contenu.
 
**Captures :**
- `arp -n` victime AVANT (vraie MAC de B) : 

<img width="682" height="87" alt="ex1-arp-avant" src="https://github.com/user-attachments/assets/6c97d428-2c28-4d80-930d-b907edd8f67f" />


- `arp -n` victime APRÈS (MAC de M) :

<img width="687" height="91" alt="ex1-arp-apres" src="https://github.com/user-attachments/assets/d740aac2-5a40-4208-a3d5-6eb1ddf1f8cd" />


- Wireshark — login `seed` / mdp `dees` en clair :
 
<img width="1377" height="1215" alt="ex1-wireshark-telnet" src="https://github.com/user-attachments/assets/c6b337e2-e45d-4039-9cf2-3b06c26c0244" />

---
 
## Exercice 2 — DNS cache poisoning
**ATT&CK :** T1557 (Adversary-in-the-Middle) — Credential Access, Collection. **Pilier CIA :** intégrité (+ confidentialité ensuite). *(Ce labo a besoin d'Internet dans la VM.)*
 
**Ce que j'ai fait :**
- Task 2 : empoisonnement du cache du **serveur DNS local** (le script fourni ajoute aussi un **faux NS**, Tasks 3/5 — observé).
 
**Observé :**
- Depuis la machine utilisateur, `dig` sur le nom visé → renvoie l'**adresse de l'attaquant**. ⟨nom choisi : www.example.com OU .net — s'y tenir⟩
- Le cache du serveur DNS contient les **fausses entrées**. ⟨capture du cache⟩
 
**Compris :**
- Le DNS fait confiance à la première réponse plausible : un attaquant bien placé injecte une fausse correspondance nom→IP dans le cache du résolveur.
- **Faux NS = détournement de toute la zone :** empoisonner l'enregistrement NS d'une zone redirige **tous** les noms de cette zone vers le serseur de l'attaquant, pas juste un nom.
- **Rôle du TTL :** la victime reste trompée tant que l'entrée empoisonnée n'a pas expiré (durée = TTL). TTL long = tromperie longue.
- **Défense :** DNSSEC (réponses signées), randomisation du port source / 0x20, segmentation réseau.
 
**Captures :**
- `dig` renvoyant la fausse adresse `10.0.2.5` + faux NS : 

<img width="627" height="427" alt="ex2-dns-spoofed" src="https://github.com/user-attachments/assets/4649eb70-a444-44db-8a24-02a1d9714c7a" />

- *(La sous-preuve « fausses entrées dans le cache » n'a pas été retenue : sur ce serveur, le faux est servi au client mais non conservé en cache — observation liée à DNSSEC.)*
 
---
 
## Exercice 3 — SYN flood (déni de service)
**ATT&CK :** T1499.001 (OS Exhaustion Flood) — Impact. **Pilier CIA :** disponibilité.
 
**Ce que j'ai fait :**
- Task 1.1 : SYN flood en **Python** contre la victime. (Task 1.3 SYN cookies : faite ensemble en fin de séance.)
 
**Observé :**
- Pendant le flood : `netstat -tn` (ou `-tna`) sur la victime montre un grand nombre de connexions en état **`SYN_RECV`**. ⟨noter le nombre⟩
- Un utilisateur légitime **ne peut plus se connecter** pendant le flood, puis **y parvient de nouveau** à l'arrêt.
 
**Compris :**
- **Vulnérable dès le SYN :** à la réception d'un SYN, le serveur réserve une entrée (connexion semi-ouverte) dans sa file d'attente et attend le ACK. Des milliers de SYN (souvent à IP source usurpée) **saturent cette file** → plus de place pour les vraies connexions.
- **Pourquoi le labo désactive une protection :** il coupe exprès les **SYN cookies** pour que l'attaque marche. Les SYN cookies protègent en **ne réservant aucun état** à la réception du SYN : le serveur encode l'état dans le numéro de séquence du SYN-ACK et ne crée la connexion qu'au ACK valide → la file ne se remplit plus.
- **Défense :** SYN cookies, limitation de débit, filtrage.
 
**Captures :**
- Connexions `SYN_RECV` accumulées pendant le flood : 

<img width="637" height="192" alt="ex3-synrecv" src="https://github.com/user-attachments/assets/d4f1053b-0e82-44e9-99f6-661723abdd32" />

- Connexion légitime qui échoue (timeout, code 124) pendant le flood : 
 
<img width="447" height="97" alt="ex3-legit-fail" src="https://github.com/user-attachments/assets/d709394d-8e44-426d-82c0-7fe776c69452" />

---
 
## Synthèse (pour l'examen)
- **Trois positions de l'attaquant :** (1) il ne voit rien (hors chemin) → doit forger/aveugle ; (2) il voit passer (sniffing) → confidentialité ; (3) il est au milieu (MITM) → lecture **et** modification.
- **Point commun des 3 attaques :** les protocoles (ARP/DNS/TCP) **font confiance sans vérifier**. Les défenses reviennent à **chiffrer** (confidentialité), **authentifier/signer** (intégrité : DNSSEC, ARP statique) ou **détecter/limiter** (disponibilité : SYN cookies).
- **CIA par attaque :** ARP → confidentialité ; DNS → intégrité ; SYN flood → disponibilité.# TP3 — Attaques réseau : ARP, DNS, TCP (Sofiane Amqrane HE202525)
 
Labos SEED en Docker, réseau `10.9.0.0/24`. Tout en local dans la VM. Question fil rouge à chaque attaque : **sur quoi repose la confiance, et l'attaquant peut-il l'imiter ?**
 
---
 
## Exercice 1 — ARP cache poisoning + MITM
**ATT&CK :** T1557.002 (ARP Cache Poisoning), T1040 (Network Sniffing) — Credential Access, Collection. **Pilier CIA menacé :** confidentialité (+ intégrité).
 
**Ce que j'ai fait :**
- Task 1 : empoisonnement du cache ARP de la victime (variante A = **request** forgée, à fond ; B = **reply** non sollicitée ; C = **gratuitous ARP** — testées et observées).
- Task 2 : MITM sur **Telnet** (attaquant au milieu + IP forwarding), capture Wireshark des échanges.
 
**Observé :**
- Machines : A victime `10.9.0.5` (`12:f4:d5:9f:12:f0`), B serveur `10.9.0.6` (`5e:b2:25:21:f7:d3`), M attaquant `10.9.0.105` (`06:3f:de:03:82:e9`).
- `arp -n` sur A : **avant** → `10.9.0.6` = `5e:b2:25:21:f7:d3` (vraie MAC de B) ; **après** l'attaque → `10.9.0.6` = `06:3f:de:03:82:e9` (**MAC de M**, l'attaquant).
- Wireshark (filtre `telnet`) : **identifiant et mot de passe lisibles en clair**. ⟨noter login/mdp vus⟩
- Les 3 variantes : ⟨A a marché ? B ? C ? ce qui diffère⟩
 
**Compris :**
- ARP n'a **aucune authentification** : un hôte met en cache ce qu'on lui annonce (IP→MAC). L'attaquant n'a qu'à forger l'association.
- **Request forgée ≠ reply non sollicitée :** une *request* forgée fait que la cible enregistre le couple IP/MAC de l'émetteur (elle traite l'expéditeur pour pouvoir répondre) → effet fiable. Une *reply* non sollicitée n'est souvent prise en compte que si une entrée existe déjà dans le cache (certains OS l'ignorent sinon).
- Ce qui aurait empêché la Task 2 de montrer le mot de passe : **un protocole chiffré** (SSH/TLS au lieu de Telnet) → l'attaquant resterait au milieu mais ne lirait rien.
- **Défense :** entrées ARP statiques, Dynamic ARP Inspection (DAI) sur le switch, et chiffrement du contenu.
 
**Captures :** `arp -n` victime avant/après ; Wireshark avec login+mot de passe.
 
---
 
## Exercice 2 — DNS cache poisoning
**ATT&CK :** T1557 (Adversary-in-the-Middle) — Credential Access, Collection. **Pilier CIA :** intégrité (+ confidentialité ensuite). *(Ce labo a besoin d'Internet dans la VM.)*
 
**Ce que j'ai fait :**
- Task 2 : empoisonnement du cache du **serveur DNS local** (le script fourni ajoute aussi un **faux NS**, Tasks 3/5 — observé).
 
**Observé :**
- Depuis la machine utilisateur, `dig` sur le nom visé → renvoie l'**adresse de l'attaquant**. ⟨nom choisi : www.example.com OU .net — s'y tenir⟩
- Le cache du serveur DNS contient les **fausses entrées**. ⟨capture du cache⟩
 
**Compris :**
- Le DNS fait confiance à la première réponse plausible : un attaquant bien placé injecte une fausse correspondance nom→IP dans le cache du résolveur.
- **Faux NS = détournement de toute la zone :** empoisonner l'enregistrement NS d'une zone redirige **tous** les noms de cette zone vers le serseur de l'attaquant, pas juste un nom.
- **Rôle du TTL :** la victime reste trompée tant que l'entrée empoisonnée n'a pas expiré (durée = TTL). TTL long = tromperie longue.
- **Défense :** DNSSEC (réponses signées), randomisation du port source / 0x20, segmentation réseau.
 
**Captures :** le `dig` qui renvoie la fausse adresse ; les fausses entrées dans le cache du serveur.
 
---
 
## Exercice 3 — SYN flood (déni de service)
**ATT&CK :** T1499.001 (OS Exhaustion Flood) — Impact. **Pilier CIA :** disponibilité.
 
**Ce que j'ai fait :**
- Task 1.1 : SYN flood en **Python** contre la victime. (Task 1.3 SYN cookies : faite ensemble en fin de séance.)
 
**Observé :**
- Pendant le flood : `netstat -tn` (ou `-tna`) sur la victime montre un grand nombre de connexions en état **`SYN_RECV`**. ⟨noter le nombre⟩
- Un utilisateur légitime **ne peut plus se connecter** pendant le flood, puis **y parvient de nouveau** à l'arrêt.
 
**Compris :**
- **Vulnérable dès le SYN :** à la réception d'un SYN, le serveur réserve une entrée (connexion semi-ouverte) dans sa file d'attente et attend le ACK. Des milliers de SYN (souvent à IP source usurpée) **saturent cette file** → plus de place pour les vraies connexions.
- **Pourquoi le labo désactive une protection :** il coupe exprès les **SYN cookies** pour que l'attaque marche. Les SYN cookies protègent en **ne réservant aucun état** à la réception du SYN : le serveur encode l'état dans le numéro de séquence du SYN-ACK et ne crée la connexion qu'au ACK valide → la file ne se remplit plus.
- **Défense :** SYN cookies, limitation de débit, filtrage.
 
**Captures :** le nombre de connexions `SYN_RECV` pendant le flood ; la connexion légitime qui échoue.
 
---
 
## Synthèse (pour l'examen)
- **Trois positions de l'attaquant :** (1) il ne voit rien (hors chemin) → doit forger/aveugle ; (2) il voit passer (sniffing) → confidentialité ; (3) il est au milieu (MITM) → lecture **et** modification.
- **Point commun des 3 attaques :** les protocoles (ARP/DNS/TCP) **font confiance sans vérifier**. Les défenses reviennent à **chiffrer** (confidentialité), **authentifier/signer** (intégrité : DNSSEC, ARP statique) ou **détecter/limiter** (disponibilité : SYN cookies).
- **CIA par attaque :** ARP → confidentialité ; DNS → intégrité ; SYN flood → disponibilité.