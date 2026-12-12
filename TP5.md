# TP5 — Sécurité web : contrôle d'accès et authentification (Sofiane Amqrane HE202525)
 
Audit d'OWASP Juice Shop (local, `http://127.0.0.1:3001`, mode CTF). Question fil rouge : *une fois connecté, qu'est-ce qui m'empêche de voir et de faire ce qui ne m'appartient pas ?* OWASP Top 10 2025 : surtout **A01 Broken Access Control** et **A07 Authentication Failures**.
 
**Auth vs autorisation :** l'**authentification** prouve *qui on est* ; l'**autorisation** décide *ce qu'on a le droit de faire*. Les failles du jour sont des défauts d'**autorisation** (ou d'auth faible), vérifiés au mauvais endroit (client au lieu du serveur).
 
---
 
## Mission 1 — Regarder le panier d'un autre (IDOR)
**Ce que j'ai fait :** connecté en client, ajouté un produit au panier, puis dans les **DevTools → Session Storage** repéré la valeur numérique **`bid`** (id de mon panier) ; je l'ai **changée (±1)** et ouvert la page panier (F5).
**Résultat :** j'ai vu le panier d'un **autre** client → le **flag code** s'affiche. ⟨flag/observation⟩
 
**Pourquoi ça marche :** le serveur sert le panier dont l'id vient du **client** sans vérifier qu'il m'appartient. Un identifiant envoyé par le navigateur **ne prouve rien**.
**Défense :** c'est une **IDOR** (Insecure Direct Object Reference). Le serveur doit vérifier, **à chaque requête**, que l'objet demandé appartient à l'utilisateur connecté (contrôle au niveau de l'objet, **deny by default**).
 
**Capture :** le panier d'un autre + le flag : 
 
<img width="1287" height="767" alt="tp5-idor-cart" src="https://github.com/user-attachments/assets/94a8d133-f7e2-4b35-8b97-6533d707f55b" />

---
 
## Mission 2 — Se connecter en administrateur (mot de passe faible, pas de rate limiting)
**Ce que j'ai fait :** trouvé l'email admin (`admin@juice-sh.op` — visible dans les avis produits), puis **brute-force** du login avec `ffuf` + liste `rockyou` (l'appli ne limite pas les tentatives).
**Commande :**
```
ffuf -w /usr/share/wordlists/rockyou.txt -X POST \
  -u http://127.0.0.1:3001/rest/user/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@juice-sh.op","password":"FUZZ"}' \
  -mc 200 -fr 'Invalid email or password'
```
**Mot de passe trouvé :** ⟨…⟩ (la tentative qui renvoie **200**).
 
**Pourquoi ça marche :** deux fautes cumulées — un **mot de passe faible** ET **aucun rate limiting** (rien ne freine les essais).
**Défense (A07) :** politique de mot de passe forte, **limiter/ralentir** les tentatives (rate limiting), **MFA**, jamais de compte par défaut. Stockage : hash **lent et salé** (bcrypt/argon2).
 
**Capture :** la ligne `ffuf` qui renvoie 200 (le bon mot de passe) : 

<img width="717" height="247" alt="tp5-ffuf-admin" src="https://github.com/user-attachments/assets/106f26f6-7904-457e-9cb3-b0c5c5feaf6a" />

---
 
## Mission 2b — Se fabriquer son propre compte admin (mass assignment)
**Ce que j'ai fait :** à l'inscription, intercepté `POST /api/Users` dans Burp et **ajouté `"role":"admin"`** au corps JSON ; puis connecté avec ce compte → il est **administrateur**.
**Corps envoyé :** `{"email":"<moi>","password":"...","role":"admin"}`
 
**Pourquoi ça marche :** le serveur **recopie en bloc** les champs du client (**mass assignment**), y compris `role`, qui aurait dû être fixé côté serveur.
**Défense :** **liste blanche** des champs acceptés à l'inscription ; un champ sensible comme `role` se fixe **côté serveur**, jamais depuis la requête. (ATT&CK : **T1136 Create Account**, Persistence.)
 
**Capture :** la requête Burp avec `"role":"admin"` + le compte admin obtenu : 
 
<img width="930" height="322" alt="tp5-mass-assignment" src="https://github.com/user-attachments/assets/2cc006ed-4d46-426c-8720-0ca20e6438bc" />

---
 
## Mission 3 — Passer une commande qui enrichit (logique métier, A06)
**Ce que j'ai fait :** ajouté un produit au panier, intercepté `/api/BasketItems` dans Burp et remplacé la **quantité par une valeur négative** (ex. `-100`) — l'écran l'interdit, l'API l'accepte — puis passé la commande → **total négatif**.
**Résultat :** commande partie avec un total négatif → flag code. ⟨…⟩
 
**Pourquoi ça marche :** l'appli fait confiance aux **valeurs envoyées** (quantité/prix) sans vérifier qu'elles ont un sens. Le validateur de **type** ne suffit pas (un nombre reste un nombre).
**Défense (A06 Insecure Design) :** valider la **règle métier côté serveur** (quantité > 0, total ≥ 0). Défaut de **conception**, pas un oubli d'échappement.
 
**Capture :** la requête `/api/BasketItems` avec quantité négative + la commande à total négatif : 
 
<img width="450" height="182" alt="tp5-negative-order" src="https://github.com/user-attachments/assets/ceaecea2-db26-4d2b-b6a5-d1f14a02bb4d" />

---
 
## Rappel (vu au TP4) — la page d'administration n'était pas protégée, juste cachée
`/#/administration` était **retirée du menu** mais son code part dans le navigateur de tout le monde ; la seule barrière était un **guard Angular côté client**. Cacher une page = **security by obscurity**, pas un contrôle d'accès. L'autorisation se vérifie **par rôle, côté serveur**, sur chaque ressource (deny by default). → *privilège vertical.*
 
## Compétition (optionnel, dernière heure)
- **HPP — déposer dans le panier d'un autre :** mettre **deux fois** `BasketId` dans le corps (le mien puis la cible) ; la validation lit l'un, l'enregistrement utilise l'autre. *Défense :* rejeter les paramètres dupliqués + contrôle d'accès au niveau de l'objet.
- **CSRF — changer le nom d'un autre :** une page tierce (htmledit.squarefree.com) auto-soumet un `POST /profile` (champ `username`) en profitant de la session ouverte. *Défense :* **jeton anti-CSRF** lié à la session, cookies `SameSite=Strict`/`Secure`, vérif `Origin`/`Referer`.
- **JWT forgé (option) :** le JWT n'est que du base64 ; on peut changer l'email et mettre `alg:none`. *Défense :* **signer** le jeton et **vérifier la signature** côté serveur, **rejeter `none`**, aucun secret dans le jeton.
- **A10 — erreur trop bavarde :** `/rest/qwertz` renvoie des détails internes (Mishandling of Exceptional Conditions).
- **A02 — metrics exposé :** `/metrics` accessible sans contrôle (Security Misconfiguration).
 
## La défense, en un tableau
| Attaque | Ce qui l'a permise | Défense (côté dev) |
|---|---|---|
| Voir le panier d'un autre (IDOR) | un id venu du client suffit à accéder à l'objet | vérifier côté serveur que l'objet appartient à l'utilisateur, à chaque requête |
| Login admin (mdp faible) | mot de passe faible + aucune limite de tentatives | politique de mdp, rate limiting, MFA, pas de compte par défaut |
| Compte admin fabriqué (mass assignment) | le serveur recopie un champ `role` du client | liste blanche des champs, `role` fixé côté serveur |
| Zone d'admin (privilège vertical) | page cachée côté client prise pour un contrôle | contrôle de rôle côté serveur, deny by default |
| Commande truquée (A06) | quantité négative acceptée | valider la règle métier côté serveur (quantité>0, total≥0) |
| Jeton forgé (JWT) | signature non vérifiée (`alg:none`) | signer + vérifier le jeton, rejeter `none`, aucun secret dedans |
 
## Pour l'examen
- **Authentification ≠ autorisation.** La plupart des failles du jour = autorisation vérifiée au mauvais endroit.
- **IDOR / élévation de privilège :** le serveur aurait dû vérifier *la propriété de l'objet* et *le rôle*, à chaque requête, côté serveur, deny by default.
- **JWT :** un jeton doit être **signé** et sa **signature vérifiée** côté serveur ; `alg:none` doit être **rejeté** ; jamais de secret dans un jeton (il est lisible par tous).
- Racine commune : l'appli a **fait confiance à une valeur fournie par le client** (id, champ, jeton) au lieu de la vérifier.