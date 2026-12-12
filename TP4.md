# TP4 — Sécurité web : quand une donnée devient une instruction (Sofiane Amqrane HE202525)
 
Audit d'une instance locale d'**OWASP Juice Shop** (`http://127.0.0.1:3001`) avec Burp Suite. Fil rouge : *à quel moment une donnée envoyée devient-elle une instruction exécutée par le serveur (SQL) ou le navigateur (JS) ?* OWASP Top 10 2025 : **A05 Injection** (+ A04 pour le bonus).
 
---
 
## Mission 1 — Se connecter en admin sans mot de passe (SQL injection)
**Ce que j'ai fait :** intercepté la requête de login dans Burp, puis modifié le champ `email` pour fausser la condition SQL.
**Payload utilisé :** `' OR 1=1--` (ou `admin@juice-sh.op'--`) dans l'email, mot de passe quelconque.
**Résultat :** connecté au compte **admin** sans mot de passe valide (token/réponse 200 avec le compte admin).
 
**Pourquoi ça marche :** le serveur construit sa requête en **collant** la saisie dans le code SQL, du genre
`SELECT * FROM Users WHERE email='<saisie>' AND password='<hash>'`.
En injectant `' OR 1=1--`, la condition devient toujours vraie et le `--` **commente** la vérification du mot de passe → l'appli valide une identité sans mot de passe. La **donnée** (email) est devenue une **instruction** SQL.
 
**Défense :** **requête paramétrée** (la saisie est passée comme un paramètre, jamais concaténée au code → elle ne peut plus changer le sens de la requête) + compte de base de données aux **droits minimaux**. *Échapper à la main ne suffit pas.*
 
**Capture :** la requête Burp modifiée + la réponse admin :

<img width="1497" height="1030" alt="tp4-sqli-login" src="https://github.com/user-attachments/assets/36018d68-5ab7-49b7-ba4b-70a2faa2146d" />
 
---
 
## Mission 2 — Lire plus que ce que la boutique affiche (UNION)
**Ce que j'ai fait :** repéré la requête de recherche produits (`/rest/products/search?q=`), provoqué une erreur pour déduire le nombre de colonnes, puis extrait des données via `UNION SELECT`.
**Nombre de colonnes déduit :** **10** (l'erreur contrôlée `SQLITE_ERROR: ... same number of result columns` tombe pour tout autre nombre ; HTTP 200 à 10).
**Payload UNION utilisé :** `xyz')) UNION SELECT 1,email,password,4,5,6,7,8,9,10 FROM Users--`
**Données remontées :** emails + **hash de mots de passe** des utilisateurs (table `Users`). ⟨coller un extrait⟩
 
**sqlmap :** lancé sur le seul paramètre `q` → confirme l'injection et extrait les mêmes données automatiquement. Il **ne devine pas** l'hypothèse, il **l'amplifie** (va plus vite que la main).
 
**Pourquoi ça marche :** même cause qu'en mission 1 — la recherche concatène le texte dans la requête SQL ; le `UNION` **ajoute** une seconde requête dont on choisit les colonnes.
 
**Défenses (2) :** (1) **requête paramétrée** (corrige la faille) ; (2) **messages d'erreur avares** — une appli qui affiche ses erreurs SQL en clair révèle le nombre de colonnes et la structure (limite l'impact si la 1re cède).
 
**Captures :**
- requête UNION + données remontées : 

<img width="1132" height="797" alt="tp4-sqli-union" src="https://github.com/user-attachments/assets/dcc90b6b-1503-4834-825f-08e6eaf574c0" />

- sortie sqlmap :

<img width="936" height="181" alt="tp4-sqlmap" src="https://github.com/user-attachments/assets/ee849469-f3b2-41b7-ba33-f42a77cc0075" />


---
 
## Bonus — Du hash au mot de passe (A04 Cryptographic Failures)
**Ce que j'ai fait :** récupéré un hash depuis l'extraction (mission 2), puis retrouvé le mot de passe en clair.
**Hash :** MD5 **sans sel**. **Outil :** ⟨john / hashcat, dictionnaire ou rainbow table⟩. **Temps :** ⟨quelques secondes⟩. **Mot de passe retrouvé :** ⟨…⟩.
**Pourquoi si rapide :** MD5 est **rapide** (des millions d'essais/s) et **sans sel** → une rainbow table pré-calculée donne la réponse instantanément.
**Parade :** stocker les mots de passe avec une fonction **lente et salée** (**bcrypt**, **argon2**). Le **sel** (unique par compte) rend les rainbow tables inutilisables ; la **lenteur** rend le brute force trop coûteux.
 
---
 
## Mission 3 — Faire exécuter son code chez un autre (XSS)
**DOM XSS (réfléchie) :** depuis le champ de recherche, payload `<iframe src="javascript:alert(\`xss\`)">` → mon code s'exécute dans **ma propre** page (déclenché par **mon** URL/saisie).
**XSS stockée :** créé un compte de test dont l'**email contient une XSS** ; connecté en admin (mission 1) → l'ouverture de l'**administration** déclenche le code → il s'exécute chez **quelqu'un d'autre**.
 
**Qui/où :** c'est **moi (l'attaquant)** qui ai envoyé le code ; c'est le **navigateur de la victime** (l'admin) qui l'**exécute**, dans le contexte du site. Le **stockage** change l'ampleur : une seule injection touche **tous** ceux qui consultent la donnée (vs une seule victime via une URL piégée).
 
**Défense :** **encodage en sortie selon le contexte** (HTML, attribut, JS ne s'encodent pas pareil) → le texte reste du texte. En appui : cookies **HttpOnly** (le JS ne lit plus la session), **CSP** (limite ce que la page peut charger). Les frameworks encodent par défaut : *on ne désactive pas cette protection.*
 
**Captures :**
- DOM XSS (alerte dans ma page) : 

<img width="1265" height="751" alt="tp4-xss-dom" src="https://github.com/user-attachments/assets/2d1f2fb9-5ba5-4d56-823a-3929d94096af" />

- XSS stockée déclenchée dans l'admin : 
 
<img width="1297" height="787" alt="tp4-xss-stored" src="https://github.com/user-attachments/assets/096ea47a-06d9-47a6-b8c1-54212440cd14" />

---
 
## Finale — BeEF (binôme, bonus)
La XSS stockée charge un **hook BeEF** → l'attaquant pilote le navigateur de la victime à distance (lire les infos du navigateur, modifier la page, fausse boîte de reconnexion). La victime n'a **rien installé** : elle a ouvert une page de l'appli en confiance. **HTTPS n'y change rien** : le chiffrement protège le **transport**, pas la **qualité du code**, qui s'exécute une fois la page déchiffrée.
**Défense :** pas de XSS (encodage en sortie) coupe le problème à la racine ; en profondeur, **CSP** (interdit les scripts externes → le hook ne se charge pas) et cookies **HttpOnly/SameSite/Secure**.
**Capture (bonus) :** ![](img/tp4-beef.png)
 
---
 
## La défense en un tableau
| Attaque | Ce qui l'a permise | Défense (côté dev) |
|---|---|---|
| SQL injection | saisie mélangée au code de la requête | requête paramétrée + compte DB à droits minimaux |
| XSS (réfléchie, stockée) | sortie réaffichée sans encodage | output encoding selon le contexte + CSP |
| Prise de main (BeEF) | une XSS + cookie lisible + script externe autorisé | corriger la XSS ; en profondeur CSP + cookies HttpOnly/SameSite/Secure |
 
## Pour l'examen
- **SQLi** : la saisie devient du code SQL exécuté **côté serveur** (base de données).
- **XSS** : la saisie devient du JS exécuté **côté client** (navigateur de la victime) ; réfléchie (ma page) vs stockée (celle d'un autre).
- **HTTPS ≠ sécurité applicative** : HTTPS protège le transport ; SQLi/XSS s'exécutent une fois la donnée traitée/déchiffrée.
- **Règle d'or dev** : ne jamais croire la saisie, neutraliser en sortie, donner le moins de droits possible.