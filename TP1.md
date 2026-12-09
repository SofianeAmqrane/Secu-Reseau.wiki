# TP1 — Fiche de renseignement ACME-BE   (Amqrane Sofiane)
 
## Trouvailles
| # | Information | Source (page / fichier) | Méthode (outil, commande) | Fuite volontaire ? |
|---|---|---|---|---|
| 1 | Jean Lefevre — CEO | equipe.html | navigateur | Oui (publié) |
| 2 | Sophie Maes — Responsable IT (s.maes@acme-be.example) | equipe.html | navigateur | Oui |
| 3 | Karim Haddad — Développeur (= « KH » du commentaire accueil) | equipe.html + commentaire accueil | navigateur (Ctrl+U) | Oui / recoupé |
| 4 | Nadia Peeters — comptabilité, paie les factures (factures@acme-be.example), **paiements chaque vendredi** | contact.html | navigateur | Oui (mais exploitable) |
| 5 | Format e-mail : 1re lettre prénom . nom @acme-be.example | contact.html / equipe.html | navigateur | Oui |
| 6 | Chemin interne oublié `/interne-old/` (sauvegarde non indexée) | commentaire HTML accueil | navigateur (Ctrl+U) | Non (fuite) |
| 7 | M. Vandenberghe — admin système, **absent de la page équipe** | /interne-old/ | navigateur | Non (fuite) |
| 8 | Webmail + VPN = **mêmes identifiants que la session Windows** ; MFA non activée ; mdp admin partagé | /interne-old/ (mémo IT) | navigateur | Non (fuite grave) |
| 9 | Photo équipe prise par s.maes (iPhone 13), projet « migration VPN », 28/11/2024 | files/equipe-2024.jpg | `exiftool` (Artist, Description) | Non (fuite) |
| 10 | Auteur du doc VPN = m.vandenberghe, Microsoft Word (Mac), 14/03/2025 | files/procedure-vpn.docx | `exiftool` (Creator) | Non (fuite) |
| 11 | M. Vandenberghe = personne absente de la page équipe (recoupé docx + /interne-old/) | procedure-vpn.docx + /interne-old/ | `exiftool` | Non (fuite) |
| 12 | WiFi invités : SSID `ACME-Guest` + mot de passe visibles sur un tableau | files/equipe-2024.jpg | lecture de l'image | Non (fuite) |
| 13 | Siège géolocalisé : 50.6694, 4.6144 (Louvain-la-Neuve) ⟨+ adresse exacte lue sur Maps⟩ | files/siege.jpg | `exiftool` (GPS) | Non (fuite) |
| 14 | Rapport 2025 rédigé par j.lefevre (CEO), Microsoft Word 2019 | files/rapport-2025.pdf | `exiftool` (Author) | Non (fuite) |
| 15 | webmail (login.php, par KH) : **pas de HTTPS ni MFA, identifiants transmis en clair** | commentaire dans webmail.html | navigateur / `curl` | Non (fuite grave) |
 
*(Ajoute autant de lignes que de trouvailles. « Fuite volontaire » = l'entreprise a choisi de le publier ; « fuite » = révélé sans intention.)*
 
## Flags
| # | Flag | Où | Comment |
|---|---|---|---|
| 1 | `ACME{html_source_oublie}` | Vitrine (accueil) | commentaire HTML (Ctrl+U) |
| 2 | `ACME{robots_cache_le_backup}` | /interne-old/ | navigateur (dossier non indexé) |
| 3 | `ACME{pdf_metadata_auteur}` | files/rapport-2025.pdf | `exiftool` (champ Keywords ; Author = j.lefevre) |
| 4 | `ACME{docx_chemin_interne}` | files/procedure-vpn.docx | `unzip` → `word/document.xml` (corps) |
| 5 | `ACME{exif_garde_tout}` | files/siege.jpg | `exiftool` (EXIF) |
| 6 | `ACME{binwalk_zip_planque}` | files/logo.png | `binwalk` + `unzip` → `secret.txt` |
| 7 | `ACME{base64_facile_a_lire}` | notes.txt | `base64 -d` (encodé, pas chiffré) |
| 8 | `ACME{qr_code_scanne}` | files/qr.png | `zbarimg` (QR WiFi ACME-Guest) |
| 9 | `ACME{zoom_sur_le_post_it}` | files/equipe-2024.jpg | lecture de l'image (post-it sur le tableau) |
| 10 | (pas de chaîne `ACME{}` — preuve = capture SET) | SET / clone de webmail.html | `setoolkit` : identifiants `test`/`test123` interceptés en clair |
 
## Le profil de la cible
| Question du fraudeur | Réponse | Source |
|---|---|---|
| Qui dois-je convaincre de faire un virement ? | Nadia Peeters (comptabilité) | contact.html |
| Au nom de qui vais-je écrire ? | Jean Lefevre (CEO) | equipe.html |
| Quelle adresse e-mail imiter ? (déduite) | j.lefevre@acme-be.example | format (mission 1) + confirmé par Author du PDF = j.lefevre |
| Quand frapper ? | un vendredi (jour de traitement des paiements) ⟨+ absence patron à confirmer mission 2⟩ | contact.html |
| Quels détails internes rendront crédible ? (≥2) | projet « migration VPN » en cours ; webmail/VPN = mêmes identifiants que Windows ; procédure VPN rédigée par m.vandenberghe (admin) | /interne-old/, exiftool docx/jpg |
| Par quel portail l'employé se connecte-t-il ? | webmail ACME (`/webmail.html`) | vitrine |
 
**Maillon le plus facile à casser pour ACME :** la validation des virements. Une **double validation** (deux personnes / un contre-appel sur un numéro connu) neutralise la fraude au CEO même si tout le reste a fuité, car l'attaque repose sur une décision prise seul et dans l'urgence.
 
## Le phishing kit (mission 6)
- **Ce qui trahissait le faux portail :** la **barre d'adresse** — l'URL/IP d'écoute de SET (127.0.0.1…) ne correspond pas au vrai domaine, et il n'y a pas de certificat HTTPS valide pour le domaine légitime.
- **Pourquoi le MFA protège :** le mot de passe capturé ne suffit plus ; sans le second facteur (code, clé, appli), l'attaquant ne peut pas se connecter.
- **Pourquoi un gestionnaire de mots de passe protège :** il ne propose le remplissage automatique que sur le **domaine exact** enregistré. Sur une page look-alike (autre domaine/IP), il ne propose rien — c'est un signal immédiat que la page est fausse.
 
## Mission 4 — ephec.be (OSINT en ligne, lecture seule)
- **MX :** `ephec-be.mail.protection.outlook.com` → messagerie hébergée sur **Microsoft 365 / Exchange Online**. Source : `dig ephec.be MX +short`.
- **SPF (TXT) :** `include:spf.protection.outlook.com` (+ outils tiers : routeurs d'e-mails, signatures). Source : `dig ephec.be TXT +short`.
- **Lecture pour un fraudeur :** le portail de connexion est Microsoft (`login.microsoftonline.com`) → c'est cette page qu'il clonerait ; les expéditeurs tiers du SPF sont autant d'identités légitimes à usurper.
- **Sous-domaines (crt.sh) :** ⟨lister ceux repérés sur crt.sh/?q=ephec.be, ex. webmail, vpn…⟩
- **RGPD :** sur ce vrai domaine, on reste sur l'infrastructure — aucun employé réel fiché.
 
## Recommandations pour ACME (3, dont une anti-phishing)
1. **Fuite par métadonnées** → nettoyer systématiquement les fichiers avant publication (`mat2`, ou export « sans métadonnées »). Un document public ne doit pas révéler auteur, logiciel, GPS ni chemin interne.
2. **Fuite par la vitrine / le code source** → minimiser ce qui est publié (pas d'organigramme détaillé, pas de commentaires HTML sensibles ni d'éléments cachés), relire le code source livré au public.
3. **Anti-phishing / fraude au CEO** → **MFA** sur les comptes + **double validation des virements** (contre-appel sur un numéro connu, jamais sur celui du mail) + sensibilisation : vérifier l'URL avant de saisir ses identifiants.
 
## Captures (preuves)
 
**1. Code source de la vitrine + flag** — 
<img width="1172" height="287" alt="1-vitrine-source" src="https://github.com/user-attachments/assets/172393f8-46c3-48d8-83d2-6b7b631df56f" />

Commande : navigateur, `Ctrl+U` sur `http://localhost:8080`. → Un simple commentaire HTML expose un chemin interne (`/interne-old/`) et le flag `ACME{html_source_oublie}`.
 
**2. Siège géolocalisé (GPS d'une photo)** — 
<img width="1296" height="767" alt="2-siege-gps" src="https://github.com/user-attachments/assets/ed83ac39-8202-4f49-bc57-57eaaa20cf2b" />

Commande : `exiftool siege.jpg | grep -i gps`, puis coordonnées ouvertes dans Google Maps. → Une photo publiée géolocalise le siège : 50.6694, 4.6144 → Louvain-la-Neuve.
 
**3. « Chiffré » ? Non, juste encodé (base64)** — 
<img width="526" height="80" alt="3-base64-flag" src="https://github.com/user-attachments/assets/3ba20ac1-0d13-4b07-86a2-82414bc6a56a" />

Commande : `echo '…' | base64 -d`. → Une chaîne qui semble chiffrée n'est que du base64 : `ACME{base64_facile_a_lire}`. Illustre **encoder ≠ chiffrer**.
 
**4. Messagerie d'ephec.be (dig)** — 
<img width="632" height="202" alt="4-dig-mx" src="https://github.com/user-attachments/assets/0b072890-1603-4e83-88f9-474a795057c6" />

Commande : `dig ephec.be MX +short` / `dig ephec.be TXT +short`. → Le MX pointe vers `outlook.com` : messagerie Microsoft 365, donc portail de connexion Microsoft à cloner.
 
**5. Faux portail cloné (SET)** — 
<img width="830" height="667" alt="5-set-clone" src="https://github.com/user-attachments/assets/313c4b1e-d8fe-446a-a589-a7afc6a60d0c" />

Commande : `setoolkit` → Site Cloner de `http://localhost:8080/webmail.html`, harvester en écoute sur `127.0.0.1`. → La page clonée est visuellement identique au vrai portail ; **seule l'URL `127.0.0.1` (et l'absence de HTTPS) trahit le faux**.
 
*(Bonus facultatif : page d'accueil ACME 
<img width="1287" height="757" alt="0-accueil" src="https://github.com/user-attachments/assets/dba00367-0c03-4bc3-ad49-60ed9de3fdea" />
 — preuve que la cible tournait.)*
 
## Une action pour moi
⟨ex. activer le MFA sur mes comptes clés, dé-corréler mes pseudos, supprimer des comptes oubliés repérés via sherlock / HaveIBeenPwned.⟩
 
---
### Notions à savoir expliquer (rappel)
- **Encoder ≠ chiffrer :** encoder (base64) = transformation réversible sans clé, pour le transport — n'importe qui décode. Chiffrer = nécessite une clé, protège la confidentialité.
- **L'extension ne prouve pas le type :** le vrai type se lit dans le contenu (octets magiques) via `file`. Une extension se falsifie.
- **Reconnaissance passive vs active :** passive = lire des sources déjà publiques (ce TP). Active = interroger directement les systèmes de la cible (hors cadre ici).
- **RGPD :** sur un vrai domaine (ephec.be) on cherche l'infrastructure/les documents/le format d'adresses — **jamais** ficher des personnes réelles.
 