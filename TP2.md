# TP2 — Fiche de surface d'attaque ACME   (Sofiane Amqrane HE202525)
 
Reconnaissance active du réseau interne d'ACME (cibles Docker locales `172.21.0.0/24` et `172.22.0.0/24`, + Apache `127.0.0.1:8080`). Attaquant = la VM Kali. Les `.1` sont les passerelles de Kali, pas des serveurs ACME.
 
## Carte des cibles
| IP | Port / proto | Service | Produit / version | Condition d'accès | Source (commande) |
|----|--------------|---------|-------------------|-------------------|-------------------|
| 172.21.0.10 | 80/tcp | HTTP | Apache httpd 2.4.69 (Unix) | — | `nmap -sV` |
| 172.21.0.11 | 22/tcp | SSH | OpenSSH 8.9p1 Ubuntu | — | `nmap -sV` |
| 172.21.0.13 | 6379/tcp | Redis | Redis 7.4.11 | aucune auth | `nmap -sV -p6379`, `--script redis-info` |
| 172.21.0.14 | aucun port TCP | — (hôte silencieux) | alpine, pas de service exposé | — | `nmap -sV` (tous ports fermés) |
| 172.22.0.12 | 3306/tcp (attendu) | MySQL | MySQL 8.0.43 | compte root fourni (`enumR0ot`) | `nmap -sV`, `mysql -h` *(à confirmer)* |
| 172.22.0.13 | 139/445 tcp | SMB | Samba smbd 4.x | invité (public) / compte (staff) | `nmap -sV`, `smbclient` |
| 172.22.0.14 | 161/udp | SNMP | Cisco 2901 simulé, IOS 15.7(3)M3 | community `public` (secret trivial) | `nmap -sU -p161`, `snmpwalk` |
 
 
## Deux constats expliqués
 
**Constat A — Partage SMB `public` lisible en invité**
- **Preuve :** `smbclient //172.22.0.13/public -U '%' -N -c 'ls; get policy.txt -'` → lecture de `policy.txt` + `WELCOME.txt` **sans aucun identifiant**. `policy.txt` révèle que les **sauvegardes tournent chaque nuit avec le compte `adminservice`** (contact `noc@enum.lab`).
- **Condition d'accès :** invité (anonyme). Le partage `staff` refuse l'anonyme (`NT_STATUS_ACCESS_DENIED`) → accessible seulement avec le compte `jdoe` / `Summer2024!`.
- **Risque :** fuite d'un **nom de compte de service** (`adminservice`) et d'infos internes → prépare une attaque ciblée (recoupé avec le secret MySQL, voir Constat B).
- **Recommandation :** retirer les documents sensibles du partage anonyme, limiter `public` au strict nécessaire, journaliser les accès. *(L'accès légitime de `staff` par compte reste préservé.)*
 
**Constat B — Secret de sauvegarde stocké en clair dans MySQL**
- **Recoupement SMB → MySQL :** `staff_roster.txt` (lu avec le compte `jdoe`) indique que le mot de passe du compte `adminservice` « ne devrait PAS être stocké dans la table MySQL `system_config` » → c'est exactement là qu'on va le chercher.
- **Preuve :** `mysql -h 172.22.0.12 -u root -p'enumR0ot' --skip-ssl employees -e 'SELECT * FROM system_config;'` → `backup_pw = BaK-2024-c0ld!` pour `backup_user = adminservice`, **en clair**. (Aussi : `admin_portal`, `smtp_relay` internes.)
- **Condition d'accès :** compte root **fourni** par ACME (inspection) — ne prouve pas qu'un invité y accède, mais prouve un **secret stocké en clair**.
- **Donnée métier sensible :** la table `salaries` (rémunérations) + l'annuaire `employees` — données RH confidentielles.
- **Risque :** le mot de passe du compte de sauvegarde `adminservice` (vu dans SMB) est lisible et réutilisable sur d'autres services ; fuite RH.
- **Recommandation :** ne jamais stocker de secret en clair (coffre/gestionnaire de mots de passe), comptes à moindre privilège, rotation du secret `BaK-2024-c0ld!` désormais exposé, accès restreint aux tables RH.
 
**Annuaire interne (staff_roster.txt, compte `jdoe`) :** jdoe (IT), asmith (Support), adminservice (compte de sauvegarde), mharrison (Marcus Harrison, Executive).
 
## Profil SNMP (mission 2c)
Obtenu avec `snmpwalk -v2c -c public 172.22.0.14 1.3.6.1.2.1.1` (community triviale `public`) :
- **Modèle/OS :** Cisco IOS, routeur **ENUM-2901**, version **15.7(3)M3** (2018).
- **Nom :** `enum-edge-router-01` · **Contact :** `noc@enum.lab` · **Emplacement :** « HQ Datacenter - Rack 12 - Edge Rack ».
- **Utile à un attaquant :** modèle + version IOS exacts (→ rechercher des CVE), emplacement physique, contact pour du pretexting.
- **Recommandation :** passer en **SNMPv3** (authentification + chiffrement) ; la community `public` n'est pas une protection.
 
## Trace réseau (mission 2d)
- **Preuve :** capture `tshark`/Wireshark sur le bridge `172.22.0.x` → la **community SNMP `public` apparaît en clair** ; filtre `tcp.flags.syn == 1` → paquets de scan visibles.
- **Ce que ça apprend à un observateur réseau :** le secret SNMP et qui scanne quels ports — **sans avoir vu le terminal**.
- **Limite / ce que ça ne prouve pas :** un secret plus long ne corrige pas l'absence de chiffrement ; et voir le trafic ≠ prouver qu'un IDS a déclenché une alerte.
 
## CVE (mission 3) — Apache path traversal
- **Produit/version :** bannière `Server: Apache/2.4.49` (via `curl -I`), associée à **CVE-2021-41773**.
- **Preuve :** requête normale `/etc/passwd` → **404** ; mais `curl --path-as-is 'http://127.0.0.1:8080/icons/.%2e/.%2e/.%2e/.%2e/etc/passwd'` → **lecture complète de `/etc/passwd`** (comptes système : root, www-data, backup…).
- **Conditions :** la version seule ne suffit pas — il faut aussi une **config permissive** (ex. `Require all granted` sur un répertoire aliasé/cgi). `%2e` = encodage URL du point, pour contourner un filtre naïf (rappel TP1 : **encoder ≠ chiffrer**).
- **Impact réel / limite :** on **lit un fichier** ; `/etc/passwd` ne donne pas les mots de passe (ils sont dans `/etc/shadow`) et ne prouve **pas** l'obtention d'un shell.
- **Recommandation :** mettre à jour vers une **version maintenue et corrigée** (≥ 2.4.51), durcir la config. **Vérifier :** la même requête renvoie 403/404 après patch.
 
## (Mission 4 — facultative) vsftpd backdoor
- `vsftpd 2.3.4` piégé : un login finissant par `:)` ouvre un shell sur le port 6200. Preuve : `id` → `uid=0(root)` **dans le conteneur** (pas sur la VM/Windows). Différence avec M3 : ici **contrôle du système** (shell), pas juste lecture d'un fichier.
 
## Conclusion
- **À corriger en premier :** le **secret `BaK-2024-c0ld!` stocké en clair** dans MySQL (+ réutilisé pour les sauvegardes). Un secret partagé/réutilisé compromis donne accès à plusieurs services à la fois — impact le plus large pour l'effort le plus faible. Ensuite : patcher l'Apache 2.4.49 vulnérable.
- **Comment le vérifier sans casser les usages utiles :** faire tourner le secret et le sortir de `system_config` → l'appli de sauvegarde doit toujours fonctionner avec le secret au coffre ; `staff` reste accessible par compte, seul l'anonyme est réduit ; après patch Apache, rejouer le test path traversal → doit renvoyer 403/404.
 
## Réponses aux questions du TP (pour l'oral / l'examen)
- **« Hôte vivant » vs « aucun port ouvert » :** pas contradictoire — le scan par défaut ne couvre qu'une sélection de ports TCP ; l'hôte peut n'exposer que de l'UDP (SNMP) ou un port hors sélection.
- **SYN (`-sS`) vs connect (`-sT`) :** mêmes ports trouvés en général. `-sS` fabrique des paquets bruts → **nécessite les privilèges root**, ne finit pas la poignée de main (moins vu des logs applicatifs). `-sT` passe par `connect()` de l'OS → pas de privilège spécial, poignée de main complète, plus souvent journalisée. **Une absence dans les logs applicatifs ne veut pas dire que le réseau n'a rien vu** (un capteur/IDS voit les SYN).
- **NSE :** scripts pour une question précise (`redis-info` → config/version Redis sans auth ; `-sC` → scripts par défaut). Info de version, de config, ou preuve de vulnérabilité selon le script.
- **Invité / compte fourni / autorisation / secret exposé :** invité = accès anonyme ; compte fourni = identifiants donnés pour l'audit ; autorisation = droit légitime ; secret exposé = secret lisible sans y être autorisé. Ne pas tout classer « sans authentification ».
- **Capture :** le chiffrement protège le **contenu** (la community, les identifiants) mais laisse observable le fait qu'il y a un échange, les IP/ports, le volume.
 
## Captures (preuves) — matricule visible dans chaque terminal
 
1. **Découverte d'hôtes** 

 <img width="617" height="517" alt="1-nmap-hosts" src="https://github.com/user-attachments/assets/e27ade70-456e-451c-9a2c-0ec5ff5ca5a7" />  

`sudo nmap -sn 172.21.0.0/24` + `172.22.0.0/24`.

2. **Services & versions** 
 
 <img width="1317" height="762" alt="2-nmap-sv" src="https://github.com/user-attachments/assets/a9892108-3def-43af-89f0-111f54779e95" />  

`nmap -sV …` → la carte des ports/versions.

3. **SMB invité vs compte** 

 <img width="805" height="257" alt="3-smb" src="https://github.com/user-attachments/assets/e085ef3d-b290-40ad-9f9e-b23daa1ae877" />  

`smbclient //172.22.0.13/public -N` lit `policy.txt`, `staff` refuse l'anonyme.

4. **Secret en clair dans MySQL** 

 <img width="413" height="278" alt="4-mysql-secret" src="https://github.com/user-attachments/assets/41270b66-511b-4dc3-870c-0890e8f94efc" /> 

`SELECT * FROM system_config;` → `backup_pw = BaK-2024-c0ld!`.

5. **Community SNMP en clair (Wireshark)** 

 <img width="365" height="283" alt="5-snmp-clair" src="https://github.com/user-attachments/assets/3192bf87-d795-4ad2-9b8e-044e2ecce0fb" /> 

 filtre `snmp`, champ community = `public`.

6. **Path traversal Apache** 

 <img width="747" height="672" alt="6-cve-traversal" src="https://github.com/user-attachments/assets/dd20ec98-a956-40f1-b7ba-1979e56582d6" /> 

`curl --path-as-is '…/.%2e/.%2e/…/etc/passwd'` → contenu de `/etc/passwd`.