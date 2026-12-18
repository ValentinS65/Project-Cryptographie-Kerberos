# Project-Cryptographie-Kerberos
Mini-Kerberos - authentification par tickets

Le code de ce project est basé sur le protocole Kerberos du MIT présenté dans le papier :  "https://people.eecs.berkeley.edu/~prabal/resources/osprelim/SNS88.pdf ".
Le protocole Kerberos est un système d'authentification alternatif utilisant un tiers de confiance pour vérifier l'identité des utilisateurs.

# Pourquoi utiliser Kerberos ?

En milieu professionel il est courant pour les utilisateurs d'avoir besoin d'accéder à de multiples services et/ou documents. Pour s'assurer que le dit utilisateur possède les autorisations nécessaire pour utiliser ces services, on utilise un système d'authentification.

Dans un réseau d'utilisateurs utilisants des services sur plusieurs ordinateurs il existe alors trois approches pour donner l'accès aux services :
 - On peut entièrement se reposer sur la machine utilisée pour se connecter pour empêcher les accès non autorisés;

 - On peut aussi demander à l'hôte de prouver son identité, mais croire l'hôte quand à l'identité de l'utilisateur;

 - Pour finir on peut demander à l'utilisateur de prouver son identité pour chaque service.

Dans un environnement fermé la première approche suffit, et même dans un environnement plus ouvert, avec un accès autorisé à un nombre restreint de personne, la deuxième approche suffirait grâce à l'utilisation des programmes "rlogin" ou "rsh". 

Mais que ce passe t'il lorsque que l'on doit non seulement donner des accès priviligiés à nos employés, mais aussi être capable d'honorer des requêtes d'hôtes qui ne sont pas sous le contrôle de notre organisation ?

Dans ce cas on doit forcer l'utilisateur à se connecter à chaque service. Le serveur doit aussi prouver son identité pour éviter les attaques de type "Man in the Middle".

Notre environnement devrait mettre en place plusieurs exigences sur le mécanisme d'identification. Premièrement, il doit être sécurisé, c'est à dire qu'il doit être difficile pour un attaquant potentiel de trouver un maillon faible dans le processus d'authentification. Il doit être impossible de récupérer les informations permettant d'usurper un utilisateur simplement en observant le réseau.

De plus il faut qu'il soit fiable, en effet le systeme d'authentification permet d'accèder à de nombreux service, si celui ci n'est pas fiable les services ne le seront pas non plus.

Ensuite il doit être transparent, dans l'idéal les utilisateurs ne devraient même pas remarquer quand l'authentification prend place.

Pour finir il doit être facilement extensible pour accueillir les futures évolutions du nombre d'utilisateurs.

Kerberos est un protocole satisfaisant tout les critères ci-dessus. Quand un utilisateur se connecte à un poste de travail, de son point de vue, cela suffit à prouver son identité sur l'entièreté du réseau. La sécurité de Kerberos repose sur plusieurs serveurs d'authentification, ces serveurs vont confier à l'utilisateur un "badge" prouvant son identité.

# Comment fonctionne Kerberos ?

Kerberos stocke une base de donnée des clients associés à leur clé privée. La clé privée est un large nombre connu uniquement de Kerberos et du client à laquelle elle appartient.

De plus, comme Kerberos connait l'ensemble des clés privées il peut générer des clés temporaires, appelées clés de session, qui seront données uniquement à deux clients leur permettant de communiquer entre eux de manière sécurisée.

Kerberos prévoit trois niveaux de protection selon les besoins, commençant d'abord de la simple authentification, puis de l'authentification pour chaque message ("safe message") et pour finir authentification de chaque message tout en les chiffrant ("private message").


Résumé des avantages de Kerberos :

    - Le système de tickets uniques utilisé par Kerberos permet une authentification plus rapide.
    - Les services et les clients peuvent s’authentifier mutuellement.
    - La période d’authentification est particulièrement sûre en raison de l’horodatage limité.
    - Répond aux exigences des systèmes distribués modernes
    - Réutilisable tant que l’horodatage du ticket est encore valide, l’authentification évite aux utilisateurs d’avoir à saisir à nouveau leurs informations de connexion pour accéder à d’autres ressources.
    - Les clés secrètes multiples, l’autorisation de tiers et la cryptographie assurent une sécurité de premier ordre



# Présentation du project

Dans ce project nous allons implémenter une version simplifier de ce protocol en ce basant sur le papier présenté par le MIT. Nous refererons à la logique présente dans le paier pour construire une architecture illustré par le schéma suivant :

![Schéma Kerberos maison](Schéma Kerberos maison.png)

Pour installer l'environnement d'exécution qui permet d'installer les modules et d'exécuter le code :
```bash
# Pour Linux
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Ajouter notre utilisateur et mot de passe dans la base de donnée :
```bash
python3
from helper import insert_user 
insert_user('user','12341234123412341234123412341234')
exit()
```

Pour lancer le serveur d'authentification :
```bash
python3 authentification.py --name auth14 --port 5000
```

Pour lancer le serveur de distribution de ticket :
```bash
python3 TGS.py --name Kerberos --port 5025
```

Pour lancer le serveur resssource :
```bash
python3 service.py --name Web2 --password 1234 --port 5050
```

Pour lancer le client de connexion :
```bash
python3 client.py --username user --auth http://localhost:5000 --sgt http://localhost:5025 --resource http://localhost:5050
# --auth est l'adresse du serveur d'authentication
# --sgt est l'adresse du serveur de distribution de ticket
# --resource est l'adresse du serveur ressource
```
Voici les différentes commandes à utiliser dans le client :
```bash
gat # get auth token
gst # get service token
get # get resource (avec le nom ici test)
exit
```

# Problème et amélioration possible ?

Voici quelques attaques typiques qui peuvent se produire :

    Attaque du ticket d’or : Il s’agit de l’attaque la plus préjudiciable. Dans cette attaque, les pirates détournent le service de distribution de clés d’un utilisateur authentique en utilisant des tickets Kerberos. Elle vise principalement les environnements Windows avec Active Directory (AD) utilisé pour le contrôle des privilèges d’accès.
    Attaque par ticket d’argent : Un ticket d’authentification de service falsifié est appelé ticket d’argent. Un pirate peut produire un ticket d’argent en déchiffrant le mot de passe d’un compte d’ordinateur et en l’utilisant pour construire un faux ticket d’authentification.
    Passez le ticket : En générant un faux TGT, le pirate construit une fausse clé de session et la présente comme un justificatif légitime.
    Attaque par hachage : Cette tactique consiste à obtenir le hachage du mot de passe NTLM d’un utilisateur, puis à transmettre ce hachage pour l’authentification NTLM.
    Kerberoasting : Cette attaque vise à obtenir des hachages de mots de passe pour des comptes d’utilisateurs Active Directory avec des valeurs servicePrincipalName (SPN), tels que des comptes de service, en abusant du protocole Kerberos.


# Sources 

Choix de la db : https://web.mit.edu/kerberos/krb5-latest/doc/admin/dbtypes.html

Compréhension du protocole : https://people.eecs.berkeley.edu/~prabal/resources/osprelim/SNS88.pdf

https://web.mit.edu/Kerberos/dialogue.html

Compréhension d'AES : https://strongwind.dev/Kerberos/security/aes-standardization/

Exemple d'implementation : https://basillabib.com/post/implementing-kerberos-authentication-system-from-scratch/