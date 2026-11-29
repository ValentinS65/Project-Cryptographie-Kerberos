# Project-Cryptographie-Kerberos
Mini-Kerberos - authentification par tickets

Le code de ce project est basé sur le protocol Kerberos du MIT présenté dans le papier :  "https://people.eecs.berkeley.edu/~prabal/resources/osprelim/SNS88.pdf ".
Le protocol Kerberos est un système d'authentification alternatif utilisant un tier de confiance pour vérifier l'identité des utilisateurs.

# Pourquoi utiliser Kerberos ?

En milieu professionelle il est courant pour les utilisateurs d'avoir besoin d'accèder à de multiples services et documents. Pour s'assurer que le dit utilisateur possède les autorisations nécessaire pour utiliser ces services on utilise un système d'authentification. C'est ce qui est accompli lorsque l'utilisateur ce connecte au réseau.

Dans un réseau d'utilisateur utilisant des services sur plusieurs ordinateurs il existe alors trois approches donné l'accès aux services :
 - Ainsi on peut entièrement ce reposé sur la machine utilisé pour ce connecté pour empecher les accès non autorisés.

 - On peut aussi demander à l'hôte de prouver son identité  mais croire l'hôte quand à l'identité de l'utilisateur

 - Pour finir on peut demander à l'utilisateur de prouver son identité pour chaque service

Dans un environnement fermé la première approche suffit et même dans un environnement plus ouvert avec un accès autorisé à un nombre restreint de personne la deuxième approche suffirait grâce à l'utilisation des programmes "rlogin" ou "rsh". 

Mais que ce passe t'il lorsque que l'on doit non seulement donner des accès priviligiés à nos employés mais aussi être capable d'honorer des requête d'hôte qui ne sont pas sous le contrôle de notre organisation ?

Dans ce cas on doit forcer l'utilisateur à ce connecter à chaque service. Le serveur doit aussi prouver son identité pour eviter les attaques de type "Man in the middle".

Notre environnement devrait mettre en place plusieurs exigences sur le mecanisme d'identification. Premièrement, il doit être sécurisé, c'est à dire qu'il doit être difficile pour un attaquant potentiel de trouvé un maillon faible dans le processus d'authentification. Il doit être impossible de récupérer les informations permettant d'usurper un utilisateur simplement en observant le réseau.

De plus il faut qu'il soit fiable, en effet le systeme d'authentification permettant d'accèder à de nombreux service, si celui ci n'est pas fiable les services ne le seront pas non plus.

Ensuite il doit être transparent, dans l'idéal les utilisateurs ne dervaient même pas remarquer quand l'authentification prend place.

Pour finir il doit être facilement expendable pour accueillir les futures evolutions du nombres d'utilisateurs.

Kerberos est un protocol satisfaisant tout les critères ci dessus. Quand un utilisateur ce connecte à un poste de travail, de son point de vu, cela suffit à prouver son identité sur l'entiereté du réseau. La sécurité de Kerberos repose sur plusieurs serveurs d'authentification, ces serveurs vont confier à l'utilisateur un "badge" prouvant son identité.

# Comment fonctionne Kerberos ?


Traditionnellement, lorsque les utilisateurs accèdent aux systèmes informatiques, ils le font en saisissant un mot de passe. Le défi avec cette méthode d’authentification est que si les hackers obtiennent le mot de passe, ils peuvent prendre l’identité de l’utilisateur et accéder au réseau d’une organisation. Les organisations ont besoin d’un meilleur moyen de protéger leurs systèmes et leurs utilisateurs. C’est là qu’intervient Kerberos. 

Un Kerberos est un système ou un routeur qui fournit une passerelle entre les utilisateurs et Internet. Par conséquent, il permet d'empêcher les cybercriminels d'entrer dans un réseau privé. C’est un serveur dit « intermédiaire », car il se retrouve entre les utilisateurs finaux et les pages web qu’ils visitent en ligne.


Des avantages uniques

    Un système de tickets unique utilisé par Kerberos permet une authentification plus rapide.
    Les services et les clients peuvent s’authentifier mutuellement.
    La période d’authentification est particulièrement sûre en raison de l’horodatage limité.
    Répond aux exigences des systèmes distribués modernes
    Réutilisable tant que l’horodatage du ticket est encore valide, l’authentification évite aux utilisateurs d’avoir à saisir à nouveau leurs informations de connexion pour accéder à d’autres ressources.
    Les clés secrètes multiples, l’autorisation de tiers et la cryptographie assurent une sécurité de premier ordre



# Présentation du project

# Problème et amélioration possible ?

Voici quelques attaques typiques qui peuvent se produire :

    Attaque du ticket d’or : Il s’agit de l’attaque la plus préjudiciable. Dans cette attaque, les pirates détournent le service de distribution de clés d’un utilisateur authentique en utilisant des tickets Kerberos. Elle vise principalement les environnements Windows avec Active Directory (AD) utilisé pour le contrôle des privilèges d’accès.
    Attaque par ticket d’argent : Un ticket d’authentification de service falsifié est appelé ticket d’argent. Un pirate peut produire un ticket d’argent en déchiffrant le mot de passe d’un compte d’ordinateur et en l’utilisant pour construire un faux ticket d’authentification.
    Passez le ticket : En générant un faux TGT, le pirate construit une fausse clé de session et la présente comme un justificatif légitime.
    Attaque par hachage : Cette tactique consiste à obtenir le hachage du mot de passe NTLM d’un utilisateur, puis à transmettre ce hachage pour l’authentification NTLM.
    Kerberoasting : Cette attaque vise à obtenir des hachages de mots de passe pour des comptes d’utilisateurs Active Directory avec des valeurs servicePrincipalName (SPN), tels que des comptes de service, en abusant du protocole Kerberos.