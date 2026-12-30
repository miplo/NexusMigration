# NexusMigration

## Notes de version

### v2.8.0 — Lecture des PDF, Word et Excel

- **Contenu lu :** PDF, Word (y compris `.doc`), Excel (y compris `.xls`), RTF, PowerPoint et OpenDocument sont lus pour y repérer des données sensibles. Un certificat médical nommé « doc1.pdf » n'échappe plus à l'analyse.
- La lecture se fait sur votre poste. Le texte n'est ni enregistré ni envoyé : seules les catégories repérées sont gardées.
- **« Données sensibles »** indique ce qui n'a pas pu être lu : PDF numérisés, fichiers protégés par mot de passe, abîmés ou de plus de 50 Mo.
- **Limite :** un PDF numérisé est une image. L'application le signale, mais ne sait pas le lire.
- Dans un long document, un mot isolé ne suffit plus à déclencher une alerte. Règlements, délibérations et guides ne sont signalés que s'ils contiennent un numéro personnel. L'IBAN d'une facture n'est pas signalé.
- Un bulletin de paie est confidentiel, et reste proposé vers les ressources humaines.
- Un fichier abîmé ou piégé ne peut pas bloquer l'application : la lecture se fait à part, avec un temps et une mémoire limités.
- L'analyse dure plus longtemps. La lecture du contenu peut être désactivée avant de la lancer.
- **À faire :** relancez vos analyses pour lire le contenu des documents. Les résultats existants et vos décisions sont conservés.

### v2.7.0 — Décisions, doublons renommés et fichiers inadaptés

- **Suivi des décisions :** pour chaque fichier du plan, ou plusieurs à la fois, notez un choix, une destination, un responsable et un commentaire. L'application ne touche pas aux fichiers.
- Les décisions sont conservées si vous relancez l'analyse du même dossier, et signalées à revoir si le fichier a changé. Elles figurent dans les exports CSV.
- **Doublons renommés :** « rapport - Copie » ou « rapport (2) » sont reconnus par leur contenu, quel que soit leur nom. La recherche relit plus de fichiers et peut donc durer plus longtemps ; elle peut être arrêtée.
- **Fichiers inadaptés :** bases Access, archives Outlook, raccourcis, blocs-notes OneNote et programmes sont signalés avec un conseil, dans « Compatibilité » (ancienne page « Noms et chemins »). Le plan les place dans « À traiter à part ».
- **Seuil d'ancienneté réglable**, de 1 à 30 ans, pour le diagnostic et le plan.
- **Export CSV** de la page « Données sensibles ».
- **À refaire :** les diagnostics et les plans déjà calculés sont retirés. Les analyses et les règles sont conservées.

### v2.6.2 — Données sensibles mieux repérées

- Les dossiers sociaux et de santé (MDPH, APA, RSA, ordonnances…) vont désormais dans « À arbitrer », sans destination.
- Les RIB, pièces d'identité et fichiers de mots de passe sont signalés.
- Les avenants, candidatures et sanctions de marchés publics ou d'urbanisme ne sont plus signalés comme données RH, ni le mot « bic » employé seul.
- Une analyse interrompue garde ce qui a été lu, et un bouton permet de la relancer. Elle était effacée au démarrage suivant.
- Une seconde ouverture ramène la fenêtre existante, au lieu d'effacer l'analyse en cours.
- Si l'enregistrement échoue pendant une analyse, elle s'arrête avec un message au lieu de rester bloquée.
- Si la base ne s'ouvre pas, un message l'explique. L'application se fermait sans rien dire.
- Les motifs s'affichent en toutes lettres, et ces notes sont en français.
- **À refaire :** les diagnostics et les plans déjà calculés sont retirés, car ils reposaient sur les anciennes règles. Les analyses sont conservées et mises à jour.

### v2.6.1 — Page blanche corrigée

- La v2.6.0 affichait une page blanche avec les versions récentes de WebView2.
- La barre des tâches porte l'icône de l'application.
- En cas d'erreur d'affichage, un message et un bouton « Recharger » s'affichent.
- Chaque version est ouverte et parcourue sous Windows avant sa publication.

### v2.6.0 — Un plan à relire, jamais appliqué

- « Appliquer les corrections » disparaît, avec le code capable de copier ou de renommer des fichiers.
- Les données de santé, sociales ou restreintes vont dans « À arbitrer », sans destination.
- Le plan conserve toute l'arborescence et reprend les noms proposés.
- La règle « RH & Paie » s'applique enfin ; elle est corrigée si vous ne l'aviez pas modifiée.
- Les dossiers et fichiers non lus sont listés, et l'analyse est signalée comme incomplète.
- Un dossier mal nommé ne compte plus que pour une anomalie.
- Les fichiers anciens sont « à examiner » : l'application ne conseille plus de les supprimer.
- Les fichiers CSV s'ouvrent en colonnes dans Excel.

### v2.5.0 — Interface repensée

- Menu latéral, page de synthèse et choix de l'analyse depuis chaque page.
- La structure des dossiers est propre à chaque analyse.
- Les messages peuvent être fermés.
- Les noms et les fichiers sensibles peuvent être recherchés et filtrés.
- Un dossier introuvable est signalé aussitôt.
- L'export PDF est plus rapide et ne coupe plus les lignes entre deux pages.

### v2.1.1 — Nouvelle clé de signature

- La clé de signature des mises à jour a changé : depuis la v2.0.0, l'installateur doit être lancé une fois à la main.

### v2.1.0 — Résultats exacts et base chiffrée

- Les noms contenant « _ » ou « - » et les textes ANSI sont reconnus ; les horodatages et codes-barres ne sont plus signalés.
- Les dossiers ne sont plus comptés comme des fichiers.
- Seuls des contenus identiques sont présentés comme doublons.
- Les règles de nommage suivent la documentation de Microsoft.
- La base locale est chiffrée.

### v2.0.0 — Installateur et mises à jour

- Installateur Windows et mises à jour signées, proposées au démarrage.

### Versions 1.x

- Le détail de ces versions, en anglais, se trouve dans le fichier `README.md` du projet.
