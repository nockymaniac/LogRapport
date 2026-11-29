Le module LogRapport permet, en quelques commandes, de :
Get-LogContent
• lire un fichier de journaux de pare-feu ou de Pi Hole et découper chaque ligne en champs nommés (date, heure, IP source, IP destination, port, utilisateur, règle, etc.) 
• afficher tout de suite un résumé avec les colonnes les plus importantes, pour repérer les flux suspects (connexions refusées, requêtes DNS bloquées)
• Crée une variable avec le contenu du fichier pour le rendre facilement manipulable avec les autres fonctions 
Select-Log
• filtrer les journaux selon un ou plusieurs filtres combinés + de 5 (IPsource, IPdestination, port, utilisateur, nom de règle, etc.)
Add-FQDN 
• associer chaque adresse IP de destination du pare-feu au nom de domaine (FQDN) trouvé dans les journaux Pi Hole, pour pouvoir filtrer aussi sur ce nom 


Export-LogRapport
• exporter le résultat dans un fichier CSV (ouvrable dans Excel) ou texte, pour le joindre à un rapport
Logtest et Clear-Logs
• Sont 2 fonctions pour agrémenter l’usage du module. Logtest test si l’importation du module a fonctionné et Clear-Logs nettoie les variables globals créer par Get-LogContent 



######### Installation   
install.ps1
# Installe le module LogRapport   

## powershell -ExecutionPolicy Bypass -File .\install.ps1  ##



### ensuite éxécuter cette commande	###	Import-Module LogRapport -Force -Verbose     ###



