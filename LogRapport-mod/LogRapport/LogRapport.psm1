function logtest {

    write-host "ca marche"
    
}

function Export-LogRapport {
        <#
    .SYNOPSIS
        Demande un fichier de log 
        Exporte le fichier de log en type csv ou txt
        Les champs peuvent être filtrés pour exporter seulement les infos nécessaires
    .EXAMPLE
        Export-LogRapport -logs $questions -FileType csv -destination . 

    #>
    param (
        [Parameter(Mandatory)]$logs,
        [Parameter(Mandatory, HelpMessage = "-destination 'Path' ")]$destination,
        $FileType = 'csv'       
    )
    $date= (Get-Date).ToString('_yyyy_MM_dd_HHmm')
    if ($FileType -clike 'txt') {
    $logs | Format-Table -Property * -AutoSize | Out-File $destination\logexport$date.txt -width 40000 
    }
    elseif ($FileType -clike 'csv') {
    $logs | Export-Csv -Path $destination\logexport$date.csv -Delimiter ';'
    }  

}


# Règle regex pour filtrer les lignes de logs avec les patterns des fichiers
# Si jamais la structure des logs change cette section devras être modifié 
# avec la nouvelle structure de ligne des logs
# IgnorePatternWhitespace permet de rendre le regex plus lisible en permettant d'indenter chaque champs

    # Pour l'ajout d'un nouveau champs firewall ajouté le dans ListeChampsFirewall



    # Objet Regex pour identifier les logs Firewall avec ces champs 
$script:FirewallLogs = [regex]::new(@'
^(?<date>\d{4}-\d{2}-\d{2})\s+
(?<heure>\d{2}:\d{2}:\d{2})\s+
(?<appareil>\S+)\s+\[(?<niveau>\w+)\]\s+
(?<tousleschamps>timestamp=.*)$
'@, 'IgnorePatternWhitespace')

    # Objet Regex pour identifier l'énumération des champs Firewall restant incluant timestamp champ > group val
$script:ChampFirewall = [regex]::new(
'(?<champ>\w+)=(?:"(?<val>[^"]*)"|(?<val>\S+))')

    # Tableau de nom des champs restants à considérer dans les logs firewall en incluant timestamp
    # À modifier si les logs changent # Mis dans l'ordre du besoin lors de l'affichage de l'objet
$script:ListeChampsFirewall = @(
'timestamp', 'src_ip', 'dst_ip', 'src_port', 'dst_port', 'user_name', 'fw_rule_name', 'con_id',
'device_model', 'device_serial_id', 'log_id', 'log_type',
'log_component', 'log_subtype', 'log_version', 'severity', 'duration',
'fw_rule_id', 'fw_rule_section', 'fw_rule_type','nat_rule_id', 'nat_rule_name',
'gw_id_request', 'gw_name_request', 'user_group', 'web_policy_id', 'ips_policy_id',
'app_filter_policy_id','app_name', 'app_risk', 'app_technology', 'app_category', 'classification',
'app_resolved_by', 'app_is_cloud', 'ether_type', 'in_interface', 'out_interface',
'in_display_interface', 'out_display_interface', 'src_mac', 'dst_mac','src_country',
'src_trans_ip', 'src_trans_port','dst_country', 'protocol','src_zone_type', 'src_zone',
'dst_zone_type', 'dst_zone','packets_sent', 'packets_received', 'bytes_sent', 'bytes_received',
'con_event', 'hb_status', 'qualifier', 'log_occurrence'
)

    # Objet Regex pour identifier les logs Pihole 
    # Pihole avait des messages particuliers donc j'ai divisé chaque champs avec les exceptions
    # et le contenu de tous les champs en divisant le groupe message
$script:PiholeLogs = [regex]::new(@'
^(?<date>\w{3}\s+\d{1,2})\s+
 (?<heure>\d{2}:\d{2}:\d{2})\s+
 dnsmasq\[(?<pid>\d+)\]:\s+
 (?<message>
    (?<protocole>UDP|TCP)\s+
    (?<idrequete>\d+)\s+
    (?:(?<src_ip>[0-9a-fA-F.:]+)/(?<src_port>\d+)\s+)?   
    (?<action>.+?)(?:\[(?<typerequete>\w+)\])?\s+           
    (?:\(CNAME\)\s+)?                                       
    (?<domaine>\S+)\s+
    (?:
        (?<sens>is)\s+
        (?<res>(?<ipdemandee>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:.]+)$|.+)
       |
        (?<sens>from|to)\s+
        (?<res>.+)
    )                                         
)$
'@, 'Compiled, IgnorePatternWhitespace')

    # Objet Regex pour identifier les messages dans les fichiers PiHole qui sont des logs (exception)
$script:Pihole2 = [regex]::new(@'
^(?<date>\w{3}\s+\d{1,2})\s+
 (?<heure>\d{2}:\d{2}:\d{2})\s+
 dnsmasq\[\d+\]:\s+
 (?<message>.+)$
'@, 'Compiled, IgnorePatternWhitespace')


function Get-LogFileContent {
    <#
    .SYNOPSIS
        Demande un fichier de log et confirme si le path existe
        Créer un tableau de hachage avec le contenu 
        Affiche les logs suspects du contenu
        Crée une variable Global d'un log firewall ou pihole
    .EXAMPLE
        Get-LogFileContent "logfile_path"
    #>
    param (
        [Parameter(Mandatory)]
        [ValidateScript({ Test-Path $_ -PathType Leaf })]
        [string]$Path
    
    )
    # Récupération du contenu du fichier avec la méthode .NET plus rapide
    $logsFile = [System.IO.File]::ReadLines((Resolve-Path $Path))
    # Obtention du numéro de ligne du fichier log
    $numeroDeLigne = 0
    # Gestion des erreurs pour chaque ligne que les patterns Regex n'auront pas reconnu
    $nombreLigneIgnore = 0
    # Sortit de Get-date de ma boucle PIHole pour accéler la fonction
    $date = Get-date 
    $annee = (Get-Date).Year
    # Lecture et Écriture des lignes de log dans la variable résultat
    $resultat = foreach ($ligne in $logsFile) 
    {   
        # Incrémentation de la ligne traité
        $numeroDeLigne++

# Test chaque ligne (à cause des exceptions)si elle concorde avec mes objets Regex 
# (Utilisant Match mes regex) Une propriété Success = True existeras si une concordance est trouvé 


    try     {    
        $TestFirewall = $script:FirewallLogs.Match($ligne)
        $TestPihole = $script:PiholeLogs.Match($ligne)
        $TestPihole2  = $script:Pihole2.Match($ligne)



            # Dans le cas d'un log concordant avec mes objets regex de firewall
            
            if ($TestFirewall.Success) {
                # Récupère la ligne dans une variable et formatte ceux de temps et date 
                $grp = $TestFirewall.Groups
                $temps = [datetime]"$($grp['date'].Value) $($grp['heure'].Value)"

                # Création d'une table temporaire $val
                $val = @{}
                # Boucle qui lit tous les champs à partir timestamp et qui ajoute à la table le champ 
                # et la valeur correspondate au Regex
                foreach ($i in $script:ChampFirewall.Matches($grp['tousleschamps'].Value)) {
                    $val[$i.Groups['champ'].Value] = $i.Groups['val'].Value
                }

                # Construction de la table final avec les champs importants formattés et renommés
                $tab = [ordered]@{
                    Device      = 'Firewall'
                    LogType     = 'Firewall'
                    Date        = $temps.ToString('yyyy-MM-dd')
                    Heure       = $temps.ToString('HH:mm:ss')

                }
                # Boucle qui ajoute tous les champs restants dans la table créé par la boucle précédente
                # tab[$i] est la clé et $val[$i] est la valeur
                # Il y a trop de champs pour tous les renommer 
                foreach ($i in $script:ListeChampsFirewall) {
                    $tab[$i] = $val[$i]   
                }
            }

            # Dans le cas d'un log concordant avec mes objets regex de pihole
        
            elseif ($TestPihole.Success) {
            
                $grp2 = $TestPihole.Groups
                # Formattage de la date et de l'heure pour permettre d'uniformiser les logs 
                ### pas d'année ??? ###
                $temps = [datetime]"$($grp2['date'].Value) $annee $($grp2['heure'].Value)"
                if ($temps -gt $date){
                    $temps = $temps.AddYears(-1)
                }                
                # Je crée une table avec les valeurs retenue des patterns regex PiHole
                # Je renomme les champs à ma guise
                # Je transforme les éléments date et heure en type string
                $tab = [ordered]@{
                        Device      = 'Pihole'
                        LogType     = 'Dns'
                        Date        = $temps.ToString('yyyy-MM-dd')
                        Heure       = $temps.ToString('HH:mm:ss')
                        ProcessId   = $grp2['pid'].Value
                        Protocole   = $grp2['protocole'].Value
                        IdRequete   = $grp2['idrequete'].Value
                        IpSource    = $grp2['src_ip'].Value
                        PortSource  = $grp2['src_port'].Value
                        Action      = $grp2['action'].Value
                        TypeRequete = $grp2['typerequete'].Value
                        Domaine     = $grp2['domaine'].Value
                        Sens        = $grp2['sens'].Value
                        Res         = $grp2['res'].Value
                        IpDemande   = $grp2['ipdemandee'].Value
                        Message     = $grp2['message'].Value
                }
            }
            # Dans le cas d'un log concordant avec mes objets regex de pihole2 exception
            elseif ($TestPihole2.Success) {
                $grp3 = $TestPihole2.Groups
                
                $temps = [datetime]"$($grp3['date'].Value) $((Get-Date).Year) $($grp3['heure'].Value)"
                if ($temps -gt $date){
                    $temps = $temps.AddYears(-1)
                }  

                $tab = [ordered]@{
                    Device      = 'Pihole'
                    LogType = 'Dns_exception'
                    Date    = $temps.ToString('yyyy-MM-dd')
                    Heure   = $temps.ToString('HH:mm:ss')
                    Message = $grp3['message'].Value
                }
            }
            # Ici je capte tous se qui n'a pas eu de concordance avec mes Regex
            
            # Avec throw j'envoie le contenu de ligne pour permettre de voir quel ligne cause problème
            else {
                # Pour troubleshoot décommenter la ligne ci-dessous               
                throw #"Ligne non reconnue : $ligne"
                }

            # Transformation de la table en objet PS à chaque fin de boucle pour de meilleur manipulation
            # et PSTypeName me permets de tagger l'objet pour valider l'input de mes autres fonctions
            $tab.PSTypeName = 'logs'
            [pscustomobject]$tab
            }
    catch   {
        # Renvoie le numéro de ligne du document en erreur pour pouvoir l'inspecter par la suite et
        # ajuster les Regex
        # J'incremente ma variable qui mentionne que je n'ai pas reconnue cette ligne 
        $nombreLigneIgnore++
        # ligne pour comprendre quel erreur est arrivé dans le try catch ou la ligne mal capté
        Write-Warning "$($_.Exception.Message) `n Ligne numéro $numeroDeLigne non inscrite du fichier $Path"
        
        # Ferme le script si plus de 10 n'est pas reconnue
        if ($nombreLigneIgnore -gt 10) {
            Write-Warning -ErrorAction Stop "Plus de 10 lignes non reconnues dans $Path `n Vérifier les lignes de logs et les filtres regex."
            return
        }
            }
    }
    # renvoie une confirmation que la commande a bien lu tous les lignes du log
    if ($nombreLigneIgnore -eq 0) {
        Write-Host "La commande est réussite avec succès"            
    }
    # renvoie le nombre de lignes non lues par la fonction
    else {
        Write-Host "La commande a ignoré $nombreLigneIgnore ligne(s)"            
    }
    write-host "Les principaux logs vont s'affichés !"
        # Séparer les résultats selon le type de log pour l'affichage
    $fw = $resultat | Where-Object { $_.Device -eq 'Firewall' }
    $ph = $resultat | Where-Object { $_.Device -eq 'Pihole' }

    if ($fw) {
        # Mettre le pscustomobject dans une variable global
    $global:LogsFirewall += @($resultat)
    Write-Host "La totalité du fichier est ajoutés à la variable `$LogsFirewall"
    write-host "Voici vos logs Firewall filtrer par src_ip et dst_ip avec le plus de denied !"
        
    # Afichage du log Firewall avec les conditions jugées importantes pour détecter un flux suspect

    $fw | Where-Object log_subtype -Match "Denied" | Group-Object src_ip, dst_ip | Sort-Object Count -Descending |
    Format-Table @{ Label = 'Count';    Expression = { $_.Count } },
                 @{ Label = 'IpSource'; Expression = { $_.Group[0].src_ip } },
                 @{ Label = 'IpDest';   Expression = { $_.Group[0].dst_ip } },
                 @{ Label = 'PortDest'; Expression = { $_.Group[0].dst_port } },
                 @{ Label = 'User';     Expression = { $_.Group[0].user_name } },
                 @{ Label = 'Statut';   Expression = { $_.Group[0].log_subtype } } -AutoSize |
    Out-Host
    }
    if ($ph) {

        # Mettre le pscustomobject dans une variable global
    $global:LogsPihole += @($resultat)
    Write-Host "La totalité du fichier est ajoutés à la variable `$LogsPihole"
    write-host "Voici vos logs PiHole contenant les Ips susppectes avec leur compte d'action bloqué ou refusé !"
    
        # Afichage du log PiHole avec les conditions jugées importantes pour détecter un ip suspect    
    
    $ph | Where-Object { $_.Action -match 'blocked|denied' } | Group-Object IpSource |
    Sort-Object Count -Descending |
    Format-Table @{ Label = 'Count';     Expression = { $_.Count } },
                 @{ Label = 'IpSource';  Expression = { $_.Group[0].IpSource } },
                 @{ Label = 'Action_blocked';   Expression = { @($_.Group | Where-Object Action -match 'blocked').Count } },
                 @{ Label = 'Action_denied';   Expression = { @($_.Group | Where-Object Action -match 'denied').Count } } -AutoSize |
    Out-Host
    }         
}
    
    
function Select-Log {
    <#
    .SYNOPSIS
        Permets avec des filtres de champs de sélectionné les informations désirés
    .EXAMPLE
        Select-Log -logs $LogsPihole -IpSource 10.1.5.14 -Action query  
    .PARAMETER logs
        Logs à filtrer, obtenus avec Get-LogFileContent ($LogsFirewall ou $LogsPihole).
    .PARAMETER IpSource
        Firewall et Pi-hole : adresse IP du poste source. Ex. 10.1.5.14 ou '10.1.5.*'
    .PARAMETER IpDest
        Firewall : adresse IP de destination. Ex. 17.248.199.66
    .PARAMETER PortDest
        Firewall : port de destination. Ex. 443
    .PARAMETER User
        Firewall : nom de l'utilisateur. Ex. barney
    .PARAMETER Regle
        Firewall : nom de la règle appliquée. Ex. 'Web Browsing'
    .PARAMETER Statut
        Firewall : décision du pare-feu (log_subtype). Valeurs : Allowed, Denied
    .PARAMETER Evenement
        Firewall : étape de la connexion (con_event). Valeurs : Start, Stop
    .PARAMETER DestFQDN
        Firewall : nom de domaine de la destination, ajouté par Add-FQDN. Ex. '*apple*'
    .PARAMETER Domaine
        Pi-hole : domaine demandé ou répondu. Ex. '*google.com'
    .PARAMETER TypeRequete
        Pi-hole : type de requête DNS. Valeurs : A, AAAA, HTTPS, PTR, TXT...
    .PARAMETER Action
        Pi-hole : action de Pi-hole. Ex. query, reply, cached, forwarded, '*blocked*'
    .PARAMETER Res
        Pi-hole : résultat de la requête. Ex. NXDOMAIN, '<CNAME>'
    .PARAMETER IpDemande
        Pi-hole : adresse IP obtenue dans la réponse. Ex. '142.250.*'
    .PARAMETER Message
        Pi-hole : texte complet du message. Ex. '*custom.list*'    
    #>    
    param (
        [Parameter(Mandatory)]
        [PSTypeName('logs')][object[]]$logs,
        # mettre les champs sans avoir à mettre " " à chaque filtre
        #### Champs
        [string]$LogType     = '*',
        [string]$IpSource    = '*',

        ### Champs Firewall
        [string]$IpDest      = '*',
        [string]$PortDest    = '*',
        [string]$User        = '*',
        [string]$Regle       = '*',
        [string]$Statut      = '*',    
        [string]$Evenement   = '*',    
        [string]$DestFQDN    = '*',

        ### Champs PiHole
        [string]$Domaine     = '*',
        [string]$TypeRequete = '*',
        [string]$Action      = '*',
        [string]$Res         = '*',
        [string]$IpDemande   = '*',
        [string]$Message     = '*'
    )

    try {
        
        $i = 0
        $count = $logs.Count
        # Transcris les valeur de chaque ligne au paramètre de log demandé (simplifie les filtres)
        $affichage = @(
        do {
            $log = $logs[$i]

        if ($log.Device -eq 'Firewall') {
            if ($log.src_ip       -like $IpSource  -and
                $log.LogType      -like $LogType   -and
                $log.dst_ip       -like $IpDest    -and
                $log.dst_port     -like $PortDest  -and
                $log.user_name    -like $User      -and
                $log.fw_rule_name -like $Regle     -and
                $log.log_subtype  -like $Statut    -and
                $log.con_event    -like $Evenement -and
                $log.DestFQDN     -like $DestFQDN) {
                $log
            }
        }
        elseif (
                $log.IpSource    -like $IpSource    -and
                $log.LogType     -like $LogType     -and                
                $log.Domaine     -like $Domaine     -and
                $log.TypeRequete -like $TypeRequete -and
                $log.Action      -like $Action      -and
                $log.Res         -like $Res         -and
                $log.IpDemande   -like $IpDemande   -and
                $log.Message     -like $Message 
                )
                {$log}
                
            $i++
        } while ($i -lt $count)
                    )
    }
    catch {
        Write-Error $_.Exception.Message
    }


        # Séparer les résultats selon la propriété Device
    $firewall = $affichage | Where-Object { $_.Device -eq 'Firewall' }
    $dns_exception = $affichage | Where-Object { $_.LogType -eq 'Dns_exception'}
    $dns = $affichage | Where-Object { $_.LogType -eq 'Dns'}
            # Afficher logs firewall
    if ($firewall) {
        $firewall | Format-Table Date, Heure, src_ip, dst_ip, DestFQDN, dst_port, user_name, fw_rule_name, log_subtype -AutoSize |
        Out-Host
    }
            # Afficher logs Pihole
    elseif ($dns) {
        $dns | Format-Table Date, Heure, IpSource, Domaine, Action, Message -AutoSize |
        Out-Host
    }
            # Afficher les Dns_exception
    else {
        $dns_exception | Format-Table Date, Heure, Message -AutoSize | Out-Host
    }
    return $affichage
}
function Add-FQDN {
    <#
    .SYNOPSIS
        Ajoute aux logs firewall le nom de domaine (FQDN) de leur adresse IP de destination.
        Ajoute à chaque log firewall une propriété DestFQDN, qui contient
        le nom de domaine associé à son adresse IP de destination (dst_ip) trouvé 
        dans les logs firewall.
        La colonne DestFQDN est ensuite disponible dans $LogsFirewall et dans Select-Log.

    .PARAMETER logs
        si vous avez un log firewall custom
        par défault la var global $LogsFirewall est attribué

    .PARAMETER piholeLogs
        si vous avez un log PiHole custom
        par défault la var global $LogsPihole est attribué

    .EXAMPLE
        Add-FQDN -logs 
        Add-FQDN -logs $LogsCustom -piholeLogs $LogsPiholeCustom
    #>   
    param (
        [PSTypeName('logs')][object[]]$logs = $Global:LogsFirewall,
        [PSTypeName('logs')][object[]]$piholeLogs = $Global:LogsPihole
    )

    # Table IP -> domaine
    $domaine_ip = @{}


        foreach ($i in $piholeLogs) {
        if ($i.IpDemande -and $i.Action -match 'reply') {
            $domaine_ip[$i.IpDemande] = $i.Domaine
        }
    }

    # ajouter le FQDN à chaque log firewall
    $c = 0
    do {
        # ligne $log    
        $log = $logs[$c]          
        # Si il y a une dst_ip sur la ligne
        if ($log.dst_ip) {
            $log | Add-Member -NotePropertyName DestFQDN -NotePropertyValue $domaine_ip[$log.dst_ip] -Force
        }
        $c++
    } while ($c -lt $logs.Count)
}

function Clear-Logs {
     <#
    .SYNOPSIS
        Nettoie toutes les variables logs Global existantes généré par Get-LogContent
    #>

        Remove-Variable LogsFirewall, LogsPihole -Scope Global
  
    Write-Host "Variables de logs effacées"
}

