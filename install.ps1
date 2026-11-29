# Installe le module LogRapport

##  powershell -ExecutionPolicy Bypass -File .\install.ps1  ##


# Dossier de l'utilisateur sans admin trouvé dans $env:PSModulePath
$destination = ($env:PSModulePath -split ';' | Where-Object { $_ -like "$HOME*" })

# Copie le module dans le dossier module de l'utilisateur
New-Item $destination -ItemType Directory -Force
Copy-Item ".\LogRapport" $destination -Recurse -Force

Write-Host "LogRapport installé dans $destination"

# Débloque les fichiers des problèmes ExecutionPolicy 
Get-ChildItem (Join-Path $destination 'LogRapport') -Recurse | Unblock-File


### ensuite éxécuter cette commande dans votre terminal pour l'utiliser	>>>    Import-Module LogRapport -Force -Verbose

