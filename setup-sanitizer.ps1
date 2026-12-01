# setup-sanitizer.ps1 - active (ou desactive) la pseudonymisation des requetes
# d'IA sur le service Under The Bridge DEJA installe.
#
#   - met a jour bridge.exe + DLL du service depuis dist\ (nouveau build) ;
#   - ajoute le bloc "sanitizer" a la config du service (SOCKS 1080 inchange,
#     un seul service, une seule MAC : aucun risque NAC supplementaire) ;
#   - redemarre le service.
#
# Desactive par defaut : on l'active a la demande, puis -Disable pour revenir.
# Voir docs\SANITIZER.md pour le mode d'emploi complet.
#
# A lancer en administrateur, ou via setup-sanitizer.cmd (auto-elevation) :
#   setup-sanitizer.ps1                                             # Claude pseudonymise (defaut)
#   setup-sanitizer.ps1 -Format openai -Upstream http://127.0.0.1:11434   # modele local (Ollama)
#   setup-sanitizer.ps1 -Strict                                     # bloque si secret detecte
#   setup-sanitizer.ps1 -Disable                                    # retour a l'etat par defaut (eteint)
#
# Keep this file ASCII: Windows PowerShell 5.1 reads BOM-less scripts as ANSI.
param(
    [string]$Name     = "UnderTheBridge",
    [int]   $Port     = 8088,
    [string]$Upstream = "https://api.anthropic.com",
    [ValidateSet("anthropic","openai")]
    [string]$Format   = "anthropic",
    [string]$Detect   = "ip, email, secret",
    [string]$Rules    = "",
    [switch]$Strict,
    [switch]$Disable
)
$ErrorActionPreference = "Continue"
Set-Location $PSScriptRoot

function Log($m)  { Write-Host "-> $m" -ForegroundColor Green }
function Warn($m) { Write-Host "!  $m" -ForegroundColor Yellow }
function Die($m)  { Write-Host "x  $m" -ForegroundColor Red; exit 1 }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Die "A executer en administrateur (ou lancer setup-sanitizer.cmd)."
}

$svc = Get-Service $Name -ErrorAction SilentlyContinue
if (-not $svc) { Die "Service '$Name' introuvable : installer d'abord Under The Bridge (install.cmd)." }

$dest = Join-Path $env:ProgramFiles "UnderTheBridge"
$data = Join-Path $env:ProgramData "UnderTheBridge"
$conf = Join-Path $dest "bridge.conf"
$utf8 = New-Object System.Text.UTF8Encoding($false)
if (-not (Test-Path $conf)) { Die "Config introuvable : $conf" }
New-Item -ItemType Directory -Force $data | Out-Null

# Source du nouveau binaire : dist\ (depot) ou dossier du script (package).
if (Test-Path "dist\bridge.exe") { $src = "dist" } else { $src = "." }
if (-not (Test-Path "$src\bridge.exe")) { Die "bridge.exe introuvable dans $src (lancer build.cmd d'abord)." }

Log "Arret du service $Name (coupure reseau du bridge de quelques secondes)"
Stop-Service $Name -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 800

# -- Mise a jour de l'exe + DLL (OpenSSL : libssl / libcrypto) --
# Toujours : le binaire est le meme quel que soit on/off (pilote par la config).
# Ainsi -Disable installe aussi le dernier build et le met simplement en veille.
Copy-Item -Force "$src\bridge.exe" $dest
Get-ChildItem $src -Filter *.dll | Copy-Item -Destination $dest -Force
Get-ChildItem $dest -File | ForEach-Object {
    Remove-Item -LiteralPath $_.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue
}
Log "bridge.exe et DLL mis a jour dans $dest"

# -- Edition idempotente de la config --
Copy-Item -Force $conf "$conf.bak"
$text = [IO.File]::ReadAllText($conf, $utf8)
$nl = "`r`n"

function Set-Key($body, $key, $value) {
    if ($body -match "(?m)^\s*#?\s*$key\s*=.*$") {
        return [regex]::Replace($body, "(?m)^\s*#?\s*$key\s*=.*$", "$key = $value")
    }
    return $body.TrimEnd() + $nl + "$key = $value" + $nl
}

if ($Disable) {
    $text = Set-Key $text "sanitizer" "off"
    [IO.File]::WriteAllText($conf, $text, $utf8)
    Log "Pseudonymisation DESACTIVEE (sanitizer = off). SOCKS 1080 inchange."
} else {
    $audit = Join-Path $data "audit.log"
    $text = Set-Key $text "sanitizer"            "on"
    $text = Set-Key $text "sanitizer_listen"     "127.0.0.1:$Port"
    $text = Set-Key $text "sanitizer_upstream"   $Upstream
    $text = Set-Key $text "sanitizer_format"     $Format
    $text = Set-Key $text "sanitizer_detect"     $Detect
    $text = Set-Key $text "sanitizer_tls_verify" "on"
    $text = Set-Key $text "sanitizer_strict"     ($(if ($Strict) { "on" } else { "off" }))
    $text = Set-Key $text "sanitizer_audit"      $audit
    if ($Rules -ne "") { $text = Set-Key $text "sanitizer_rules" $Rules }
    [IO.File]::WriteAllText($conf, $text, $utf8)
    Log "Config mise a jour : sanitizer on, port $Port -> $Upstream"
}

# La config est verifiee par le service au demarrage.
try { Start-Service $Name -ErrorAction Stop } catch { Warn "Demarrage : $($_.Exception.Message)" }
Start-Sleep -Seconds 3
$svc = Get-Service $Name
$svc | Format-Table -AutoSize Status, Name, DisplayName
if ($svc.Status -ne "Running") {
    $log = Join-Path $data "bridge.log"
    if (Test-Path $log) { Write-Host "Dernieres lignes de $log :" -ForegroundColor Cyan; Get-Content $log -Tail 20 | ForEach-Object { Write-Host "   $_" } }
    Warn "La config invalide est sauvegardee ; restauration : copier `"$conf.bak`" sur `"$conf`" puis relancer."
    Die "Le service n'a pas redemarre (etat : $($svc.Status))."
}

Write-Host ""
if ($Disable) {
    Log "Termine. Le service ne fait plus que SOCKS (1080)."
} else {
    Log "Termine. Pseudonymisation active sur http://127.0.0.1:$Port"
    Log "Journal : $data\bridge.log    Audit : $data\audit.log"
    Write-Host ""
    Write-Host "Pour tester SANS toucher a ta session Claude Code actuelle :" -ForegroundColor Cyan
    Write-Host "  - ouvre un AUTRE terminal / dossier avec son propre .claude\settings.json" -ForegroundColor Cyan
    Write-Host "  - mets-y : ANTHROPIC_BASE_URL=http://127.0.0.1:$Port  et  ANTHROPIC_API_KEY=<ta cle>" -ForegroundColor Cyan
    Write-Host "  - sans cle : les requetes arrivent chez le fournisseur et reviennent en 401" -ForegroundColor Cyan
    Write-Host "    (preuve que toute la chaine fonctionne). Suis l'audit : Get-Content '$data\audit.log' -Wait" -ForegroundColor Cyan
}
