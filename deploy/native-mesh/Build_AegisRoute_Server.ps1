$ErrorActionPreference='Stop'
$zip=Join-Path $PSScriptRoot 'AegisRoute_Server_Native_Mesh.zip'
if (-not (Test-Path -LiteralPath $zip)) { throw "Missing package: $zip" }
$deployed=$false
$complete=$false
function Invoke-Server([string]$action) {
    Write-Host "`n=== AegisRoute server : $action ===" -ForegroundColor Cyan
    ssh -tt 'troney@10.50.0.10' "python3 `$(cat /home/troney/aegis-server-mesh-package-path)/actions.py $action"
    if ($LASTEXITCODE -ne 0) { throw "Server stage failed: $action" }
}
scp "$zip" 'troney@10.50.0.10:/home/troney/'
if ($LASTEXITCODE -ne 0) { throw 'Server package transfer failed' }
$code="import pathlib,tempfile,zipfile; h=pathlib.Path.home(); w=pathlib.Path(tempfile.mkdtemp(prefix='aegis-server-mesh-package.',dir=h)); zipfile.ZipFile(h/'AegisRoute_Server_Native_Mesh.zip').extractall(w); (h/'aegis-server-mesh-package-path').write_text(str(w/'native-mesh-package'))"
$encoded=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($code))
ssh 'troney@10.50.0.10' "echo $encoded | base64 -d | python3"
if ($LASTEXITCODE -ne 0) { throw 'Server package extraction failed' }
try {
    Invoke-Server 'prepare'
    Invoke-Server 'deploy-server'
    $deployed=$true
    Invoke-Server 'enable-server'
    $complete=$true
    scp 'troney@10.50.0.10:/home/troney/aegis-native-mesh-result.json' (Join-Path $PSScriptRoot 'aegis-native-mesh-result.json')
    if ($LASTEXITCODE -ne 0) { throw 'Server is running; result download failed' }
    Write-Host 'SERVER MESH VERIFIED AND ENABLED; CLIENT / DESTINATION INTEGRATION PENDING' -ForegroundColor Green
    Write-Host 'No client or destination VM was accessed. VPN payload authorization remains denied. Git push pending integrated validation.'
}
finally {
    if ($deployed -and -not $complete) {
        try { Invoke-Server 'rollback' } catch { Write-Warning "Server rollback needs attention: $_" }
    }
}
