$ErrorActionPreference='Stop'
$zip=Join-Path $PSScriptRoot 'AegisRoute_Client_Entry.zip'
if(-not(Test-Path -LiteralPath $zip)){throw "Missing package: $zip"}
$prepared=$false;$complete=$false
$transfer=Join-Path ([IO.Path]::GetTempPath()) ('aegis-client-entry-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $transfer | Out-Null
function Send-Stage([string]$target){
    scp "$zip" "troney@${target}:/home/troney/"
    if($LASTEXITCODE -ne 0){throw "Transfer failed: $target"}
    $code="import pathlib,tempfile,zipfile; h=pathlib.Path.home(); w=pathlib.Path(tempfile.mkdtemp(prefix='aegis-client-entry-package.',dir=h)); zipfile.ZipFile(h/'AegisRoute_Client_Entry.zip').extractall(w); (h/'aegis-client-entry-package-path').write_text(str(w/'client-entry-stage'))"
    $encoded=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($code))
    ssh "troney@$target" "echo $encoded | base64 -d | python3"
    if($LASTEXITCODE -ne 0){throw "Extraction failed: $target"}
}
function Invoke-Stage([string]$target,[string]$action){
    Write-Host "`n=== $target : $action ===" -ForegroundColor Cyan
    ssh -tt "troney@$target" "python3 `$(cat /home/troney/aegis-client-entry-package-path)/actions.py $action"
    if($LASTEXITCODE -ne 0){throw "Client stage stopped: $target : $action"}
}
try{
    Send-Stage '10.50.0.10'
    Invoke-Stage '10.50.0.10' 'preflight'
    $receipt=ssh 'troney@10.50.0.10' 'cat /home/troney/aegis-native-mesh-build.json'
    if($LASTEXITCODE -ne 0){throw 'Server build receipt unavailable'}
    $meta=($receipt -join "`n") | ConvertFrom-Json
    $bundle=Join-Path $transfer 'aegis-native-mesh-vm-bundle.tar.gz'
    scp 'troney@10.50.0.10:/home/troney/aegis-native-mesh-vm-bundle.tar.gz' "$bundle"
    if($LASTEXITCODE -ne 0){throw 'Public VM bundle download failed'}
    if((Get-FileHash -LiteralPath $bundle -Algorithm SHA256).Hash.ToLowerInvariant() -ne $meta.bundle_sha256){throw 'VM bundle checksum mismatch'}
    Send-Stage '192.168.1.187'
    scp "$bundle" 'troney@192.168.1.187:/home/troney/aegis-native-mesh-vm-bundle.tar.gz'
    if($LASTEXITCODE -ne 0){throw 'Client bundle transfer failed'}
    Invoke-Stage '192.168.1.187' 'prepare'
    $prepared=$true
    Invoke-Stage '192.168.1.187' 'entry-probe'
    Invoke-Stage '10.50.0.10' 'verify'
    Invoke-Stage '192.168.1.187' 'enable'
    $complete=$true
    scp 'troney@192.168.1.187:/home/troney/aegis-native-entry-result.json' (Join-Path $PSScriptRoot 'aegis-native-entry-result.json')
    if($LASTEXITCODE -ne 0){throw 'Client enabled; entry receipt download failed'}
    scp 'troney@10.50.0.10:/home/troney/aegis-native-client-stage-result.json' (Join-Path $PSScriptRoot 'aegis-native-client-stage-result.json')
    if($LASTEXITCODE -ne 0){throw 'Client enabled; server proof receipt download failed'}
    Write-Host 'CLIENT ENTRY AND EDGE TRANSPORT VERIFIED; DESTINATION PENDING; VPN PAYLOAD OFF' -ForegroundColor Green
}
finally{
    if($prepared -and -not $complete){
        try{Invoke-Stage '192.168.1.187' 'rollback'}catch{Write-Warning "Client rollback needs attention: $_"}
    }
    Write-Host "Transfer receipts: $transfer"
}
