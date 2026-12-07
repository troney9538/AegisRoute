$ErrorActionPreference='Stop'
$zip=Join-Path $PSScriptRoot 'AegisRoute_Destination_Entry.zip'
if(-not(Test-Path -LiteralPath $zip)){throw "Missing package: $zip"}
$prepared=$false;$complete=$false
$transfer=Join-Path ([IO.Path]::GetTempPath()) ('aegis-destination-entry-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $transfer | Out-Null
function Send-Stage([string]$target){
    scp "$zip" "troney@${target}:/home/troney/"
    if($LASTEXITCODE -ne 0){throw "Transfer failed: $target"}
    $code="import pathlib,tempfile,zipfile; h=pathlib.Path.home(); w=pathlib.Path(tempfile.mkdtemp(prefix='aegis-destination-entry-package.',dir=h)); zipfile.ZipFile(h/'AegisRoute_Destination_Entry.zip').extractall(w); (h/'aegis-destination-entry-package-path').write_text(str(w/'destination-entry-stage'))"
    $encoded=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($code))
    ssh "troney@$target" "echo $encoded | base64 -d | python3"
    if($LASTEXITCODE -ne 0){throw "Extraction failed: $target"}
}
function Invoke-Stage([string]$target,[string]$action){
    Write-Host "`n=== $target : $action ===" -ForegroundColor Cyan
    ssh -tt "troney@$target" "python3 `$(cat /home/troney/aegis-destination-entry-package-path)/actions.py $action"
    if($LASTEXITCODE -ne 0){throw "Destination stage stopped: $target : $action"}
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
    Send-Stage '192.168.1.189'
    scp "$bundle" 'troney@192.168.1.189:/home/troney/aegis-native-mesh-vm-bundle.tar.gz'
    if($LASTEXITCODE -ne 0){throw 'Destination bundle transfer failed'}
    Invoke-Stage '192.168.1.189' 'prepare'
    $prepared=$true
    Invoke-Stage '10.50.0.10' 'verify'
    Invoke-Stage '192.168.1.189' 'enable'
    $complete=$true
    scp 'troney@10.50.0.10:/home/troney/aegis-native-destination-stage-result.json' (Join-Path $PSScriptRoot 'aegis-native-destination-stage-result.json')
    if($LASTEXITCODE -ne 0){throw 'Destination enabled; server proof receipt download failed'}
    Write-Host 'DESTINATION EXIT TRANSPORT VERIFIED; CIRCUIT PAYLOAD STILL PENDING' -ForegroundColor Green
}
finally{
    if($prepared -and -not $complete){
        try{Invoke-Stage '192.168.1.189' 'rollback'}catch{Write-Warning "Destination rollback needs attention: $_"}
    }
    Write-Host "Transfer receipts: $transfer"
}
