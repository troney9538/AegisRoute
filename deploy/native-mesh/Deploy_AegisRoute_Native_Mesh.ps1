$ErrorActionPreference='Stop'
$zip=Join-Path $PSScriptRoot 'AegisRoute_Native_Mesh_Entry_Exit.zip'
if (-not (Test-Path -LiteralPath $zip)) { throw "Missing package: $zip" }
$started=@()
$done=$false
$transfer=Join-Path ([IO.Path]::GetTempPath()) ('aegis-native-mesh-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $transfer | Out-Null
function Send-Package([string]$target) {
    scp "$zip" "troney@${target}:/home/troney/"
    if ($LASTEXITCODE -ne 0) { throw "Package transfer failed: $target" }
    $code="import pathlib,tempfile,zipfile; h=pathlib.Path.home(); w=pathlib.Path(tempfile.mkdtemp(prefix='aegis-native-mesh-package.',dir=h)); zipfile.ZipFile(h/'AegisRoute_Native_Mesh_Entry_Exit.zip').extractall(w); (h/'aegis-native-mesh-package-path').write_text(str(w/'native-mesh-package'))"
    $encoded=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($code))
    ssh "troney@$target" "echo $encoded | base64 -d | python3"
    if ($LASTEXITCODE -ne 0) { throw "Package extraction failed: $target" }
}
function Remote([string]$target,[string]$action) {
    Write-Host "`n=== $target : $action ===" -ForegroundColor Cyan
    ssh -tt "troney@$target" "python3 `$(cat /home/troney/aegis-native-mesh-package-path)/actions.py $action"
    if ($LASTEXITCODE -ne 0) { throw "Native deployment stopped on $target : $action" }
}
try {
    Send-Package '10.50.0.10'
    Remote '10.50.0.10' 'prepare'
    $receipt=ssh 'troney@10.50.0.10' 'cat /home/troney/aegis-native-mesh-build.json'
    if ($LASTEXITCODE -ne 0) { throw 'Build receipt unavailable' }
    $meta=($receipt -join "`n") | ConvertFrom-Json
    $bundle=Join-Path $transfer 'aegis-native-mesh-vm-bundle.tar.gz'
    scp 'troney@10.50.0.10:/home/troney/aegis-native-mesh-vm-bundle.tar.gz' "$bundle"
    if ($LASTEXITCODE -ne 0) { throw 'VM bundle download failed' }
    if ((Get-FileHash -LiteralPath $bundle -Algorithm SHA256).Hash.ToLowerInvariant() -ne $meta.bundle_sha256) { throw 'VM bundle hash mismatch' }
    foreach ($target in @('192.168.1.189','192.168.1.187')) {
        Send-Package $target
        scp "$bundle" "troney@${target}:/home/troney/aegis-native-mesh-vm-bundle.tar.gz"
        if ($LASTEXITCODE -ne 0) { throw "VM bundle transfer failed: $target" }
        Remote $target 'prepare'
        $started += $target
    }
    Remote '10.50.0.10' 'deploy'
    $started += '10.50.0.10'
    Remote '192.168.1.187' 'entry-probe'
    foreach ($target in @('192.168.1.189','192.168.1.187')) { Remote $target 'enable' }
    Remote '10.50.0.10' 'enable'
    $done=$true
    scp 'troney@10.50.0.10:/home/troney/aegis-native-mesh-result.json' (Join-Path $PSScriptRoot 'aegis-native-mesh-result.json')
    if ($LASTEXITCODE -ne 0) { throw 'Services are running; server receipt transfer failed' }
    scp 'troney@192.168.1.187:/home/troney/aegis-native-entry-result.json' (Join-Path $PSScriptRoot 'aegis-native-entry-result.json')
    if ($LASTEXITCODE -ne 0) { throw 'Services are running; client receipt transfer failed' }
    Write-Host 'NATIVE TRANSPORT INFRASTRUCTURE RUNNING AND ENABLED; PAYLOAD AUTHORIZATION DENIED' -ForegroundColor Green
    Write-Host 'Git push remains pending the integrated result review and credential/payload wiring.'
}
finally {
    if (-not $done) {
        foreach ($target in @($started | Sort-Object { if ($_ -eq '10.50.0.10') {0} else {1} })) {
            try { Remote $target 'rollback' } catch { Write-Warning "Rollback needs attention on $target : $_" }
        }
    }
    Write-Host "Transfer receipts: $transfer"
}
