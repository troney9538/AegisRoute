[CmdletBinding()]
param(
    [ValidatePattern('\A(?-i:[a-f0-9]{12})\z')]
    [string]$ProofTag = [Guid]::NewGuid().ToString('N').Substring(0, 12)
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$Tag = $ProofTag
$Run = "/run/aegis-http-proof-$Tag"
$Hosts = [ordered]@{ destination = 'troney@192.168.1.189'; client = 'troney@192.168.1.187'; server = 'troney@10.50.0.10' }
$Options = @('-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UpdateHostKeys=no',
             '-o','ConnectTimeout=6','-o','ForwardAgent=no','-o','ClearAllForwardings=yes',
             '-o','ServerAliveInterval=5','-o','ServerAliveCountMax=2')
$Endpoint = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'aegis-http-gen3-endpoint.sh')
$Server = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'aegis-http-gen3-server.sh')

function Encode-Shell([string]$Script) {
    [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Script.Replace([string][char]13, '') + [char]10))
}

function Stage-Role([string]$Role, [string]$Script, [string]$Arguments) {
    Write-Host "=== HTTP generation 3 $Role setup ==="
    & ssh -tt @Options $Hosts[$Role] "printf '%s' '$(Encode-Shell $Script)' | /usr/bin/base64 -d | /usr/bin/bash -s -- $Arguments"
    if ($LASTEXITCODE -ne 0) { throw "HTTP $Role setup exited $LASTEXITCODE." }
}

function Signal-Role([string]$Role, [string]$Signal) {
    if ($Signal -cnotin @('go','peer-ready','peer-received','stop')) { throw 'Invalid HTTP proof signal.' }
    & ssh -T @Options $Hosts[$Role] "umask 022; touch -- '$Run/control/$Signal'"
    if ($LASTEXITCODE -ne 0) { throw "HTTP $Role signal $Signal failed (exit $LASTEXITCODE)." }
}

function Wait-RoleLog([string]$Role, [string]$Marker, [int]$Seconds) {
    $Poll = $Seconds * 20
    & ssh -T @Options $Hosts[$Role] "for n in `$(seq 1 $Poll); do if grep -Fm1 -- '$Marker' '$Run/run.log'; then exit 0; fi; if test -e '$Run/end'; then exit 1; fi; sleep .05; done; exit 124"
    if ($LASTEXITCODE -ne 0) { throw "HTTP $Role did not reach $Marker (exit $LASTEXITCODE)." }
}

$CheckBoundary = @'
set -euo pipefail
role=$1 run=$2
case "$role" in
    destination) local_address=10.52.0.10; sender=10.52.0.1 ;;
    client) local_address=10.51.0.10; sender=10.51.0.1 ;;
    *) exit 1 ;;
esac
for n in {1..240}; do
    if [[ -f "$run/data/record.accepted" ]]; then
        ss -Htn4 | awk -v local_endpoint="$local_address:17443" -v sender="$sender" -v role="$role" '
            $1 == "ESTAB" && $4 == local_endpoint {
                split($5, address, ":")
                if (address[1] == sender && address[2] ~ /^[0-9]+$/) matched++
                else bad++
            }
            END {
                if (matched != 1 || bad) exit 1
                printf "HTTP_GEN3_BOUNDARY_SOURCE_PASS role=%s local=%s peer=%s\n", role, local_endpoint, sender
            }'
        exit 0
    fi
    if [[ -e "$run/end" ]]; then exit 1; fi
    sleep .05
done
exit 124
'@

function Observe-Boundary([string]$Role) {
    & ssh -T @Options $Hosts[$Role] "printf '%s' '$(Encode-Shell $CheckBoundary)' | /usr/bin/base64 -d | /usr/bin/bash -s -- '$Role' '$Run'"
    if ($LASTEXITCODE -ne 0) { throw "HTTP $Role boundary peer observation failed (exit $LASTEXITCODE)." }
}

$Attempted = [Collections.Generic.List[string]]::new()
$ProofPass = $false
$CleanupPass = $true
Write-Host "PROTECTED_HTTP_GEN3_TAG=$Tag"
try {
    foreach ($Role in @('destination','client')) {
        $Attempted.Add($Role)
        Stage-Role $Role $Endpoint "'$Role' '$Tag'"
    }
    $Attempted.Add('server')
    Stage-Role 'server' $Server "'$Tag'"
    Signal-Role 'server' 'go'
    Wait-RoleLog 'server' 'LIVE_ALLOW_WINDOW_ACTIVE' 30

    Signal-Role 'destination' 'go'
    Wait-RoleLog 'destination' 'BOUNDARY_LISTENER_READY role=destination' 12
    Signal-Role 'client' 'go'
    Wait-RoleLog 'destination' 'BOUNDARY_AUTHORIZATION_READY role=destination' 12
    Signal-Role 'client' 'peer-ready'
    Observe-Boundary 'destination'
    Signal-Role 'client' 'peer-received'

    Wait-RoleLog 'client' 'BOUNDARY_AUTHORIZATION_READY role=client' 12
    Signal-Role 'destination' 'peer-ready'
    Observe-Boundary 'client'
    Signal-Role 'destination' 'peer-received'
    Wait-RoleLog 'client' "HTTP_GEN3_CLIENT_PASS tag=$Tag bytes=2240" 15
    Wait-RoleLog 'destination' "HTTP_GEN3_DESTINATION_PASS tag=$Tag" 12
    $ProofPass = $true
}
catch {
    Write-Host "PROTECTED_HTTP_GEN3_FAILED $($_.Exception.Message)"
}
finally {
    foreach ($Role in $Attempted) {
        & ssh -T @Options $Hosts[$Role] "if test -d '$Run/control'; then umask 022; touch -- '$Run/control/stop'; elif test -e '$Run'; then exit 1; fi"
        if ($LASTEXITCODE -ne 0) { $CleanupPass = $false; Write-Host "HTTP_CLEANUP_SIGNAL_FAILED role=$Role" }
    }
    foreach ($Role in $Attempted) {
        Write-Host "=== HTTP $Role receipt ==="
        $Lines = @(& ssh -T @Options $Hosts[$Role] "if test ! -e '$Run'; then exit 2; fi; for n in `$(seq 1 400); do if test -f '$Run/end'; then cat '$Run/run.log'; exit 0; fi; sleep .1; done; tail -n 25 '$Run/run.log'; exit 124")
        $ReceiptResult = $LASTEXITCODE
        $Lines | Write-Host
        $Marker = if ($Role -ceq 'server') { 'LIVE_ALLOW_RESTORED_DENY' } else { "HTTP_ENDPOINT_CLEANUP role=$Role exit=0" }
        if ($ReceiptResult -eq 2 -and !$ProofPass) { continue }
        if ($ReceiptResult -ne 0 -or $Marker -cnotin $Lines) { $CleanupPass = $false }
    }
}

Write-Host "PROTECTED_HTTP_GEN3_RESULT tag=$Tag transfer_verified=$ProofPass cleanup_verified=$CleanupPass"
if (!$ProofPass -or !$CleanupPass) { exit 1 }
