<#
.SYNOPSIS
Restore the /data volume of the multi-container deployment from an archive made by backup.ps1.
.DESCRIPTION
Stops every Qertum container, runs the single-container restore.ps1 against qertum-data-init (the
only container that mounts the whole volume), and restarts the stopped containers in a finally block, also when the
operator declines the confirmation. Valkey keeps running. Requires PowerShell 7 (pwsh).
#>
#Requires -Version 7.0
param (
    [Parameter(Mandatory=$true, Position=0)]
    [string]$Archive
)

$ErrorActionPreference = "Stop"
$VolumeContainer = "qertum-data-init"
$Others = @("qertum-apiservice", "qertum-identityservice", "qertum-webfrontend", "qertum-acmeservice", "qertum-estservice", "qertum-queueconsumer")
$Stopped = @()

try {
    foreach ($c in $Others) {
        $running = docker inspect -f '{{.State.Running}}' $c 2>$null
        if ($running -eq "true") {
            Write-Host "Stopping $c..."
            docker stop $c | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "could not stop $c" }
            $Stopped += $c
        }
    }
    & "$PSScriptRoot\..\single-container\restore.ps1" -Archive $Archive -Container $VolumeContainer
    $innerExit = $LASTEXITCODE
}
finally {
    # Re-run the initializer on the restored volume: an archive from before 1.0.0-rc8 has no
    # identity/audit-logs, which API and the queue consumer mount read-only and cannot start without.
    if ($Stopped.Count -gt 0) {
        docker start -a $VolumeContainer | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Warning "qertum-data-init failed; run docker compose up -d" }
    }
    foreach ($c in $Stopped) {
        Write-Host "Restarting $c..."
        docker start $c | Out-Null
    }
}
exit $innerExit
