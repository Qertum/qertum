<#
.SYNOPSIS
Back up the /data volume of the multi-container deployment.
.DESCRIPTION
Stops every Qertum container, runs the single-container backup.ps1 against qertum-data-init (the
only container that mounts the whole volume), and restarts the stopped containers in a finally block.
Valkey keeps running. Requires PowerShell 7 (pwsh).
#>
#Requires -Version 7.0
param (
    [string]$OutputDir = "."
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
    & "$PSScriptRoot\..\single-container\backup.ps1" -OutputDir $OutputDir -Container $VolumeContainer
    $innerExit = $LASTEXITCODE
}
finally {
    foreach ($c in $Stopped) {
        Write-Host "Restarting $c..."
        docker start $c | Out-Null
    }
}
exit $innerExit
