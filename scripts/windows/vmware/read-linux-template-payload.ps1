<#
.SYNOPSIS
Read the canonical powered-off Workstation payload layout for Linux build provenance.
.PARAMETER VmxPath
Exact Workstation VMX under the invocation-owned Linux builder directory.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$VmxPath
)

$ErrorActionPreference = 'Stop'
if (-not $IsLinux) {
    throw 'This payload receipt reader requires Linux.'
}

Import-Module (Join-Path $PSScriptRoot 'Atlaso.VmwarePayload.psm1') -Force
Assert-AtlasoTemplatePoweredOff -VmxPath $VmxPath
$inventory = @(Get-AtlasoVmwarePayloadLayout -VmxPath $VmxPath -RequireExactlyTwoVmdks | ForEach-Object {
        [ordered]@{
            role           = $_.Role
            scsi_unit      = $_.ScsiUnit
            name           = $_.File.Name
            capacity_bytes = $_.CapacityBytes
            bytes          = $_.File.Length
            sha256         = (Get-FileHash -LiteralPath $_.File.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    })
Assert-AtlasoTemplatePoweredOff -VmxPath $VmxPath
ConvertTo-Json -InputObject $inventory -Depth 4 -Compress
