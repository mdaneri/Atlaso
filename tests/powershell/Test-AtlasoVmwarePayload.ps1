<#
.SYNOPSIS
Verify canonical and rejected VMware payload layouts and provenance.
.PARAMETER RepositoryRoot
Atlaso repository root.
.PARAMETER OutputDirectory
Isolated test-output directory.
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$RepositoryRoot,

    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$modulePath = Join-Path $RepositoryRoot 'scripts\windows\vmware\Atlaso.VmwarePayload.psm1'
Import-Module $modulePath -Force

<#
.SYNOPSIS
Write a compact synthetic VMDK descriptor.
.PARAMETER Path
Destination descriptor path.
.PARAMETER CapacityBytes
Declared virtual capacity.
#>
function Write-TestVmdk {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][long]$CapacityBytes
    )

    if ($CapacityBytes % 512 -ne 0) {
        throw 'Test VMDK capacity must align to 512-byte sectors.'
    }
    $sectors = $CapacityBytes / 512
    [System.IO.File]::WriteAllText(
        $Path,
        "# Disk DescriptorFile`nversion=1`nRW $sectors SPARSE `"payload.bin`"`n",
        [System.Text.UTF8Encoding]::new($false)
    )
}

<#
.SYNOPSIS
Write a synthetic two-payload VMX.
.PARAMETER Path
Destination VMX path.
.PARAMETER UnitZero
Unit-zero VMDK filename.
.PARAMETER UnitOne
Unit-one VMDK filename.
#>
function Write-TestVmx {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$UnitZero,
        [Parameter(Mandatory = $true)][string]$UnitOne
    )

    $content = @(
        "displayName = `"$([System.IO.Path]::GetFileNameWithoutExtension($Path))`"",
        'scsi0.virtualdev = "pvscsi"',
        'scsi0:0.present = "TRUE"',
        "scsi0:0.filename = `"$UnitZero`"",
        'scsi0:1.present = "TRUE"',
        "scsi0:1.filename = `"$UnitOne`""
    )
    [System.IO.File]::WriteAllLines($Path, $content, [System.Text.UTF8Encoding]::new($false))
}

<#
.SYNOPSIS
Write synthetic role-bound payload provenance.
.PARAMETER VmxPath
VMX whose bytes are recorded.
.PARAMETER Layout
Verified payload layout records.
.PARAMETER SchemaVersion
Provenance schema version.
.PARAMETER ReverseRoles
Swap recorded roles to test rejection.
.PARAMETER BuilderKind
Builder identity kind recorded in the fixture provenance.
#>
function Write-TestProvenance {
    param(
        [Parameter(Mandatory = $true)][string]$VmxPath,
        [Parameter(Mandatory = $true)]$Layout,
        [int]$SchemaVersion = 3,
        [switch]$ReverseRoles,
        [ValidateSet('pull_request', 'local', 'release')]
        [string]$BuilderKind = 'pull_request'
    )

    $vmx = Get-Item -LiteralPath $VmxPath
    $records = @($Layout | ForEach-Object {
            $role = $_.Role
            if ($ReverseRoles) {
                $role = if ($role -eq 'photon_os') { 'atlaso_system' } else { 'photon_os' }
            }
            [ordered]@{
                role           = $role
                scsi_unit      = $_.ScsiUnit
                name           = $_.File.Name
                capacity_bytes = $_.CapacityBytes
                bytes          = $_.File.Length
                sha256         = (Get-FileHash -LiteralPath $_.File.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            }
        })
    $builderIdentity = switch ($BuilderKind) {
        'local' {
            [ordered]@{
                schema_version      = 1
                kind                = 'local'
                name                = $vmx.BaseName
                repository          = 'mdaneri/Atlaso'
                pull_request_number = 0
                source_branch       = 'enhancement/703-local-photon-builder'
                source_commit       = ('a' * 40)
                collision_suffix    = ''
                release_version     = ''
                workflow_run_id     = 0
            }
        }
        'release' {
            [ordered]@{
                schema_version      = 1
                kind                = 'release'
                name                = $vmx.BaseName
                repository          = ''
                pull_request_number = 0
                source_branch       = ''
                source_commit       = ('a' * 40)
                collision_suffix    = ''
                release_version     = '0.9.250'
                workflow_run_id     = 0
            }
        }
        default {
            [ordered]@{
                schema_version      = 1
                kind                = 'pull_request'
                name                = $vmx.BaseName
                repository          = 'mdaneri/Atlaso'
                pull_request_number = 653
                source_branch       = 'enhancement/653-pr-photon-builder-identity'
                source_commit       = ('a' * 40)
                collision_suffix    = ''
                release_version     = ''
                workflow_run_id     = 0
            }
        }
    }
    $provenance = [ordered]@{
        schema_version       = $SchemaVersion
        source_commit        = ('a' * 40)
        template_contract    = [ordered]@{
            schema_version = 1
            state = 'uninitialized'
            software_source = [ordered]@{
                source_commit = ('a' * 40)
            }
        }
        tracked_source_dirty = $false
        source_snapshot      = [ordered]@{
            schema_version = 1
            file_count     = 42
            sha256         = ('b' * 64)
        }
        builder_identity     = $builderIdentity
        vmx                  = [ordered]@{
            name   = $vmx.Name
            bytes  = $vmx.Length
            sha256 = (Get-FileHash -LiteralPath $vmx.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        payload_disks        = $records
    }
    $path = [System.IO.Path]::ChangeExtension($vmx.FullName, 'provenance.json')
    [System.IO.File]::WriteAllText(
        $path,
        (($provenance | ConvertTo-Json -Depth 6) + "`n"),
        [System.Text.UTF8Encoding]::new($false)
    )
    return $path
}

$builderName = 'Atlaso-PR-653-Photon-Builder-VMware'
$OutputDirectory = Join-Path $OutputDirectory $builderName
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$osDisk = Join-Path $OutputDirectory 'photon.vmdk'
$systemDisk = Join-Path $OutputDirectory 'atlaso-system.vmdk'
$vmxPath = Join-Path $OutputDirectory "$builderName.vmx"
Write-TestVmdk -Path $osDisk -CapacityBytes 40GB
Write-TestVmdk -Path $systemDisk -CapacityBytes 20GB
Write-TestVmx -Path $vmxPath -UnitZero 'photon.vmdk' -UnitOne 'atlaso-system.vmdk'

$layout = @(Get-AtlasoVmwarePayloadLayout -VmxPath $vmxPath -RequireExactlyTwoVmdks)
if (($layout.Role -join ',') -ne 'photon_os,atlaso_system' -or
    ($layout.ScsiUnit -join ',') -ne '0,1') {
    throw 'Correct VMware payload layout did not retain the canonical role and unit ordering.'
}
$provenancePath = Write-TestProvenance -VmxPath $vmxPath -Layout $layout
$null = Assert-AtlasoVmwarePayloadProvenance -VmxPath $vmxPath -ProvenancePath $provenancePath
$null = Assert-AtlasoVmwarePayloadProvenance `
    -VmxPath $vmxPath `
    -ProvenancePath $provenancePath `
    -ExpectedSourceCommit ('a' * 40) `
    -RequireCleanSource

$fixtureParent = Split-Path -Parent $OutputDirectory
$localBuilderName = 'Atlaso-Local-aaaaaaaaaaaa-Photon-Builder-VMware'
$localOutput = Join-Path $fixtureParent $localBuilderName
New-Item -ItemType Directory -Force -Path $localOutput | Out-Null
$localOsDisk = Join-Path $localOutput 'photon.vmdk'
$localSystemDisk = Join-Path $localOutput 'atlaso-system.vmdk'
$localVmxPath = Join-Path $localOutput "$localBuilderName.vmx"
Write-TestVmdk -Path $localOsDisk -CapacityBytes 40GB
Write-TestVmdk -Path $localSystemDisk -CapacityBytes 20GB
Write-TestVmx -Path $localVmxPath -UnitZero 'photon.vmdk' -UnitOne 'atlaso-system.vmdk'
$localLayout = @(Get-AtlasoVmwarePayloadLayout -VmxPath $localVmxPath -RequireExactlyTwoVmdks)
$localProvenancePath = Write-TestProvenance `
    -VmxPath $localVmxPath `
    -Layout $localLayout `
    -BuilderKind local
$null = Assert-AtlasoVmwarePayloadProvenance `
    -VmxPath $localVmxPath `
    -ProvenancePath $localProvenancePath
try {
    $null = Assert-AtlasoVmwarePayloadProvenance `
        -VmxPath $localVmxPath `
        -ProvenancePath $localProvenancePath `
        -RequireReleaseBuilder
    throw 'Local/test VMware provenance was accepted for protected release work.'
}
catch {
    if ($_.Exception.Message -notlike '*requires release-builder provenance*') {
        throw
    }
}

$releaseBuilderName = 'Atlaso-Release-v0-9-250-aaaaaaaaaaaa-Photon-Builder-VMware'
$releaseOutput = Join-Path $fixtureParent $releaseBuilderName
New-Item -ItemType Directory -Force -Path $releaseOutput | Out-Null
$releaseOsDisk = Join-Path $releaseOutput 'photon.vmdk'
$releaseSystemDisk = Join-Path $releaseOutput 'atlaso-system.vmdk'
$releaseVmxPath = Join-Path $releaseOutput "$releaseBuilderName.vmx"
Write-TestVmdk -Path $releaseOsDisk -CapacityBytes 40GB
Write-TestVmdk -Path $releaseSystemDisk -CapacityBytes 20GB
Write-TestVmx -Path $releaseVmxPath -UnitZero 'photon.vmdk' -UnitOne 'atlaso-system.vmdk'
$releaseLayout = @(Get-AtlasoVmwarePayloadLayout -VmxPath $releaseVmxPath -RequireExactlyTwoVmdks)
$releaseProvenancePath = Write-TestProvenance `
    -VmxPath $releaseVmxPath `
    -Layout $releaseLayout `
    -BuilderKind release
$null = Assert-AtlasoVmwarePayloadProvenance `
    -VmxPath $releaseVmxPath `
    -ProvenancePath $releaseProvenancePath `
    -RequireReleaseBuilder
$completeProvenance = Get-Content -LiteralPath $releaseProvenancePath -Raw
foreach ($mutation in @('legacy', 'consumed', 'software')) {
    $invalid = $completeProvenance | ConvertFrom-Json
    if ($mutation -ceq 'legacy') { $invalid.PSObject.Properties.Remove('template_contract') }
    elseif ($mutation -ceq 'consumed') { $invalid.template_contract.state = 'initialized' }
    else { $invalid.template_contract.software_source.source_commit = ('b' * 40) }
    [IO.File]::WriteAllText($releaseProvenancePath, ($invalid | ConvertTo-Json -Depth 8))
    try {
        $null = Assert-AtlasoVmwarePayloadProvenance -VmxPath $releaseVmxPath -RequireReleaseBuilder
        throw "Incompatible completed-template contract accepted: $mutation"
    }
    catch {
        if ($_.Exception.Message -notmatch 'lacks.*(contract|published-software)') { throw }
    }
    [IO.File]::WriteAllText($releaseProvenancePath, $completeProvenance)
}

# Powered-off admission uses Windows filesystem identities and native deletion.
# Keep portable layout/provenance cases outside this platform boundary.
if ($IsWindows) {
    $payloadScope = Get-Module Atlaso.VmwarePayload
    & $payloadScope {
        <#
        .SYNOPSIS
        Return a controlled inventory for powered-off admission tests.
        .PARAMETER VmrunPath
        Unused fixture executable selector.
        .PARAMETER Deadline
        Bounded inventory deadline supplied by production.
        #>
        function script:Get-AtlasoWorkstationRunningVmxPath {
            param([string]$VmrunPath, [datetime]$Deadline)
            if ($VmrunPath -ne $script:TestExpectedVmrun -or $Deadline -le (Get-Date)) { throw 'Invalid bounded inventory request' }
            if ($script:TestInventoryFailure) { throw 'Inventory unavailable' }
            if ($null -ne $script:TestInventoryCallback) {
                $callback = $script:TestInventoryCallback
                $script:TestInventoryCallback = $null
                & $callback
            }
            if ($script:TestLateLockPath) {
                $script:TestInventoryCalls++
                if ($script:TestInventoryCalls -eq 2) {
                    New-Item -ItemType Directory -Path $script:TestLateLockPath | Out-Null
                    [IO.File]::WriteAllText((Join-Path $script:TestLateLockPath 'late.lck'), 'lock')
                }
            }
            return $script:TestRunningVmx
        }
        $script:TestInventoryFailure = $false
        $script:TestInventoryCallback = $null
        $script:TestRunningVmx = @()
        $script:TestExpectedVmrun = 'fixture-vmrun'
        $script:TestLateLockPath = ''
        $script:TestInventoryCalls = 0
    }
    Assert-AtlasoTemplatePoweredOff -VmxPath $releaseVmxPath -VmrunPath 'fixture-vmrun'
    & $payloadScope {
        $script:TestExpectedVmrun = Join-Path ${env:ProgramFiles(x86)} 'VMware\VMware Workstation\vmrun.exe'
        <#
        .SYNOPSIS
        Simulate a standard x86-only VMware installation without PATH discovery.
        .PARAMETER LiteralPath
        Exact executable path being probed.
        .PARAMETER PathType
        Required ordinary executable file classification.
        #>
        function script:Test-Path {
            param([string]$LiteralPath, [string]$PathType)
            return $PathType -ceq 'Leaf' -and $LiteralPath -ceq $script:TestExpectedVmrun
        }
        <#
        .SYNOPSIS
        Reject PATH lookup when the standard installation should have been found.
        .PARAMETER Name
        Executable command name.
        .PARAMETER CommandType
        Executable command classification.
        #>
        function script:Get-Command {
            [CmdletBinding()]
            param([string]$Name, [string]$CommandType)
            throw "Unexpected PATH lookup for $Name ($CommandType)"
        }
    }
    try { Assert-AtlasoTemplatePoweredOff -VmxPath $releaseVmxPath }
    finally {
        & $payloadScope {
            Remove-Item Function:Test-Path, Function:Get-Command
            $script:TestExpectedVmrun = 'fixture-vmrun'
        }
    }
    & $payloadScope { param($Path) $script:TestRunningVmx = @($Path) } $releaseVmxPath
    try {
        Assert-AtlasoTemplatePoweredOff -VmxPath $releaseVmxPath -VmrunPath 'fixture-vmrun'
        throw 'A running source template was accepted.'
    }
    catch { if ($_.Exception.Message -notlike '*source template is running*') { throw } }
    & $payloadScope { $script:TestRunningVmx = @(); $script:TestInventoryFailure = $true }
    try {
        Assert-AtlasoTemplatePoweredOff -VmxPath $releaseVmxPath -VmrunPath 'fixture-vmrun'
        throw 'A source with unknown power state was accepted.'
    }
    catch { if ($_.Exception.Message -cne 'Inventory unavailable') { throw } }
    & $payloadScope { $script:TestInventoryFailure = $false }
    $lockPath = Join-Path $releaseOutput 'template.lck'
    New-Item -ItemType Directory -Path $lockPath | Out-Null
    try {
        Assert-AtlasoTemplatePoweredOff -VmxPath $releaseVmxPath -VmrunPath 'fixture-vmrun'
        throw 'Read-only admission accepted an empty lock directory.'
    }
    catch { if ($_.Exception.Message -notlike '*powered-off state is ambiguous*') { throw } }
    if (-not (Test-Path -LiteralPath $lockPath -PathType Container)) { throw 'Read-only admission mutated a lock.' }
    Assert-AtlasoTemplatePoweredOff -VmxPath $releaseVmxPath -VmrunPath 'fixture-vmrun' -RemoveEmptyBuilderLockDirectories
    if (Test-Path -LiteralPath $lockPath) { throw 'Builder left an empty lock directory.' }
    New-Item -ItemType Directory -Path $lockPath | Out-Null
    & $payloadScope {
        param($Root)
        $script:PinnedOutputRoot = $Root
        $script:BlockedRootMoves = 0
        <#
        .SYNOPSIS
        Attempt output-root and ancestor replacement after lock enumeration.
        .PARAMETER LiteralPath
        Directory to enumerate.
        .PARAMETER Filter
        Optional enumeration filter.
        .PARAMETER Force
        Include hidden entries.
        #>
        function script:Get-ChildItem {
            [CmdletBinding()]
            param([string]$LiteralPath, [string]$Filter, [switch]$Force)
            $entries = @(Microsoft.PowerShell.Management\Get-ChildItem @PSBoundParameters)
            if ($Filter -ceq '*.lck' -and $entries.Count -gt 0) {
                foreach ($root in @($script:PinnedOutputRoot, (Split-Path $script:PinnedOutputRoot -Parent))) {
                    $moved = $root + '-replacement-test'
                    try { [IO.Directory]::Move($root, $moved) }
                    catch [IO.IOException] { $script:BlockedRootMoves++; continue }
                    # Restore fixture paths if the guard regresses before failing.
                    [IO.Directory]::Move($moved, $root)
                    throw 'A directory ancestor could be replaced during lock retirement.'
                }
            }
            return $entries
        }
    } $releaseOutput
    try {
        Assert-AtlasoTemplatePoweredOff -VmxPath $releaseVmxPath -VmrunPath 'fixture-vmrun' -RemoveEmptyBuilderLockDirectories
        if ((& $payloadScope { $script:BlockedRootMoves }) -ne 2) { throw 'Both directory replacement probes must run.' }
        if (Test-Path -LiteralPath $lockPath) { throw 'Pinned builder did not retire its empty lock.' }
    }
    finally { & $payloadScope { Remove-Item Function:Get-ChildItem } }
    # Pins must release after success, while a pre-existing redirected root fails.
    $movedOutput = $releaseOutput + '-replacement-test'
    [IO.Directory]::Move($releaseOutput, $movedOutput)
    [IO.Directory]::Move($movedOutput, $releaseOutput)
    $redirectedOutput = $releaseOutput + '-junction-test'
    New-Item -ItemType Directory -Path $lockPath | Out-Null
    New-Item -ItemType Junction -Path $redirectedOutput -Target $releaseOutput | Out-Null
    try {
        $redirectedVmx = Join-Path $redirectedOutput (Split-Path $releaseVmxPath -Leaf)
        try {
            Assert-AtlasoTemplatePoweredOff -VmxPath $redirectedVmx -VmrunPath 'fixture-vmrun' -RemoveEmptyBuilderLockDirectories
            throw 'A redirected output root was accepted for deletion.'
        }
        catch { if ($_.Exception.Message -notlike '*Expected an ordinary directory path*') { throw } }
        if (-not (Test-Path -LiteralPath $lockPath)) { throw 'A redirected output root lost its lock directory.' }
    }
    finally {
        if (Test-Path -LiteralPath $redirectedOutput) { Remove-Item -LiteralPath $redirectedOutput }
        if (Test-Path -LiteralPath $lockPath) { Remove-Item -LiteralPath $lockPath }
    }
    $aliasPath = Join-Path $releaseOutput 'unrelated.lckbackup'
    $replacedOutput = $releaseOutput + '-identity-test'
    $replacementProbe = {
        [IO.Directory]::Move($releaseOutput, $replacedOutput)
        New-Item -ItemType Directory -Path $releaseOutput | Out-Null
        $originalVmx = Join-Path $replacedOutput (Split-Path $releaseVmxPath -Leaf)
        New-Item -ItemType HardLink -Path $releaseVmxPath -Target $originalVmx | Out-Null
        New-Item -ItemType Directory -Path $lockPath | Out-Null
    }.GetNewClosure()
    & $payloadScope { param($Callback) $script:TestInventoryCallback = $Callback } $replacementProbe
    try {
        try {
            Assert-AtlasoTemplatePoweredOff -VmxPath $releaseVmxPath -VmrunPath 'fixture-vmrun' -RemoveEmptyBuilderLockDirectories
            throw 'A replacement root with the original VMX identity was admitted.'
        }
        catch {
            if ($_.Exception.Message -cne 'The source template identity changed during powered-off verification.') {
                throw
            }
        }
        if (-not (Test-Path -LiteralPath $lockPath)) { throw 'An unadmitted replacement root lost its lock.' }
    }
    finally {
        & $payloadScope { $script:TestInventoryCallback = $null }
        if (Test-Path -LiteralPath $replacedOutput) {
            Remove-Item -LiteralPath $lockPath
            Remove-Item -LiteralPath $releaseVmxPath
            Remove-Item -LiteralPath $releaseOutput
            [IO.Directory]::Move($replacedOutput, $releaseOutput)
        }
    }
    $upperLockPath = Join-Path $releaseOutput 'template.LCK'
    New-Item -ItemType Directory -Path $aliasPath | Out-Null
    New-Item -ItemType Directory -Path $upperLockPath | Out-Null
    & $payloadScope {
        param($AliasPath)
        $script:ShortNameAliasPath = $AliasPath
        <#
        .SYNOPSIS
        Emulate a native filter matching an unrelated directory through its short name.
        .PARAMETER LiteralPath
        Directory to enumerate.
        .PARAMETER Filter
        Optional enumeration filter.
        .PARAMETER Force
        Include hidden entries.
        #>
        function script:Get-ChildItem {
            [CmdletBinding()]
            param([string]$LiteralPath, [string]$Filter, [switch]$Force)
            $entries = @(Microsoft.PowerShell.Management\Get-ChildItem @PSBoundParameters)
            if ($Filter -ceq '*.lck') {
                $entries = @($entries | Where-Object { $_.FullName -ne $script:ShortNameAliasPath })
                $entries += Get-Item -LiteralPath $script:ShortNameAliasPath -ErrorAction Stop
            }
            return $entries
        }
    } $aliasPath
    try {
        Assert-AtlasoTemplatePoweredOff -VmxPath $releaseVmxPath -VmrunPath 'fixture-vmrun' -RemoveEmptyBuilderLockDirectories
        if (-not (Test-Path -LiteralPath $aliasPath -PathType Container)) { throw 'Builder deleted a short-name alias match.' }
        if (Test-Path -LiteralPath $upperLockPath) { throw 'Builder did not retire an uppercase lock directory.' }
        Assert-AtlasoTemplatePoweredOff -VmxPath $releaseVmxPath -VmrunPath 'fixture-vmrun'
    }
    finally {
        & $payloadScope { Remove-Item Function:Get-ChildItem }
        Remove-Item -LiteralPath $aliasPath
        if (Test-Path -LiteralPath $upperLockPath) { Remove-Item -LiteralPath $upperLockPath }
    }
    New-Item -ItemType Directory -Path $lockPath | Out-Null
    $lockFile = Join-Path $lockPath 'M44110.lck'
    Set-Content -LiteralPath $lockFile -Value 'provider-owned lock'
    try {
        Assert-AtlasoTemplatePoweredOff -VmxPath $releaseVmxPath -VmrunPath 'fixture-vmrun' -RemoveEmptyBuilderLockDirectories
        throw 'A locked source template was accepted.'
    }
    catch { if ($_.Exception.Message -notlike '*powered-off state is ambiguous*') { throw } }
    Remove-Item -LiteralPath $lockFile
    Remove-Item -LiteralPath $lockPath
    Set-Content -LiteralPath $lockPath -Value 'standalone lock'
    try {
        Assert-AtlasoTemplatePoweredOff -VmxPath $releaseVmxPath -VmrunPath 'fixture-vmrun' -RemoveEmptyBuilderLockDirectories
        throw 'A standalone lock file was accepted.'
    }
    catch { if ($_.Exception.Message -notlike '*powered-off state is ambiguous*') { throw } }
    Remove-Item -LiteralPath $lockPath
    if ($IsWindows) {
        $lockTarget = Join-Path $releaseOutput 'empty-lock-target'
        New-Item -ItemType Directory -Path $lockTarget | Out-Null
        New-Item -ItemType Junction -Path $lockPath -Target $lockTarget | Out-Null
        try {
            Assert-AtlasoTemplatePoweredOff -VmxPath $releaseVmxPath -VmrunPath 'fixture-vmrun' -RemoveEmptyBuilderLockDirectories
            throw 'A redirected lock directory was accepted.'
        }
        catch { if ($_.Exception.Message -notlike '*powered-off state is ambiguous*') { throw } }
        finally { Remove-Item -LiteralPath $lockPath; Remove-Item -LiteralPath $lockTarget }
        New-Item -ItemType Directory -Path $lockPath | Out-Null
        New-Item -ItemType Directory -Path $lockTarget | Out-Null
        & $payloadScope {
            param($LockPath, $TargetPath)
            $script:SwapLockPath = $LockPath
            $script:SwapTargetPath = $TargetPath
            <#
            .SYNOPSIS
            Replace an enumerated lock directory before admission consumes its cached entry.
            .PARAMETER LiteralPath
            Directory to enumerate.
            .PARAMETER Filter
            Optional enumeration filter.
            .PARAMETER Force
            Include hidden entries.
            #>
            function script:Get-ChildItem {
                [CmdletBinding()]
                param([string]$LiteralPath, [string]$Filter, [switch]$Force)
                $entries = @(Microsoft.PowerShell.Management\Get-ChildItem @PSBoundParameters)
                if ($Filter -ceq '*.lck') {
                    foreach ($entry in $entries) { $null = $entry.Attributes }
                    Remove-Item -LiteralPath $script:SwapLockPath
                    New-Item -ItemType Junction -Path $script:SwapLockPath -Target $script:SwapTargetPath | Out-Null
                }
                return $entries
            }
        } $lockPath $lockTarget
        try {
            Assert-AtlasoTemplatePoweredOff -VmxPath $releaseVmxPath -VmrunPath 'fixture-vmrun' -RemoveEmptyBuilderLockDirectories
            throw 'A lock directory replaced by a junction after enumeration was accepted.'
        }
        catch { if ($_.Exception.Message -notlike '*powered-off state is ambiguous*') { throw } }
        finally {
            & $payloadScope { Remove-Item Function:Get-ChildItem }
            Remove-Item -LiteralPath $lockPath
            Remove-Item -LiteralPath $lockTarget
        }
        New-Item -ItemType Directory -Path $lockPath | Out-Null
        & $payloadScope {
            param($LockPath)
            $script:PopulateLockPath = $LockPath
            <#
            .SYNOPSIS
            Populate a lock directory after root enumeration but before atomic removal.
            .PARAMETER LiteralPath
            Directory to enumerate.
            .PARAMETER Filter
            Optional enumeration filter.
            .PARAMETER Force
            Include hidden entries.
            #>
            function script:Get-ChildItem {
                [CmdletBinding()]
                param([string]$LiteralPath, [string]$Filter, [switch]$Force)
                $entries = @(Microsoft.PowerShell.Management\Get-ChildItem @PSBoundParameters)
                if ($Filter -ceq '*.lck' -and $entries.Count -gt 0) {
                    $child = Join-Path $script:PopulateLockPath 'concurrent.lck'
                    [IO.File]::WriteAllText($child, 'lock')
                }
                return $entries
            }
        } $lockPath
        try {
            Assert-AtlasoTemplatePoweredOff -VmxPath $releaseVmxPath -VmrunPath 'fixture-vmrun' -RemoveEmptyBuilderLockDirectories
            throw 'Concurrent lock-directory population was accepted.'
        }
        catch { if ($_.Exception.Message -notlike '*powered-off state is ambiguous*') { throw } }
        finally {
            & $payloadScope { Remove-Item Function:Get-ChildItem }
            $child = Join-Path $lockPath 'concurrent.lck'
            if (Test-Path -LiteralPath $child) { Remove-Item -LiteralPath $child }
            Remove-Item -LiteralPath $lockPath
        }
    }
    & $payloadScope { param($Path) $script:TestLateLockPath = $Path } $lockPath
    try {
        Assert-AtlasoTemplatePoweredOff -VmxPath $releaseVmxPath -VmrunPath 'fixture-vmrun' -RemoveEmptyBuilderLockDirectories
        throw 'A lock created during final power-state verification was accepted.'
    }
    catch { if ($_.Exception.Message -notlike '*powered-off state is ambiguous*') { throw } }
    finally {
        & $payloadScope { $script:TestLateLockPath = '' }
        Remove-Item -LiteralPath (Join-Path $lockPath 'late.lck')
        Remove-Item -LiteralPath $lockPath
    }
}
if ($IsWindows) {
    # Load only the real provenance writer, without starting the build wrapper.
    $wrapperPath = Join-Path $RepositoryRoot 'scripts/windows/vmware/build-photon-image.ps1'
    $writerAst = [Management.Automation.Language.Parser]::ParseFile($wrapperPath, [ref]$null, [ref]$null).Find({
        param($Node)
        $Node -is [Management.Automation.Language.FunctionDefinitionAst] -and $Node.Name -eq 'Write-AtlasoVmwareBuildProvenance'
    }, $true)
    . ([scriptblock]::Create($writerAst.Extent.Text))
    <#
    .SYNOPSIS
    Isolate finalization from separately tested source staging.
    .PARAMETER Root
    Synthetic snapshot root.
    .PARAMETER ExpectedSha256
    Synthetic inventory digest.
    .PARAMETER ExpectedFileCount
    Synthetic inventory count.
    #>
    function Assert-AtlasoSourceSnapshot {
        param([string]$Root, [string]$ExpectedSha256, [int]$ExpectedFileCount)
        $null = $Root, $ExpectedSha256, $ExpectedFileCount
    }
    <#
    .SYNOPSIS
    Isolate finalization from separately tested builder identity admission.
    .PARAMETER VmxPath
    Synthetic VMX path.
    .PARAMETER OutputDirectory
    Synthetic output directory.
    .PARAMETER Identity
    Synthetic builder identity.
    #>
    function Assert-AtlasoVmwareBuilderVmx {
        param([string]$VmxPath, [string]$OutputDirectory, [psobject]$Identity)
        $null = $OutputDirectory, $Identity
        return $VmxPath
    }
    $writerIdentity = [pscustomobject]@{
        Kind = 'release'; Name = $releaseBuilderName; Repository = ''; PullRequestNumber = 0
        SourceBranch = ''; SourceCommit = ('a' * 40); CollisionSuffix = ''; ReleaseVersion = '0.9.250'; WorkflowRunId = 0
    }
    $writerArguments = @{
        OutputDirectory = $releaseOutput; VmName = $releaseBuilderName; RepoRoot = $RepositoryRoot
        SourceCommit = ('a' * 40); SourceSnapshotRoot = $OutputDirectory; SourceInventorySha256 = ('b' * 64)
        SourceInventoryFileCount = 1; BuilderIdentity = $writerIdentity; VmrunPath = 'fixture-vmrun'
        SoftwareSource = (($completeProvenance | ConvertFrom-Json).template_contract.software_source)
    }
    $script:HashMutationDone = $false
    $script:HashMutationMode = 'write'
    $script:ProtectedPayloadPaths = @($releaseVmxPath, $releaseOsDisk, $releaseSystemDisk)
    $script:ProvenanceLateLock = Join-Path $releaseOutput 'during-hash.lck'
    $script:LateValidationLock = $false
    <#
    .SYNOPSIS
    Inject a late lock after the real staged provenance validation rehashes its payloads.
    .PARAMETER VmxPath
    Synthetic VMX path.
    .PARAMETER ProvenancePath
    Staged document being validated.
    #>
    function Assert-AtlasoVmwarePayloadProvenance {
        param([string]$VmxPath, [string]$ProvenancePath)
        $result = Atlaso.VmwarePayload\Assert-AtlasoVmwarePayloadProvenance -VmxPath $VmxPath -ProvenancePath $ProvenancePath
        if ($script:LateValidationLock) { [IO.File]::WriteAllText($script:ProvenanceLateLock, 'late validation lock') }
        return $result
    }
    <#
    .SYNOPSIS
    Probe writes or create a lock during real provenance hashing.
    .PARAMETER LiteralPath
    File being hashed.
    .PARAMETER Algorithm
    Requested digest algorithm.
    #>
    function Get-FileHash {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
            Justification = 'Fixture probes mutation during hashing and removes the mock in finally.')]
        [CmdletBinding()]
        param([string]$LiteralPath, [string]$Algorithm)
        if (-not $script:HashMutationDone) {
            $script:HashMutationDone = $true
            if ($script:HashMutationMode -eq 'lock') {
                [IO.File]::WriteAllText($script:ProvenanceLateLock, 'late provider lock')
            }
            else {
                foreach ($path in $script:ProtectedPayloadPaths) {
                    try { $writer = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite) }
                    catch [IO.IOException] { continue }
                    $writer.Dispose()
                    throw 'Provenance hashing allowed an input writer.'
                }
            }
        }
        Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $LiteralPath -Algorithm $Algorithm
    }
    try {
        Write-AtlasoVmwareBuildProvenance @writerArguments
        if (-not $script:HashMutationDone) { throw 'The hashing exclusion probe did not run.' }
        $preservedProvenance = [IO.File]::ReadAllText($releaseProvenancePath)
        $script:HashMutationDone = $false
        $script:HashMutationMode = 'lock'
        try {
            Write-AtlasoVmwareBuildProvenance @writerArguments
            throw 'Provenance accepted a lock created during hashing.'
        }
        catch { if ($_.Exception.Message -notlike '*powered-off state is ambiguous*') { throw } }
        if ([IO.File]::ReadAllText($releaseProvenancePath) -cne $preservedProvenance) {
            throw 'Failed finalization replaced existing provenance.'
        }
        Remove-Item -LiteralPath $script:ProvenanceLateLock
        $script:LateValidationLock = $true
        # Make the candidate differ so byte preservation detects an early overwrite.
        $writerArguments.SourceInventoryFileCount = 2
        foreach ($existing in @($true, $false)) {
            if (-not $existing) { Remove-Item -LiteralPath $releaseProvenancePath }
            try {
                Write-AtlasoVmwareBuildProvenance @writerArguments
                throw 'A lock created during final provenance validation was accepted.'
            }
            catch { if ($_.Exception.Message -notlike '*powered-off state is ambiguous*') { throw } }
            if ($existing) {
                if ([IO.File]::ReadAllText($releaseProvenancePath) -cne $preservedProvenance) {
                    throw 'Late validation failure replaced existing provenance.'
                }
            }
            elseif (Test-Path -LiteralPath $releaseProvenancePath) { throw 'Late validation failure published new provenance.' }
            if (@(Get-ChildItem -LiteralPath $releaseOutput -Filter '.provenance-*.tmp' -Force).Count -ne 0) {
                throw 'Failed finalization leaked a staged document.'
            }
            Remove-Item -LiteralPath $script:ProvenanceLateLock
        }
    }
    finally {
        Remove-Item Function:Get-FileHash, Function:Assert-AtlasoSourceSnapshot, Function:Assert-AtlasoVmwareBuilderVmx
        Remove-Item Function:Assert-AtlasoVmwarePayloadProvenance
        Import-Module $modulePath -Force
        if (Test-Path -LiteralPath $script:ProvenanceLateLock) { Remove-Item -LiteralPath $script:ProvenanceLateLock }
        [IO.File]::WriteAllText($releaseProvenancePath, $completeProvenance)
    }
    foreach ($path in $script:ProtectedPayloadPaths) {
        $writer = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
        $writer.Dispose()
    }
}
try {
    $null = Assert-AtlasoVmwarePayloadProvenance `
        -VmxPath $vmxPath `
        -ProvenancePath $provenancePath `
        -ExpectedSourceCommit ('b' * 40)
    throw 'VMware provenance for a different release commit was accepted.'
}
catch {
    if ($_.Exception.Message -notlike '*does not identify expected source commit*') {
        throw
    }
}
$dirtyProvenance = Get-Content -LiteralPath $provenancePath -Raw | ConvertFrom-Json
$dirtyProvenance.tracked_source_dirty = $true
[System.IO.File]::WriteAllText(
    $provenancePath,
    (($dirtyProvenance | ConvertTo-Json -Depth 6) + "`n"),
    [System.Text.UTF8Encoding]::new($false)
)
try {
    $null = Assert-AtlasoVmwarePayloadProvenance `
        -VmxPath $vmxPath `
        -ProvenancePath $provenancePath `
        -ExpectedSourceCommit ('a' * 40) `
        -RequireCleanSource
    throw 'Dirty VMware build provenance was accepted for release.'
}
catch {
    if ($_.Exception.Message -notlike '*records a dirty tracked source tree*') {
        throw
    }
}
$provenancePath = Write-TestProvenance -VmxPath $vmxPath -Layout $layout

Write-TestVmx -Path $vmxPath -UnitZero 'atlaso-system.vmdk' -UnitOne 'photon.vmdk'
try {
    $null = Get-AtlasoVmwarePayloadLayout -VmxPath $vmxPath -RequireExactlyTwoVmdks
    throw 'Reversed VMware payload layout was accepted.'
}
catch {
    if ($_.Exception.Message -notlike '*Photon OS payload at SCSI unit 0 must expose 42949672960 bytes*') {
        throw
    }
}

Write-TestVmx -Path $vmxPath -UnitZero 'photon.vmdk' -UnitOne 'atlaso-system.vmdk'
[System.IO.File]::AppendAllText(
    $vmxPath,
    "scsi0:0.filename = `"photon.vmdk`"`n",
    [System.Text.UTF8Encoding]::new($false)
)
try {
    $null = Get-AtlasoVmwarePayloadLayout -VmxPath $vmxPath -RequireExactlyTwoVmdks
    throw 'Duplicate VMware payload assignment was accepted.'
}
catch {
    if ($_.Exception.Message -notlike '*exactly one scsi0:0.fileName assignment; found 2*') {
        throw
    }
}

Write-TestVmx -Path $vmxPath -UnitZero 'photon.vmdk' -UnitOne 'atlaso-system.vmdk'
$layout = @(Get-AtlasoVmwarePayloadLayout -VmxPath $vmxPath -RequireExactlyTwoVmdks)
$legacyPath = Write-TestProvenance -VmxPath $vmxPath -Layout $layout -SchemaVersion 2
try {
    $null = Assert-AtlasoVmwarePayloadProvenance -VmxPath $vmxPath -ProvenancePath $legacyPath
    throw 'Legacy VMware provenance without verified payload roles was accepted.'
}
catch {
    if ($_.Exception.Message -notlike '*does not contain a verified immutable source snapshot, builder identity, and payload-disk roles*') {
        throw
    }
}

$reversedRolePath = Write-TestProvenance -VmxPath $vmxPath -Layout $layout -ReverseRoles
try {
    $null = Assert-AtlasoVmwarePayloadProvenance -VmxPath $vmxPath -ProvenancePath $reversedRolePath
    throw 'VMware provenance with reversed payload roles was accepted.'
}
catch {
    if ($_.Exception.Message -notlike '*does not match the verified Photon OS payload at SCSI unit 0*') {
        throw
    }
}

$provenancePath = Write-TestProvenance -VmxPath $vmxPath -Layout $layout
[System.IO.File]::AppendAllText($systemDisk, 'changed-payload', [Text.UTF8Encoding]::new($false))
try {
    $null = Assert-AtlasoVmwarePayloadProvenance -VmxPath $vmxPath -RequireTemplate
    throw 'A changed completed-template payload was accepted.'
}
catch {
    if ($_.Exception.Message -notlike '*does not match the verified*') { throw }
}
if (Get-Command Update-AtlasoVmwarePayloadProvenance -ErrorAction SilentlyContinue) {
    throw 'Completed-template provenance must have no deployment refresh operation.'
}
Write-Output 'Atlaso VMware payload layout and provenance tests passed.'
