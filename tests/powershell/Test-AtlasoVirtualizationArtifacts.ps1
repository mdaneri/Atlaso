<#
.SYNOPSIS
Verify the constrained OVA-to-Hyper-V exporter and importer safety contract.
.PARAMETER RepositoryRoot
Atlaso checkout containing the virtualization scripts.
#>
[CmdletBinding()]
param(
    [string]$RepositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$modulePath = Join-Path $RepositoryRoot 'scripts\windows\virtualization\Atlaso.VirtualizationArtifacts.psm1'
$smokeIdentityModulePath = Join-Path $RepositoryRoot 'scripts\windows\virtualization\Atlaso.VirtualizationSmokeIdentity.psm1'
$exporterPath = Join-Path $RepositoryRoot 'scripts\windows\virtualization\export-artifacts.ps1'
$importerPath = Join-Path $RepositoryRoot 'scripts\windows\virtualization\templates\Import-Atlaso.ps1'
$hyperVSmokePath = Join-Path $RepositoryRoot 'scripts\windows\virtualization\smoke-hyperv.ps1'
$vmwareSmokePath = Join-Path $RepositoryRoot 'scripts\windows\virtualization\smoke-ova-vmware.ps1'
$ovaExporterPath = Join-Path $RepositoryRoot 'scripts\windows\vmware\export-ovf.ps1'
$releaseModulePath = Join-Path $RepositoryRoot 'scripts\windows\virtualization\Atlaso.VirtualizationRelease.psm1'
$prereleaseWorkflowPath = Join-Path $RepositoryRoot '.github\workflows\virtualization-prerelease.yml'
$stableWorkflowPath = Join-Path $RepositoryRoot '.github\workflows\virtualization-stable.yml'
Import-Module $modulePath -Force
Import-Module $smokeIdentityModulePath -Force
Import-Module $releaseModulePath -Force

$ovfNamespace = 'http://schemas.dmtf.org/ovf/envelope/1'
$rasdNamespace = 'http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData'
$exportTokens = $null
$exportParseErrors = $null
$exportAst = [System.Management.Automation.Language.Parser]::ParseFile(
    $ovaExporterPath, [ref]$exportTokens, [ref]$exportParseErrors)
if ($exportParseErrors) {
    throw 'The OVF exporter could not be parsed.'
}
$exportHelpers = @(
    'New-OvfAttribute', 'Set-OvfAttribute', 'Add-TextElement', 'Get-NamespacedChildElement',
    'Set-NamespacedTextElement', 'Remove-NamespacedChildElement', 'Get-RasdValue', 'Set-RasdValue',
    'Get-NextRasdInstanceId', 'Set-OvfNetwork', 'Ensure-AtlasoOvfNetworks'
)
foreach ($helper in $exportHelpers) {
    $definitions = @($exportAst.FindAll({
                param($node)
                $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $helper
            }, $false))
    if ($definitions.Count -ne 1) {
        throw "Could not find one exporter helper named $helper."
    }
    . ([scriptblock]::Create($definitions[0].Extent.Text))
}
$expectedRoles = @('Atlaso Management Network', 'Atlaso Services Network')
$descriptorFixture = Join-Path $RepositoryRoot 'tests/fixtures/virtualization/ovftool-secure-boot-disabled.ovf'
foreach ($providerNetworkCount in 1, 2, 3) {
    [xml]$descriptor = Get-Content -LiteralPath $descriptorFixture -Raw
    $manager = [System.Xml.XmlNamespaceManager]::new($descriptor.NameTable)
    $manager.AddNamespace('ovf', $ovfNamespace)
    $manager.AddNamespace('rasd', $rasdNamespace)
    $networkSection = $descriptor.SelectSingleNode('/ovf:Envelope/ovf:NetworkSection', $manager)
    $providerNetworks = @($networkSection.SelectNodes('ovf:Network', $manager))
    [void]$providerNetworks[0].SetAttribute('name', $ovfNamespace, 'Workstation NAT')
    [void]$providerNetworks[1].SetAttribute('name', $ovfNamespace, 'Workstation host-only')
    if ($providerNetworkCount -eq 1) {
        [void]$networkSection.RemoveChild($providerNetworks[1])
    }
    if ($providerNetworkCount -eq 3) {
        $extraNetwork = $providerNetworks[1].CloneNode($true)
        [void]$extraNetwork.SetAttribute('name', $ovfNamespace, 'Unused provider network')
        [void]$networkSection.AppendChild($extraNetwork)
    }
    $virtualSystem = $descriptor.SelectSingleNode('/ovf:Envelope/ovf:VirtualSystem', $manager)
    $hardware = $virtualSystem.SelectSingleNode('ovf:VirtualHardwareSection', $manager)
    $connections = @($hardware.SelectNodes('ovf:Item[rasd:ResourceType="10"]/rasd:Connection', $manager))
    $connections[0].InnerText = 'Workstation NAT'
    $connections[1].InnerText = if ($providerNetworkCount -eq 1) { 'Workstation NAT' } else { 'Workstation host-only' }
    Ensure-AtlasoOvfNetworks -Document $descriptor -VirtualSystem $virtualSystem -HardwareSection $hardware -NamespaceManager $manager
    $roles = @($networkSection.SelectNodes('ovf:Network', $manager) | ForEach-Object { $_.GetAttribute('name', $ovfNamespace) })
    $nicRoles = @($hardware.SelectNodes('ovf:Item[rasd:ResourceType="10"]/rasd:Connection', $manager) | ForEach-Object { $_.InnerText })
    if (($roles -join ',') -cne ($expectedRoles -join ',') -or ($nicRoles -join ',') -cne ($expectedRoles -join ',')) {
        throw "The OVF did not normalize $providerNetworkCount provider network definitions to the two ordered Atlaso roles."
    }
}

$head = [string](& git -C $RepositoryRoot rev-parse HEAD)
if ($LASTEXITCODE -ne 0 -or $head -notmatch '^[0-9a-f]{40}$') {
    throw 'Could not resolve the current checkout commit for the version contract test.'
}
$version = Get-AtlasoTemplateVersion -RepoRoot $RepositoryRoot -SourceCommit $head
if ($version -notmatch '^\d+\.\d+\.\d+$') {
    throw 'The source-commit version resolver did not return a semantic version.'
}

$hyperVAdapters = @(
    [pscustomobject]@{
        Name = 'Services'; Id = 'service-id'; SwitchName = 'Services';
        MacAddress = '00155D445566'; IPAddresses = @('198.51.100.20'); DynamicMacAddressEnabled = $true
    },
    [pscustomobject]@{
        Name = 'Management'; Id = 'management-id'; SwitchName = 'Management';
        MacAddress = '00155D112233'; IPAddresses = @('192.0.2.20'); DynamicMacAddressEnabled = $true
    }
)
$hyperVIdentity = Resolve-AtlasoHyperVSmokeNetworkIdentity `
    -Adapters $hyperVAdapters `
    -ManagementSwitch 'Management' `
    -ServiceSwitch 'Services'

# Before first start Hyper-V reports zero dynamic MACs. Pin topology then each
# allocated MAC, even when the other adapter or management DHCP is still pending.
$pendingAdapters = @($hyperVAdapters | ForEach-Object { $_.PSObject.Copy() })
foreach ($adapter in $pendingAdapters) {
    $adapter.MacAddress = '000000000000'
}
$pendingIdentity = Resolve-AtlasoHyperVSmokeNetworkIdentity -Adapters $pendingAdapters `
    -ManagementSwitch Management -ServiceSwitch Services -AllowMissingAddress -AllowPendingMacAddress
if (-not $pendingIdentity.ServiceMacPending -or -not $pendingIdentity.ManagementMacPending) {
    throw 'Unassigned dynamic adapters were not marked pending.'
}
foreach ($adapterIndex in @(0, 1)) {
    foreach ($allocationMode in @('static', 'missing')) {
        $modeChangedAdapters = @($hyperVAdapters | ForEach-Object { $_.PSObject.Copy() })
        if ($allocationMode -eq 'static') {
            $modeChangedAdapters[$adapterIndex].DynamicMacAddressEnabled = $false
        } else {
            $modeChangedAdapters[$adapterIndex].PSObject.Properties.Remove('DynamicMacAddressEnabled')
        }
        $modeRejected = $false
        try {
            Resolve-AtlasoHyperVSmokeNetworkIdentity -Adapters $modeChangedAdapters `
                -ManagementSwitch Management -ServiceSwitch Services -ExpectedIdentity $pendingIdentity `
                -AllowPendingMacAddress | Out-Null
        } catch {
            if ($_.Exception.Message -notmatch 'stopped being explicitly dynamic') { throw }
            $expectedMode = if ($allocationMode -eq 'static') { 'False' } else { 'missing' }
            $expectedMac = if ($adapterIndex -eq 0) { '00:15:5d:44:55:66' } else { '00:15:5d:11:22:33' }
            foreach ($detail in @(
                    "Expected dynamic mode 'True', observed '$expectedMode'",
                    "Expected MAC '00:00:00:00:00:00', observed '$expectedMac'",
                    "Management='management-id'", "Services='service-id'"
                )) {
                if (-not $_.Exception.Message.Contains($detail)) {
                    throw "Dynamic-mode rejection omitted diagnostic detail: $detail"
                }
            }
            $modeRejected = $true
        }
        if (-not $modeRejected) { throw "Pending allocation admitted $allocationMode mode for adapter $adapterIndex." }
    }
}
foreach ($adapterIndex in @(0, 1)) {
    foreach ($allocationMode in @('static', 'missing')) {
        $zeroAdapters = @($pendingAdapters | ForEach-Object { $_.PSObject.Copy() })
        if ($allocationMode -eq 'static') {
            $zeroAdapters[$adapterIndex].DynamicMacAddressEnabled = $false
        } else {
            $zeroAdapters[$adapterIndex].PSObject.Properties.Remove('DynamicMacAddressEnabled')
        }
        $modeRejected = $false
        try {
            Resolve-AtlasoHyperVSmokeNetworkIdentity -Adapters $zeroAdapters `
                -ManagementSwitch Management -ServiceSwitch Services -ExpectedIdentity $pendingIdentity `
                -AllowMissingAddress -AllowPendingMacAddress | Out-Null
        } catch {
            $expectedMode = if ($allocationMode -eq 'static') { 'False' } else { 'missing' }
            foreach ($detail in @(
                    'no assigned dynamic MAC address',
                    "Expected MAC '00:00:00:00:00:00', observed '00:00:00:00:00:00'",
                    "Expected dynamic mode 'True' for an unassigned MAC, observed '$expectedMode'",
                    "Pending acquisition allowed='True'",
                    "Management='management-id'", "Services='service-id'"
                )) {
                if (-not $_.Exception.Message.Contains($detail)) { throw "Zero-MAC diagnostic omitted: $detail" }
            }
            $modeRejected = $true
        }
        if (-not $modeRejected) { throw "Zero MAC admitted $allocationMode mode for adapter $adapterIndex." }
    }
}
$pendingAdapters[1].MacAddress = '00155D112233'
$partialIdentity = Resolve-AtlasoHyperVSmokeNetworkIdentity -Adapters $pendingAdapters `
    -ManagementSwitch Management -ServiceSwitch Services -ExpectedIdentity $pendingIdentity `
    -AllowMissingAddress -AllowPendingMacAddress
foreach ($mutation in @('MacAddress', 'Id', 'SwitchName')) {
    $changedAdapters = @($pendingAdapters | ForEach-Object { $_.PSObject.Copy() })
    $changedAdapters[1].$mutation = switch ($mutation) {
        MacAddress { '00155DAABBCC' }; Id { 'replacement-id' }; SwitchName { 'other-switch' }
    }
    $rejected = $false
    try {
        Resolve-AtlasoHyperVSmokeNetworkIdentity -Adapters $changedAdapters `
            -ManagementSwitch Management -ServiceSwitch Services -ExpectedIdentity $partialIdentity `
            -AllowMissingAddress -AllowPendingMacAddress | Out-Null
    } catch { $rejected = $true }
    if (-not $rejected) { throw "Pending service allocation hid a management $mutation replacement." }
}
$pendingAdapters[0].MacAddress = '00155D445566'
$allocatedIdentity = Resolve-AtlasoHyperVSmokeNetworkIdentity -Adapters $pendingAdapters `
    -ManagementSwitch Management -ServiceSwitch Services -ExpectedIdentity $partialIdentity `
    -AllowMissingAddress -AllowPendingMacAddress
Resolve-AtlasoHyperVSmokeNetworkIdentity -Adapters $pendingAdapters -ManagementSwitch Management `
    -ServiceSwitch Services -ExpectedIdentity $allocatedIdentity | Out-Null
foreach ($replacementMac in @('00155D667788', '000000000000')) {
    $pendingAdapters[0].MacAddress = $replacementMac
    $rejected = $false
    try {
        Resolve-AtlasoHyperVSmokeNetworkIdentity -Adapters $pendingAdapters -ManagementSwitch Management `
            -ServiceSwitch Services -ExpectedIdentity $allocatedIdentity -AllowPendingMacAddress | Out-Null
    } catch { $rejected = $true }
    if (-not $rejected) { throw 'An allocated service MAC changed without rejection.' }
}
$pendingAdapters[0].DynamicMacAddressEnabled = $false
$rejected = $false
try {
    Resolve-AtlasoHyperVSmokeNetworkIdentity -Adapters $pendingAdapters -ManagementSwitch Management `
        -ServiceSwitch Services -AllowPendingMacAddress | Out-Null
} catch { $rejected = $true }
if (-not $rejected) { throw 'An unassigned static MAC was admitted as pending.' }

& {
    $parseTokens = $null
    $parseErrors = $null
    $smokeAst = [System.Management.Automation.Language.Parser]::ParseFile(
        $hyperVSmokePath, [ref]$parseTokens, [ref]$parseErrors)
    $waitFunction = $smokeAst.Find({ param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Wait-AtlasoHyperVSmokeNetworkIdentity'
    }, $true)
    . ([scriptblock]::Create($waitFunction.Extent.Text.Replace('Start-Sleep -Seconds 5', '')))
    $script:addressScenario = ''
    <#
    .SYNOPSIS
    Return successive provider snapshots for the isolated startup fixture.
    .PARAMETER VM
    Unused invocation-owned VM placeholder.
    .PARAMETER ErrorAction
    Caller error preference accepted by the fixture.
    #>
    function Get-VMNetworkAdapter {
        param($VM, $ErrorAction)
        $state = @($hyperVAdapters | ForEach-Object { $_.PSObject.Copy() })
        if ($script:addressScenario) {
            $state[1].IPAddresses = if ($script:macSample -lt 2) { @() } else { @($script:addressScenario) }
        } elseif ($script:macSample -eq 0) {
            $state[0].MacAddress = '000000000000'
        } elseif ($script:replaceAssignedMac) { $state[1].MacAddress = '00155DAABBCC' }
        $script:macSample++
        return $state
    }
    foreach ($replace in @($false, $true)) {
        $script:macSample = 0
        $script:replaceAssignedMac = $replace
        $failed = $false
        try {
            $result = Wait-AtlasoHyperVSmokeNetworkIdentity -Vm ([pscustomobject]@{}) `
                -ManagementSwitch Management -ServiceSwitch Services -ExpectedIdentity $pendingIdentity `
                -Deadline ([DateTimeOffset]::UtcNow.AddSeconds(30))
            if ($result.ServiceMacPending -or $script:macSample -ne 2) {
                throw 'Wait returned before both MAC allocations completed.'
            }
        } catch {
            if (-not $replace -or $_.Exception.Message -notmatch 'changed at field ManagementMac') { throw }
            $failed = $true
        }
        if ($replace -and -not $failed) { throw 'Wait forgot the first assigned management MAC.' }
    }
    foreach ($returnedAddress in @('192.0.2.20', '192.0.2.21')) {
        $script:addressScenario = $returnedAddress
        $script:macSample = 0
        $failed = $false
        try {
            $result = Wait-AtlasoHyperVSmokeNetworkIdentity -Vm ([pscustomobject]@{}) `
                -ManagementSwitch Management -ServiceSwitch Services -ExpectedIdentity $hyperVIdentity `
                -Deadline ([DateTimeOffset]::UtcNow.AddSeconds(30))
            if ($script:macSample -ne 3 -or $result.Address -ne '192.0.2.20') {
                throw 'Wait returned stale or changed address evidence.'
            }
        } catch {
            if ($returnedAddress -eq '192.0.2.20' -or
                $_.Exception.Message -notmatch 'IPv4 address changed') { throw }
            foreach ($detail in @(
                    "Expected '192.0.2.20'", "observed '192.0.2.21'",
                    "Management='$($hyperVIdentity.ManagementAdapterId)'",
                    "Services='$($hyperVIdentity.ServiceAdapterId)'"
                )) {
                if (-not $_.Exception.Message.Contains($detail)) {
                    throw "Address-change diagnostic omitted: $detail"
                }
            }
            $failed = $true
        }
        if ($returnedAddress -ne '192.0.2.20' -and -not $failed) {
            throw 'Empty provider reports erased the pinned address.'
        }
        if ($hyperVIdentity.Address -ne '192.0.2.20') { throw 'Wait mutated the caller identity.' }
    }
}
if ($hyperVIdentity.Address -ne '192.0.2.20' -or
    $hyperVIdentity.ManagementMac -ne '00:15:5d:11:22:33') {
    throw 'Services-first Hyper-V evidence did not select the named Management adapter address.'
}
try {
    $changedHyperVAdapters = @($hyperVAdapters | ForEach-Object { $_.PSObject.Copy() })
    $changedHyperVAdapters[1].MacAddress = '00155DAABBCC'
    Resolve-AtlasoHyperVSmokeNetworkIdentity `
        -Adapters $changedHyperVAdapters `
        -ManagementSwitch 'Management' `
        -ServiceSwitch 'Services' `
        -ExpectedIdentity $hyperVIdentity | Out-Null
    throw 'Changed Hyper-V management MAC evidence was accepted.'
}
catch {
    if ($_.Exception.Message -eq 'Changed Hyper-V management MAC evidence was accepted.') { throw }
}
try {
    $duplicateHyperVAdapters = @($hyperVAdapters | ForEach-Object { $_.PSObject.Copy() })
    $duplicateHyperVAdapters[0].IPAddresses = @('192.0.2.20')
    Resolve-AtlasoHyperVSmokeNetworkIdentity `
        -Adapters $duplicateHyperVAdapters `
        -ManagementSwitch 'Management' `
        -ServiceSwitch 'Services' | Out-Null
    throw 'Duplicate Hyper-V management address evidence was accepted.'
}
catch {
    if ($_.Exception.Message -eq 'Duplicate Hyper-V management address evidence was accepted.') { throw }
}

$vmxFixture = Join-Path ([IO.Path]::GetTempPath()) ('atlaso-smoke-identity-' + [guid]::NewGuid().ToString('N') + '.vmx')
try {
    $leaseAddresses = @(Get-AtlasoVmwareDhcpLeaseAddress `
            -LeaseText @(
                '',
                'lease 198.51.100.20 {',
                '  hardware ethernet 00:0c:29:44:55:66;',
                '}',
                'lease 192.0.2.20 {',
                '  ends 0 2099/01/01 00:00:00;',
                '  hardware ethernet 00:0c:29:11:22:33;',
                '}'
            ) `
            -ManagementMac '00:0c:29:11:22:33')
    if ($leaseAddresses.Count -ne 1 -or $leaseAddresses[0] -ne '192.0.2.20') {
        throw 'VMware DHCP lease parsing did not retain only the ethernet0 management address candidate.'
    }
    foreach ($leaseEnd in @('ends 0 2000/01/01 00:00:00;', 'ends never;', 'ends malformed;', '')) {
        $rejectedLeases = @(Get-AtlasoVmwareDhcpLeaseAddress -ManagementMac '00:0c:29:11:22:33' `
                -LeaseText @('lease 192.0.2.99 {', 'hardware ethernet 00:0c:29:11:22:33;', $leaseEnd, '}'))
        if ($rejectedLeases.Count -ne 0) { throw 'Expired or unbounded lease became a discovery candidate.' }
    }
    [IO.File]::WriteAllLines($vmxFixture, @(
            'ethernet0.vnet = "VMnet8"',
            'ethernet0.generatedAddress = "00:0c:29:11:22:33"',
            'ethernet1.vnet = "VMnet1"',
            'ethernet1.generatedAddress = "00:0c:29:44:55:66"'
        ))
    $vmxIdentity = Get-AtlasoVmwareSmokeVmxNetworkIdentity `
        -VmxPath $vmxFixture `
        -ManagementVmnet 'VMnet8' `
        -ServiceVmnet 'VMnet1'
    $vmwareIdentity = Resolve-AtlasoVmwareSmokeAddressIdentity `
        -VmxIdentity $vmxIdentity `
        -NetworkAdapters @(
            [pscustomobject]@{
                Name = 'VMware Network Adapter VMnet8';
                InterfaceDescription = 'VMware Virtual Ethernet Adapter for VMnet8';
                ifIndex = 8; Status = 'Up'
            }
        ) `
        -Neighbors @(
            [pscustomobject]@{
                InterfaceIndex = 8; IPAddress = '198.51.100.20';
                LinkLayerAddress = '00-0c-29-44-55-66'; State = 'Reachable'
            },
            [pscustomobject]@{
                InterfaceIndex = 8; IPAddress = '192.0.2.20';
                LinkLayerAddress = '00-0c-29-11-22-33'; State = 'Reachable'
            }
        ) `
        -ExpectedIdentity $vmxIdentity
    if ($vmwareIdentity.Address -ne '192.0.2.20' -or
        $vmwareIdentity.ManagementMac -ne '00:0c:29:11:22:33') {
        throw 'Services-first VMware neighbor evidence did not select ethernet0 on the management vmnet.'
    }
    $hostEvidence = @([pscustomobject]@{
            Name = 'VMware Network Adapter VMnet8'; InterfaceDescription = '';
            ifIndex = 8; Status = 'Up'
        })
    foreach ($state in @('Stale', 'Delay', 'Probe', 'Incomplete', 'Unreachable')) {
        $unready = Resolve-AtlasoVmwareSmokeAddressIdentity -VmxIdentity $vmxIdentity `
            -NetworkAdapters $hostEvidence -ExpectedIdentity $vmwareIdentity `
            -RequireReachable -AllowMissingAddress -Neighbors @([pscustomobject]@{
                InterfaceIndex = 8; IPAddress = '192.0.2.20';
                LinkLayerAddress = '00-0c-29-11-22-33'; State = $state
            })
        if ($unready.Address) { throw "Cached neighbor state $state was admitted for authentication." }
    }
    foreach ($case in @('changed', 'conflicting', 'ambiguous')) {
        $evidence = @([pscustomobject]@{
                InterfaceIndex = 8; IPAddress = if ($case -eq 'changed') { '192.0.2.21' } else { '192.0.2.20' };
                LinkLayerAddress = '00-0c-29-11-22-33'; State = 'Reachable'
            })
        if ($case -ne 'changed') {
            $evidence += [pscustomobject]@{
                InterfaceIndex = 8; IPAddress = if ($case -eq 'ambiguous') { '192.0.2.21' } else { '192.0.2.20' };
                LinkLayerAddress = if ($case -eq 'ambiguous') { '00-0c-29-11-22-33' } else { '00-0c-29-aa-bb-cc' };
                State = 'Reachable'
            }
        }
        $refused = $false
        try {
            $null = Resolve-AtlasoVmwareSmokeAddressIdentity -VmxIdentity $vmxIdentity `
                -NetworkAdapters $hostEvidence -Neighbors $evidence `
                -ExpectedIdentity $vmwareIdentity -RequireReachable
        }
        catch { $refused = $true }
        if (-not $refused) { throw "Unsafe $case management ownership was admitted." }
    }
    try {
        $driftedVmwareIdentity = $vmwareIdentity.PSObject.Copy()
        $driftedVmwareIdentity.Address = '192.0.2.21'
        Resolve-AtlasoVmwareSmokeAddressIdentity `
            -VmxIdentity $vmxIdentity `
            -NetworkAdapters @(
                [pscustomobject]@{
                    Name = 'VMware Network Adapter VMnet8';
                    InterfaceDescription = 'VMware Virtual Ethernet Adapter for VMnet8';
                    ifIndex = 8; Status = 'Up'
                }
            ) `
            -Neighbors @(
                [pscustomobject]@{
                    InterfaceIndex = 8; IPAddress = '192.0.2.20';
                    LinkLayerAddress = '00-0c-29-11-22-33'; State = 'Reachable'
                }
            ) `
            -ExpectedIdentity $driftedVmwareIdentity | Out-Null
        throw 'Changed VMware management address evidence was accepted.'
    }
    catch {
        if ($_.Exception.Message -eq 'Changed VMware management address evidence was accepted.') { throw }
    }
}
finally {
    Remove-Item -LiteralPath $vmxFixture -Force -ErrorAction SilentlyContinue
}

$resolvedRoot = Resolve-AtlasoHyperVOutputRoot -RepoRoot $RepositoryRoot
$expectedRoot = [System.IO.Path]::GetFullPath((Join-Path $RepositoryRoot 'artifacts\virtualization'))
if ($resolvedRoot -ne $expectedRoot) {
    throw 'The default Hyper-V artifact root is not the repository-owned virtualization directory.'
}
try {
    Resolve-AtlasoHyperVOutputRoot -RepoRoot $RepositoryRoot -OutputRoot ([System.IO.Path]::GetTempPath()) | Out-Null
    throw 'An output root outside the repository-owned virtualization directory was accepted.'
}
catch {
    if ($_.Exception.Message -eq 'An output root outside the repository-owned virtualization directory was accepted.') {
        throw
    }
}

$exporter = Get-Content -Raw -LiteralPath $exporterPath
$importer = Get-Content -Raw -LiteralPath $importerPath
$module = Get-Content -Raw -LiteralPath $modulePath
$ovaExporter = Get-Content -Raw -LiteralPath $ovaExporterPath
$hyperVSmoke = Get-Content -Raw -LiteralPath $hyperVSmokePath
$vmwareSmoke = Get-Content -Raw -LiteralPath $vmwareSmokePath
$releaseModule = Get-Content -Raw -LiteralPath $releaseModulePath
$prereleaseWorkflow = Get-Content -Raw -LiteralPath $prereleaseWorkflowPath
$stableWorkflow = Get-Content -Raw -LiteralPath $stableWorkflowPath
if ($vmwareSmoke.Contains('"--prop:atlaso.admin_password=$passwordText"') -or
    $vmwareSmoke.Contains('"--prop:atlaso.root_password=$passwordText"')) {
    throw 'VMware smoke still exposes the disposable credential through OVF Tool process arguments.'
}
try {
    Resolve-AtlasoVirtualizationStagingDirectory -StagingRoot 'relative\release' -Tag 'virtualization-v0.9.237-rc.1' | Out-Null
    throw 'A relative virtualization staging root was accepted.'
}
catch {
    if ($_.Exception.Message -eq 'A relative virtualization staging root was accepted.') { throw }
}
$releaseScope = Get-Module Atlaso.VirtualizationRelease
if ($null -eq $releaseScope) {
    throw 'The virtualization release module was not imported for focused prerelease tests.'
}
$prereleaseParameters = (Get-Command Invoke-AtlasoVirtualizationPrerelease).Parameters.Keys
if ('PrereleaseIdentifier' -in $prereleaseParameters) {
    throw 'The removed PrereleaseIdentifier parameter remains available.'
}
$builderInvocationRoot = Join-Path $RepositoryRoot (
    '.atlaso-local\virtualization-builder-invocation-test-' + [guid]::NewGuid().ToString('N')
)
$builderStubPath = Join-Path $builderInvocationRoot 'build-photon-image-stub.ps1'
try {
    New-Item -ItemType Directory -Path $builderInvocationRoot | Out-Null
    [IO.File]::WriteAllText(
        $builderStubPath,
        @'
[CmdletBinding()]
param(
    [string]$IsoUrl = 'default-iso-url',
    [string]$IsoChecksum = 'default-iso-checksum',
    [SecureString]$SshPassword,
    [SecureString]$BootstrapAdminPassword,
    [string]$OnePasswordEnvironmentId = '',
    [string]$OnePasswordAccount = '',
    [string]$OnePasswordServiceAccountTokenFile = '',
    [string]$OnePasswordPython = '',
    [switch]$ReleaseBuilder,
    [string]$ReleaseVersion = '',
    [string]$ReleaseSourceCommit = '',
    [string]$VirtualizationSourceDirectory = '',
    [string]$OutputDirectory = '',
    [switch]$Headless,
    [switch]$EnableRealSystemAdapters
)

[pscustomobject]@{
    IsoUrl = $IsoUrl
    IsoChecksum = $IsoChecksum
    SshPasswordBound = $PSBoundParameters.ContainsKey('SshPassword')
    BootstrapAdminPasswordBound = $PSBoundParameters.ContainsKey('BootstrapAdminPassword')
    OnePasswordEnvironmentId = $OnePasswordEnvironmentId
    OnePasswordAccount = $OnePasswordAccount
    OnePasswordServiceAccountTokenFile = $OnePasswordServiceAccountTokenFile
    OnePasswordPython = $OnePasswordPython
    ReleaseBuilder = [bool]$ReleaseBuilder
    ReleaseVersion = $ReleaseVersion
    ReleaseSourceCommit = $ReleaseSourceCommit
    VirtualizationSourceDirectory = $VirtualizationSourceDirectory
    OutputDirectory = $OutputDirectory
    Headless = [bool]$Headless
    EnableRealSystemAdapters = [bool]$EnableRealSystemAdapters
}
'@,
        [Text.UTF8Encoding]::new($false)
    )
    $builderInvocation = & $releaseScope {
        param($ScriptPath, $OutputPath)
        Invoke-AtlasoVirtualizationReleaseImageBuilder `
            -BuilderScriptPath $ScriptPath `
            -ReleaseVersion '0.9.306' `
            -ReleaseSourceCommit '0123456789abcdef0123456789abcdef01234567' `
            -VirtualizationSourceDirectory 'verified-software-input' `
            -OutputDirectory $OutputPath `
            -OnePasswordEnvironmentId 'environment-selector' `
            -OnePasswordAccount 'account-selector' `
            -OnePasswordServiceAccountTokenFile 'token-file-selector' `
            -OnePasswordPython 'python-selector'
    } $builderStubPath (Join-Path $builderInvocationRoot 'output')
    if ($builderInvocation.IsoUrl -cne 'default-iso-url' -or
        $builderInvocation.IsoChecksum -cne 'default-iso-checksum' -or
        $builderInvocation.SshPasswordBound -or
        $builderInvocation.BootstrapAdminPasswordBound -or
        -not $builderInvocation.ReleaseBuilder -or
        $builderInvocation.ReleaseVersion -cne '0.9.306' -or
        $builderInvocation.ReleaseSourceCommit -cne '0123456789abcdef0123456789abcdef01234567' -or
        $builderInvocation.VirtualizationSourceDirectory -cne 'verified-software-input' -or
        $builderInvocation.OutputDirectory -cne (Join-Path $builderInvocationRoot 'output') -or
        -not $builderInvocation.Headless -or
        -not $builderInvocation.EnableRealSystemAdapters -or
        $builderInvocation.OnePasswordEnvironmentId -cne 'environment-selector' -or
        $builderInvocation.OnePasswordAccount -cne 'account-selector' -or
        $builderInvocation.OnePasswordServiceAccountTokenFile -cne 'token-file-selector' -or
        $builderInvocation.OnePasswordPython -cne 'python-selector') {
        throw 'The virtualization producer did not invoke the VMware builder with the exact named non-secret parameters.'
    }
}
finally {
    Remove-Item -LiteralPath $builderInvocationRoot -Recurse -Force -ErrorAction SilentlyContinue
}
$expectedDefaultRoot = [IO.Path]::GetFullPath((Join-Path $RepositoryRoot 'artifacts\virtualization-release'))
$defaultRootExisted = Test-Path -LiteralPath $expectedDefaultRoot
$defaultRoot = & $releaseScope {
    param($Root)
    Resolve-AtlasoVirtualizationStagingRoot -RepoRoot $Root
} $RepositoryRoot
if ($defaultRoot -cne $expectedDefaultRoot -or
    (Test-Path -LiteralPath $defaultRoot) -ne $defaultRootExisted) {
    throw 'Default virtualization prerelease staging-root preflight is not non-mutating.'
}
$retainedRoot = Join-Path $RepositoryRoot ('.atlaso-local\virtualization-release-test-' + [guid]::NewGuid().ToString('N'))
try {
    $layoutIdentity = [pscustomobject]@{ Name = 'Atlaso-Release-layout-fixture' }
    $layoutOperation = Join-Path $retainedRoot 'layout'
    $compactOutput = Join-Path $layoutOperation $layoutIdentity.Name
    $legacyOutput = Join-Path (Join-Path $layoutOperation 'vmware-build') $layoutIdentity.Name
    $selectedOutput = & $releaseScope {
        param($Operation, $Identity)
        Resolve-AtlasoVirtualizationBuilderOutput -Operation $Operation -Identity $Identity
    } $layoutOperation $layoutIdentity
    if ($selectedOutput -cne $compactOutput -or (Test-Path -LiteralPath $layoutOperation)) {
        throw 'New builder layout must be compact and selected without mutation.'
    }
    New-Item -ItemType Directory -Path (Split-Path -Parent $legacyOutput) -Force | Out-Null
    foreach ($retainedPath in @($legacyOutput, "$legacyOutput.builder-identity.json", "$legacyOutput.builder-identity.json.lock")) {
        [IO.File]::WriteAllText($retainedPath, 'retained-state')
        $selectedOutput = & $releaseScope {
            param($Operation, $Identity)
            Resolve-AtlasoVirtualizationBuilderOutput -Operation $Operation -Identity $Identity
        } $layoutOperation $layoutIdentity
        if ($selectedOutput -cne $legacyOutput) { throw 'Retained legacy ownership state was ignored.' }
        Remove-Item -LiteralPath $retainedPath
    }
    New-Item -ItemType Directory -Path $legacyOutput -Force | Out-Null
    New-Item -ItemType Directory -Path $compactOutput -Force | Out-Null
    try {
        & $releaseScope {
            param($Operation, $Identity)
            Resolve-AtlasoVirtualizationBuilderOutput -Operation $Operation -Identity $Identity
        } $layoutOperation $layoutIdentity
        throw 'Ambiguous retained builder layouts were accepted.'
    }
    catch {
        if ($_.Exception.Message -notlike '*Both compact and legacy*') { throw }
    }
    New-Item -ItemType Directory -Path (Join-Path $retainedRoot 'virtualization-v0.9.304-rc.7') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $retainedRoot 'virtualization-v0.9.303-rc.99') -Force | Out-Null
    $discoveredRetained = @(& $releaseScope {
            param($Root)
            Get-AtlasoVirtualizationRetainedOperationTags -StagingRoot $Root -Version '0.9.304'
        } $retainedRoot)
    if ($discoveredRetained.Count -ne 1 -or
        $discoveredRetained[0] -cne 'virtualization-v0.9.304-rc.7') {
        throw 'Retained-operation discovery did not isolate the current synchronized version.'
    }
    New-Item -ItemType Directory -Path (Join-Path $retainedRoot 'virtualization-v0.9.304-rc.8') | Out-Null
    $ambiguousRetained = @(& $releaseScope {
            param($Root)
            Get-AtlasoVirtualizationRetainedOperationTags -StagingRoot $Root -Version '0.9.304'
        } $retainedRoot)
    if ($ambiguousRetained.Count -ne 2) {
        throw 'Multiple current-version retained operations were not discovered for fail-closed selection.'
    }
    New-Item -ItemType Directory -Path (Join-Path $retainedRoot 'Virtualization-v0.9.304-rc.9') | Out-Null
    try {
        & $releaseScope {
            param($Root)
            Get-AtlasoVirtualizationRetainedOperationTags -StagingRoot $Root -Version '0.9.304'
        } $retainedRoot | Out-Null
        throw 'A noncanonical retained-operation directory name was accepted.'
    }
    catch {
        if ($_.Exception.Message -eq 'A noncanonical retained-operation directory name was accepted.') { throw }
    }
}
finally {
    Remove-Item -LiteralPath $retainedRoot -Recurse -Force -ErrorAction SilentlyContinue
}
$selectionCases = @(
    @{ Remote = @(); Releases = @(); Expected = 'virtualization-v0.9.304-rc.1' },
    @{ Remote = @('virtualization-v0.9.304-rc.1'); Releases = @(); Expected = 'virtualization-v0.9.304-rc.2' },
    @{ Remote = @('virtualization-v0.9.304-rc.1', 'virtualization-v0.9.304-rc.4'); Releases = @(); Expected = 'virtualization-v0.9.304-rc.5' },
    @{ Remote = @('virtualization-v0.9.304-rc.2'); Releases = @('virtualization-v0.9.304-rc.2', 'virtualization-v0.9.304-rc.3'); Expected = 'virtualization-v0.9.304-rc.4' }
)
foreach ($case in $selectionCases) {
    $selected = & $releaseScope {
        param($Remote, $Releases)
        Select-AtlasoVirtualizationPrereleaseTag `
            -Version '0.9.304' `
            -RemoteTagNames $Remote `
            -ReleaseTagNames $Releases
    } $case.Remote $case.Releases
    if ($selected -cne $case.Expected) {
        throw "Unexpected automatic virtualization prerelease selection: $selected"
    }
}
$releaseInventory = @(& $releaseScope {
        <#
        .SYNOPSIS
        Return nested GitHub CLI output for focused inventory validation.
        .PARAMETER Arguments
        Ignored GitHub CLI arguments from the release inventory helper.
        #>
        function Invoke-AtlasoReleaseGh {
            param([string[]]$Arguments)
            $null = $Arguments
            return ,@(
                'virtualization-v0.9.304-rc.2',
                'virtualization-v0.9.304-rc.5',
                'virtualization-v0.9.303-rc.99'
            )
        }
        Get-AtlasoVirtualizationReleaseTagNames -Repository 'example/Atlaso' -Version '0.9.304'
    })
if ($releaseInventory.Count -ne 2 -or
    'virtualization-v0.9.304-rc.2' -notin $releaseInventory -or
    'virtualization-v0.9.304-rc.5' -notin $releaseInventory) {
    throw 'GitHub Release tag inventory did not enumerate and filter every captured output line.'
}
$retainedSelection = & $releaseScope {
    Select-AtlasoVirtualizationPrereleaseTag `
        -Version '0.9.304' `
        -RetainedTags @('virtualization-v0.9.304-rc.7') `
        -RemoteTagNames @('virtualization-v0.9.304-rc.9')
}
if ($retainedSelection -cne 'virtualization-v0.9.304-rc.7') {
    throw 'The one retained operation was not selected for retry.'
}
foreach ($presenceChange in @(
        @{ WasPresent = $false; IsPresent = $true },
        @{ WasPresent = $true; IsPresent = $false }
    )) {
    try {
        & $releaseScope {
            param($WasPresent, $IsPresent)
            Assert-AtlasoVirtualizationFrozenPresence `
                -Tag 'virtualization-v0.9.304-rc.7' `
                -IdentityKind tag `
                -WasPresent $WasPresent `
                -IsPresent $IsPresent
        } $presenceChange.WasPresent $presenceChange.IsPresent
        throw 'A post-selection remote-identity presence change was accepted.'
    }
    catch {
        if ($_.Exception.Message -eq 'A post-selection remote-identity presence change was accepted.') { throw }
    }
}
& $releaseScope {
    Assert-AtlasoVirtualizationFrozenPresence `
        -Tag 'virtualization-v0.9.304-rc.7' `
        -IdentityKind Release `
        -WasPresent $true `
        -IsPresent $true
}
try {
    & $releaseScope {
        Select-AtlasoVirtualizationPrereleaseTag `
            -Version '0.9.304' `
            -RetainedTags @('virtualization-v0.9.304-rc.1', 'virtualization-v0.9.304-rc.2')
    } | Out-Null
    throw 'Ambiguous retained virtualization operations were accepted.'
}
catch {
    if ($_.Exception.Message -eq 'Ambiguous retained virtualization operations were accepted.') { throw }
}
$switches = & $releaseScope {
    Resolve-AtlasoVirtualizationHyperVSwitches -SwitchInventory @(
        [pscustomobject]@{ Name = 'Atlaso Management' },
        [pscustomobject]@{ Name = 'Atlaso Services' }
    )
}
if ($switches.Management -cne 'Atlaso Management' -or $switches.Service -cne 'Atlaso Services') {
    throw 'Default Hyper-V switch selection is incorrect.'
}
$switchOverrides = & $releaseScope {
    Resolve-AtlasoVirtualizationHyperVSwitches `
        -ManagementSwitch 'Management Override' `
        -ServiceSwitch 'Services Override' `
        -SwitchInventory @(
            [pscustomobject]@{ Name = 'Management Override' },
            [pscustomobject]@{ Name = 'Services Override' }
        )
}
if ($switchOverrides.Management -cne 'Management Override' -or
    $switchOverrides.Service -cne 'Services Override') {
    throw 'Explicit Hyper-V switch overrides were not authoritative.'
}
foreach ($badInventory in @(
        @([pscustomobject]@{ Name = 'Atlaso Management' }),
        @(
            [pscustomobject]@{ Name = 'Atlaso Management' },
            [pscustomobject]@{ Name = 'Atlaso Management' },
            [pscustomobject]@{ Name = 'Atlaso Services' }
        ),
        @(
            [pscustomobject]@{ Name = 'atlaso management' },
            [pscustomobject]@{ Name = 'atlaso services' }
        )
    )) {
    try {
        & $releaseScope {
            param($Inventory)
            Resolve-AtlasoVirtualizationHyperVSwitches -SwitchInventory $Inventory
        } $badInventory | Out-Null
        throw 'Missing or duplicate Hyper-V switch inventory was accepted.'
    }
    catch {
        if ($_.Exception.Message -eq 'Missing or duplicate Hyper-V switch inventory was accepted.') { throw }
    }
}
foreach ($required in @(
        '[string]$StagingRoot',
        '[string]$FromPrerelease',
        '[switch]$CandidateOnly',
        'Invoke-AtlasoVirtualizationPrerelease',
        'Invoke-AtlasoVirtualizationReleaseImageBuilder',
        'Invoke-AtlasoVirtualizationStablePromotion',
        'Invoke-AtlasoReleaseWorkflow',
        'git -C $RepoRoot remote get-url origin',
        "'repo', 'view', `$repository",
        'differs from the checkout origin',
        "'--json', 'databaseId,displayTitle'",
        '[string]$run.conclusion -cne ''success''',
        'Select-AtlasoVirtualizationPrereleaseTag',
        'Multiple retained virtualization-v$Version release-candidate operations make retry intent ambiguous',
        "'api', '--paginate'",
        'Enumerate both levels explicitly before matching tag lines',
        'does not use the canonical tag casing',
        "'Atlaso Management'",
        "'Atlaso Services'",
        'Resolve-AtlasoOnePasswordEnvironmentId',
        'Assert-AtlasoOnePasswordEnvironmentId',
        'Resolve-AtlasoOnePasswordServiceAccountTokenFile',
        'downstream consumers admit the locked',
        'Virtualization prerelease preflight:',
        'The selected tag is frozen before the first staging mutation',
        'Assert-AtlasoVirtualizationFrozenPresence',
        'changed after prerelease selection',
        'show-ref --verify --quiet',
        'cat-file -t',
        'Always reconstruct the signed source',
        "'.software-release-download-' + [guid]::NewGuid().ToString('N')",
        'A retry never trusts retained pre-verification network bytes',
        "'--verify-existing', `$candidate",
        'Retained virtualization candidate verification failed',
        'Published assets are immutable',
        'if ($CandidateOnly) {',
        'Invoke-AtlasoVirtualizationPrereleaseFinalizer',
        '-ExpectedSourceCommit $identity.Commit',
        '-RequireCleanSource',
        'Assert-AtlasoTemplatePoweredOff',
        'VirtualizationSourceDirectory = $VirtualizationSourceDirectory',
        'Assert-AtlasoTemplateSoftwareIdentity',
        'Existing virtualization Release $tag is misclassified',
        'A published prerelease may need hosted attestation',
        'elseif ($releaseState.isDraft)',
        'ProxmoxRunnerLabel must be the release-specific label',
        'KvmRunnerLabel must be the release-specific label',
        '-OutputRoot $hypervRoot -Force',
        "'release', 'create', `$tag",
        "'--verify-tag'",
        "'release', 'upload', `$Tag",
        'already contains different bytes',
        'OnePasswordEnvironmentId = $OnePasswordEnvironmentId',
        'OnePasswordServiceAccountTokenFile = $OnePasswordServiceAccountTokenFile',
        'artifacts\virtualization\$tag',
        'artifacts\virtualization-smoke\$tag',
        "-Workflow 'virtualization-prerelease.yml'",
        "-Workflow 'virtualization-stable.yml'"
    )) {
    if (-not $releaseModule.Contains($required) -and -not $ovaExporter.Contains($required)) {
        throw "Virtualization release orchestration is missing required marker: $required"
    }
}
if ($releaseModule.Contains('PrereleaseIdentifier') -or $ovaExporter.Contains('PrereleaseIdentifier')) {
    throw 'The removed PrereleaseIdentifier interface remains in release code or help.'
}
$summaryIndex = $releaseModule.IndexOf("Write-Host 'Virtualization prerelease preflight:'")
$budgetIndex = $releaseModule.IndexOf('    Assert-AtlasoVmwareBuilderPathBudget', $releaseModule.IndexOf('function Invoke-AtlasoVirtualizationPrerelease'))
$credentialIndex = $releaseModule.IndexOf('    $OnePasswordEnvironmentId = Resolve-AtlasoOnePasswordEnvironmentId', $releaseModule.IndexOf('function Invoke-AtlasoVirtualizationPrerelease'))
if ($budgetIndex -lt 0 -or $budgetIndex -gt $credentialIndex -or $budgetIndex -gt $summaryIndex) {
    throw 'VMware path preflight must precede credential resolution and release staging/downloads.'
}
$stagingMutationIndex = $releaseModule.IndexOf(
    '$operation = Resolve-AtlasoVirtualizationStagingDirectory',
    $releaseModule.IndexOf('function Invoke-AtlasoVirtualizationPrerelease')
)
if ($summaryIndex -lt 0 -or $stagingMutationIndex -lt 0 -or $summaryIndex -gt $stagingMutationIndex) {
    throw 'Sanitized prerelease summary must precede the first staging mutation.'
}
foreach ($secretMarker in @(
        'Write-Host $OnePasswordEnvironmentId',
        'Write-Host $OnePasswordAccount',
        'Write-Host $OnePasswordPython'
    )) {
    if ($releaseModule.Contains($secretMarker)) {
        throw "Prerelease summary exposes a resolved selector: $secretMarker"
    }
}
$releaseSourceChecks = ([regex]::Matches(
        $releaseModule,
        '-ExpectedSourceCommit \$identity\.Commit(?:\s+`\s*\r?\n\s*|\s+)-RequireCleanSource'
    )).Count
if ($releaseSourceChecks -ne 3) {
    throw 'Virtualization production must enforce exact clean build provenance on reuse and after build.'
}
foreach ($forbidden in @('Start-AtlasoVirtualizationDeploymentVm', 'Stop-AtlasoVirtualizationDeploymentVm',
        'Update-AtlasoVmwarePayloadProvenance', 'deploy-wheel.ps1', 'getGuestIPAddress')) {
    if ($releaseModule.Contains($forbidden)) {
        throw "Completed-template production contains a deployment operation: $forbidden"
    }
}
$candidateVerificationIndex = $releaseModule.IndexOf("'--verify-existing', `$candidate")
$exportIndex = $releaseModule.IndexOf("'scripts\windows\vmware\export-ovf.ps1'")
if ($candidateVerificationIndex -lt 0 -or $exportIndex -lt 0 -or
    $candidateVerificationIndex -gt $exportIndex) {
    throw 'Retained candidate verification must run before any OVA export on retry.'
}
$publishedResumeIndex = $releaseModule.IndexOf(
    'if ($null -ne $releaseState -and -not $releaseState.isDraft)'
)
$candidateOnlyResumeIndex = $releaseModule.IndexOf('if ($CandidateOnly) {', $publishedResumeIndex)
$candidateReuseIndex = $releaseModule.IndexOf('$reuseCandidate = Test-Path', $publishedResumeIndex)
if ($publishedResumeIndex -lt 0 -or $candidateOnlyResumeIndex -lt 0 -or
    $candidateReuseIndex -lt 0 -or $candidateOnlyResumeIndex -gt $candidateReuseIndex) {
    throw 'Candidate-only published retries must stop before rebuilding or reusing local bytes.'
}
foreach ($forbidden in @('--clobber', 'RELEASE_SIGNING_PRIVATE_KEY')) {
    if ($releaseModule.Contains($forbidden)) {
        throw "The Windows producer crosses a protected publication boundary: $forbidden"
    }
}
foreach ($required in @(
        'environment: appliance-release',
        '--classification prerelease',
        'already_published=true',
        "steps.identity.outputs.already_published != 'true'",
        'gh release edit "$RELEASE_TAG" --draft=false --prerelease --verify-tag'
    )) {
    if (-not $prereleaseWorkflow.Contains($required)) {
        throw "The hosted prerelease finalizer is missing required marker: $required"
    }
}
foreach ($required in @(
        'runs-on: [self-hosted, Linux, X64',
        'actions: read',
        'contents: read',
        '--classification stable',
        'test "$PROXMOX_RUNNER_LABEL" = "atlaso-proxmox-$LABEL_SUFFIX"',
        'test "$KVM_RUNNER_LABEL" = "atlaso-kvm-$LABEL_SUFFIX"',
        'cmp --silent',
        'gh attestation verify'
    )) {
    if (-not $stableWorkflow.Contains($required)) {
        throw "Stable virtualization promotion is missing required marker: $required"
    }
}
if ($stableWorkflow.Contains('ref: ${{ steps.identity.outputs.release_sha }}') -or
    $stableWorkflow.Contains('ref: ${{ needs.admit.outputs.release_sha }}')) {
    throw 'Stable promotion executes release-selected source on a hosted or self-hosted runner.'
}
if ($prereleaseWorkflow.Contains('gh-pages') -or $stableWorkflow.Contains('gh-pages')) {
    throw 'A virtualization workflow may not mutate the appliance update site.'
}
foreach ($required in @(
        "Name -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$'",
        'must be a strict descendant of its owned output root',
        'owned directory cannot be a reparse point',
        'Get-AtlasoWindowsFileId',
        'Assert-AtlasoVmwareVmIdentity',
        'Get-AtlasoVmwareDescendantIdentity',
        'Get-AtlasoVmwareInventoryPathById',
        'The pre-provider VMware smoke root identity changed',
        '$partialDescendants.ContainsKey($_)',
        'unexpected VMX set',
        'unexpected display name',
        'Remove-AtlasoWorkstationVmArtifacts',
        '"--configFile=$ovfToolConfigPath"',
        '$configAcl.SetAccessRuleProtection($true, $false)',
        'Remove-Item -LiteralPath $ovfToolConfigPath -Force',
        '$passwordText = $null'
    )) {
    if (-not $vmwareSmoke.Contains($required)) {
        throw "VMware smoke is missing a protected non-argv OVF Tool credential marker: $required"
    }
}
foreach ($required in @(
        'Invoke-AtlasoOvaValidation',
        'Get-AtlasoTemplateVersion',
        'atlaso-v$version-hyperv-x86_64.zip',
        "'convert', '-p', '-f', 'vmdk', '-O', 'vhdx'",
        "'create', '-f', 'vhdx'",
        '536870912000',
        'Import-Atlaso.ps1',
        'Write-AtlasoArtifactChecksums'
    )) {
    if (-not $exporter.Contains($required)) {
        throw "The Hyper-V exporter is missing required contract marker: $required"
    }
}
foreach ($retired in @("'Kvm'", "'Proxmox'", "'qcow2'", 'AllowedTargetNames')) {
    if ($exporter.Contains($retired) -or $module.Contains($retired)) {
        throw "The standalone QCOW2 exporter contract remains: $retired"
    }
}
foreach ($required in @(
        'Write-AtlasoOvaProvenance',
        'atlaso-provenance.json',
        'atlaso-vmware-ova-provenance',
        'Assert-AtlasoCanonicalOvf',
        'Assert-AtlasoCanonicalOva',
        'scripts/virtualization/validate_ova.py'
    )) {
    if (-not $ovaExporter.Replace('\', '/').Contains($required)) {
        throw "The canonical OVA exporter is missing provenance or validation marker: $required"
    }
}
$ovfValidationIndex = $ovaExporter.IndexOf('Assert-AtlasoCanonicalOvf -RepoRoot $repoRoot -OvfPath $ovfPath')
$provenanceIndex = $ovaExporter.IndexOf('$provenancePath = Write-AtlasoOvaProvenance')
if ($ovfValidationIndex -lt 0 -or $provenanceIndex -lt 0 -or $ovfValidationIndex -gt $provenanceIndex) {
    throw 'The canonical OVF machine contract must validate before OVA provenance is written.'
}
foreach ($required in @(
        "'atlaso-hyperv-artifact'",
        "'atlaso-validated-ova'",
        "@('photon_os', 'atlaso_system', 'vcf_offline_depot', 'vcf_backups')",
        '@(42949672960, 21474836480, 536870912000, 536870912000)',
        '-Generation 2',
        '-EnableSecureBoot Off',
        'Get-VHD -Path $destinationDisk',
        "VhdType -ne 'Dynamic'",
        '-ControllerType SCSI',
        '-FirstBootDevice $drives[0]',
        'if ($vmCreated -and $null -ne $vm)',
        'Remove-VM -VM $vm',
        '$vmRemovalVerified',
        'Get-VM -ErrorAction Stop | Where-Object Id -eq $vm.Id',
        '$verifiedVmMatches',
        '$verifiedVm = $verifiedVmMatches[0]',
        'exact created Hyper-V VM identity changed',
        'if ($vmRootCreated',
        'Get-AtlasoHyperVWindowsFileId',
        'Get-AtlasoHyperVDescendantIdentity',
        '$ownedDescendantIds[[string]$disk.file]',
        '$ownedDescendantIds.ContainsKey($_)',
        'an unrecorded partial copy is preserved',
        'root identity changed before filesystem deletion',
        'descendant identity changed before filesystem deletion',
        'files were preserved'
    )) {
    if (-not $importer.Contains($required)) {
        throw "The Hyper-V importer is missing required topology or rollback marker: $required"
    }
}
foreach ($required in @(
        'Remove-AtlasoWorkstationVmArtifacts',
        'readVariable $vmxPath runtimeConfig',
        'ethernet0.connectionType = "custom"',
        'ethernet1.connectionType = "custom"',
        'C:\Program Files\VMware\VMware Workstation\vmrun.exe',
        'C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe',
        'Get-Command vmrun',
        '$vmRootSafeToRemove',
        '$cleanupFailure',
        'its files were preserved'
    )) {
    if (-not $vmwareSmoke.Contains($required)) {
        throw "The VMware smoke cleanup is missing fail-closed marker: $required"
    }
}
foreach ($required in @(
        'Remove-VM -VM $createdVm -Force -ErrorAction Stop',
        'Get-VM -ErrorAction Stop | Where-Object Id -eq $createdVm.Id',
        'atlaso.first_boot_access',
        'Get-AtlasoHyperVFirstBootAccess',
        'did not return an exact created VM identity',
        '$createdVmMatches = @(',
        '& $importer',
        'did not return one exact created virtual-machine identity',
        '$operationRootSafeToRemove = -not $importAttempted',
        '$operationRootSafeToRemove',
        'Get-AtlasoHyperVSmokeWindowsFileId',
        'Get-AtlasoHyperVSmokeDescendantIdentity',
        '$ownedDescendantIds.ContainsKey($_)',
        'root identity changed before filesystem deletion',
        'descendant identity changed before filesystem deletion',
        'Atlaso.VirtualizationSmokeIdentity.psm1',
        'Resolve-AtlasoHyperVSmokeNetworkIdentity',
        'Wait-AtlasoHyperVSmokeNetworkIdentity',
        "'--phase' 'post-reboot'",
        'its files were preserved'
    )) {
    if (-not $hyperVSmoke.Contains($required)) {
        throw "The Hyper-V smoke cleanup is missing fail-closed marker: $required"
    }
}
if ($importer.Contains('Remove-VM -VM $vm -Force -ErrorAction Continue') -or
    $hyperVSmoke.Contains('Remove-VM -Name $Name -Force -ErrorAction Continue')) {
    throw 'A Hyper-V cleanup still ignores VM removal failure.'
}
if ($importer.Contains('Get-VM -Name $Name')) {
    throw 'The Hyper-V importer reacquires its invocation-owned VM by name.'
}
if (($hyperVSmoke.Split('Get-VM -ErrorAction Stop | Where-Object Name -eq $Name').Count - 1) -ne 1) {
    throw 'Hyper-V smoke cleanup still claims a post-failure VM by name instead of a captured ID.'
}
if ($hyperVSmoke.Contains('-Start | Out-Null') -or
    $hyperVSmoke.Contains('$createdVmMatches = @(Get-VM -Name $Name')) {
    throw 'Hyper-V smoke discards the importer-owned VM identity and reacquires it by name.'
}
if ($hyperVSmoke.Contains('ForEach-Object IPAddresses')) {
    throw 'Hyper-V smoke still flattens addresses across the Management and Services adapters.'
}
foreach ($required in @(
        'Atlaso.VirtualizationSmokeIdentity.psm1',
        'Get-AtlasoVmwareSmokeVmxNetworkIdentity',
        'Resolve-AtlasoVmwareSmokeAddressIdentity',
        'Wait-AtlasoVmwareSmokeNetworkIdentity',
        'Get-AtlasoVmwareDhcpLeaseAddress',
        '& $ping -4 -S',
        'Get-NetNeighbor -AddressFamily IPv4',
        "-Phase 'post-reboot'"
    )) {
    if (-not $vmwareSmoke.Contains($required)) {
        throw "VMware smoke is missing a provider-bound management identity marker: $required"
    }
}
if ($vmwareSmoke.Contains('getGuestIPAddress')) {
    throw 'VMware smoke still trusts the unqualified VMware Tools guest address result.'
}

# Exercise production probe, SSH admission, and cleanup boundaries under StrictMode.
$smokeAst = [System.Management.Automation.Language.Parser]::ParseInput($vmwareSmoke, [ref]$null, [ref]$null)
$probeLoop = $smokeAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.ForEachStatementAst] -and
        $node.Variable.VariablePath.UserPath -eq 'leaseAddress'
    }, $true)
if ($null -eq $probeLoop) { throw 'Missing interface-scoped neighbor probe loop.' }
& {
    $nativePython = (Get-Command python -ErrorAction Stop).Source
    $leaseAddresses = @('192.0.2.20', '192.0.2.21')
    $sourceAddresses = @('192.0.2.1')
    $probes = [System.Collections.Generic.List[string]]::new()
    $ping = {
        if (($args[0..7] -join ' ') -ne '-4 -S 192.0.2.1 -n 1 -w 1000 192.0.2.20' -and
            ($args[0..7] -join ' ') -ne '-4 -S 192.0.2.1 -n 1 -w 1000 192.0.2.21') {
            throw 'Neighbor probe lost its fixed host interface or bounded target.'
        }
        $probes.Add([string]$args[7])
        & $nativePython -c "raise SystemExit($nativeExitCode)"
    }
    foreach ($nativePreference in @($true, $false)) {
        foreach ($nativeExitCode in @(0, 1)) {
            $PSNativeCommandUseErrorActionPreference = $nativePreference
            $probes.Clear()
            . ([scriptblock]::Create($probeLoop.Extent.Text))
            if (($probes -join ',') -ne ($leaseAddresses -join ',') -or
                $PSNativeCommandUseErrorActionPreference -ne $nativePreference) {
                throw 'An unanswered probe aborted discovery or changed the caller native-error preference.'
            }
        }
    }
}
$phaseFunction = $smokeAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Invoke-AtlasoVmwareSmokeGuestPhase'
    }, $true)
if ($null -eq $phaseFunction) { throw 'Missing provider-owned SSH retry boundary.' }
& {
    . ([scriptblock]::Create($phaseFunction.Extent.Text.Replace(
                'Start-Sleep -Seconds ([Math]::Min(5, $remaining))', '')))
    $vmRoot = 'fixture-root'
    $vmxPath = 'fixture.vmx'
    $Name = 'Atlaso-PR-765-fixture'
    $vmRootId = 'root-id'
    $ManagementVmnet = 'VMnet8'
    $ServiceVmnet = 'VMnet1'
    $expectedHostKey = 'fixture-public-key'
    $secret = 'fixture-envelope'
    $repoRoot = $RepositoryRoot
    $events = [System.Collections.Generic.List[string]]::new()
    <#
    .SYNOPSIS
    Return the known root identity without filesystem access.
    #>
    function Get-AtlasoWindowsFileId { return 'root-id' }
    <#
    .SYNOPSIS
    Record both-NIC identity admission before accepting a replaced VMX.
    #>
    function Get-AtlasoVmwareSmokeVmxNetworkIdentity { $events.Add('nics') }
    <#
    .SYNOPSIS
    Record filesystem admission without accessing any VM.
    #>
    function Assert-AtlasoVmwareVmIdentity { $events.Add('filesystem') }
    <#
    .SYNOPSIS
    Reject simulated address drift after one transport failure.
    #>
    function Wait-AtlasoVmwareSmokeNetworkIdentity {
        $events.Add('network')
        if ($events.Contains('ssh')) { throw 'fixture-address-changed' }
    }
    $nativePython = (Get-Command python -ErrorAction Stop).Source
    $python = {
        $events.Add('ssh')
        & $nativePython -c "raise SystemExit($nativeExitCode)"
    }
    $identity = [pscustomobject]@{
        ManagementMac = '00:0c:29:11:22:33'; HostInterfaceIndex = 8; Address = '192.0.2.20'
    }
    foreach ($nativePreference in @($true, $false)) {
        foreach ($nativeExitCode in @(75, 2)) {
            $PSNativeCommandUseErrorActionPreference = $nativePreference
            $events.Clear()
            $failure = ''
            try { Invoke-AtlasoVmwareSmokeGuestPhase -Phase initial -Identity $identity | Out-Null }
            catch { $failure = $_.Exception.Message }
            if ($PSNativeCommandUseErrorActionPreference -ne $nativePreference) {
                throw 'Smoke validation changed the caller native-error preference.'
            }
            if ($nativeExitCode -eq 75) {
                if ($failure -ne 'fixture-address-changed' -or
                    ($events -join ',') -ne 'nics,filesystem,network,ssh,nics,filesystem,network') {
                    throw 'Address drift did not stop the next authenticated attempt at provider admission.'
                }
            }
            elseif ($failure -notmatch 'authenticated guest validation failed' -or
                ($events -join ',') -ne 'nics,filesystem,network,ssh') {
                throw 'Terminal native child failure was retried or accepted.'
            }
        }
    }
}
$identityInitializer = $smokeAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
        $node.Left.Extent.Text -eq '$providerIdentity' -and $node.Right.Extent.Text -eq '$null'
    }, $true)
if ($null -eq $identityInitializer) {
    throw 'VMware smoke must initialize provider identity before startup can fail.'
}
$cleanupGuard = $smokeAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.IfStatementAst] -and
        $node.Clauses[0].Item1.Extent.Text.Contains('$vmStarted -and') -and
        $node.Extent.Text.Contains('-ExpectedIdentity $providerIdentity')
    }, $true)
if ($null -eq $cleanupGuard) {
    throw 'Could not identify VMware smoke cleanup network revalidation.'
}
& {
    . ([scriptblock]::Create($identityInitializer.Extent.Text))
    $vmStarted = $true
    $vmxId = 'last-verified-vmx-id'
    . ([scriptblock]::Create($cleanupGuard.Extent.Text))
    if ($vmxId -ne 'last-verified-vmx-id') {
        throw 'Failed network capture replaced the verified cleanup VMX identity.'
    }
}

$shutdownTreeGuard = $smokeAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.ForEachStatementAst] -and
        $node.Extent.Text.Contains('$postStopDescendants.Keys')
    }, $true)
if ($null -eq $shutdownTreeGuard) {
    throw 'VMware smoke must bind post-stop descendants to the pre-stop tree.'
}
foreach ($mutation in @('valid', 'added', 'replaced')) {
    $preStopDescendants = @{ 'test.vmx' = 'old-vmx'; 'disk.vmdk' = 'owned-disk' }
    $postStopDescendants = @{ 'test.vmx' = 'new-vmx'; 'disk.vmdk' = 'owned-disk' }
    $vmxRelativePath = 'test.vmx'
    if ($mutation -eq 'added') { $postStopDescendants['unowned.txt'] = 'unowned-file' }
    if ($mutation -eq 'replaced') { $postStopDescendants['disk.vmdk'] = 'replacement-disk' }
    $rejected = $false
    try { . ([scriptblock]::Create($shutdownTreeGuard.Extent.Text)) }
    catch { $rejected = $true }
    if ($rejected -ne ($mutation -ne 'valid')) {
        throw "Post-stop tree guard admitted the wrong ownership state: $mutation"
    }
}
$shutdownContentGuard = $smokeAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.IfStatementAst] -and
        $node.Clauses[0].Item1.Extent.Text -eq '$preStopVmxContent -cne $postStopVmxContent'
    }, $true)
if ($null -eq $shutdownContentGuard) {
    throw 'VMware smoke must verify replacement VMX content before accepting its file ID.'
}
$preStopVmxContent = 'scsi0:0.fileName = "owned.vmdk"'
$postStopVmxContent = 'scsi0:0.fileName = "unowned.vmdk"'
$contentRejected = $false
try { . ([scriptblock]::Create($shutdownContentGuard.Extent.Text)) }
catch { $contentRejected = $true }
if (-not $contentRejected) { throw 'Post-stop content guard admitted replaced disk bindings.' }

& (Join-Path $PSScriptRoot 'Test-AtlasoHyperVPackaging.ps1') -RepositoryRoot $RepositoryRoot

Write-Host 'Hyper-V virtualization artifact contract test passed.'
