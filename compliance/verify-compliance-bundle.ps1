#Requires -Version 7.0
[CmdletBinding()]
param(
    [string]$RepoRoot = (Split-Path -Parent $PSScriptRoot),
    [string]$BuildOutputDir = '',
    [string]$OutputSbomPath = '',
    [string]$StagedPackageRoot = '',
    [string]$ComponentVersion = '0.6.0'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.Reflection.Metadata

function Get-FileSha256Lower {
    param([Parameter(Mandatory)][string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = [System.IO.File]::OpenRead($Path)
        try {
            return ([System.BitConverter]::ToString($sha.ComputeHash($fs))).Replace('-', '').ToLowerInvariant()
        } finally {
            $fs.Dispose()
        }
    } finally {
        $sha.Dispose()
    }
}

function Get-EmbeddedResourceHashes {
    param([Parameter(Mandatory)][string]$AssemblyPath)

    $results = @{}
    $fs = [System.IO.File]::OpenRead($AssemblyPath)
    $pe = [System.Reflection.PortableExecutable.PEReader]::new($fs)
    try {
        $mr = [System.Reflection.Metadata.PEReaderExtensions]::GetMetadataReader($pe)
        $resDir = $pe.PEHeaders.CorHeader.ResourcesDirectory
        if ($resDir.Size -le 0) {
            return $results
        }

        $sectionData = $pe.GetSectionData($resDir.RelativeVirtualAddress)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            foreach ($rh in $mr.ManifestResources) {
                $res = $mr.GetManifestResource($rh)
                if (-not $res.Implementation.IsNil) {
                    continue
                }
                $name = $mr.GetString($res.Name)
                $reader = $sectionData.GetReader([int]$res.Offset, $sectionData.Length - [int]$res.Offset)
                $len = $reader.ReadInt32()
                $bytes = $reader.ReadBytes($len)
                $hash = ([System.BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant()
                $results[$name] = [pscustomobject]@{
                    Name      = $name
                    SizeBytes = $len
                    Sha256    = $hash
                }
            }
        } finally {
            $sha.Dispose()
        }
    } finally {
        $pe.Dispose()
        $fs.Dispose()
    }

    return $results
}

function Resolve-RuntimeDllPath {
    param(
        [Parameter(Mandatory)][string]$OutputDir,
        [Parameter(Mandatory)][string]$FileName
    )
    $candidates = @(
        (Join-Path $OutputDir "runtimes\win-x64\lib\net10.0\$FileName"),
        (Join-Path $OutputDir "runtimes\win-x64\lib\netstandard2.0\$FileName"),
        (Join-Path $OutputDir "runtimes\win\lib\net10.0\$FileName"),
        (Join-Path $OutputDir $FileName)
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) {
            return $candidate
        }
    }
    return $null
}

$RepoRoot = (Resolve-Path $RepoRoot).Path
$ledgerPath = Join-Path $RepoRoot 'compliance\third-party-ledger.json'
if (-not (Test-Path -LiteralPath $ledgerPath)) {
    throw "Missing compliance ledger: $ledgerPath"
}

$ledger = Get-Content -LiteralPath $ledgerPath -Raw -Encoding UTF8 | ConvertFrom-Json

if ([string]::IsNullOrWhiteSpace($BuildOutputDir)) {
    $releaseOut = Join-Path $RepoRoot 'src\NeonCat.SensorHost\bin\Release\net10.0-windows'
    $debugOut = Join-Path $RepoRoot 'src\NeonCat.SensorHost\bin\Debug\net10.0-windows'
    if ($null -ne (Resolve-RuntimeDllPath -OutputDir $releaseOut -FileName 'LibreHardwareMonitorLib.dll')) {
        $BuildOutputDir = $releaseOut
    } elseif ($null -ne (Resolve-RuntimeDllPath -OutputDir $debugOut -FileName 'LibreHardwareMonitorLib.dll')) {
        $BuildOutputDir = $debugOut
    } else {
        throw "Built LibreHardwareMonitorLib.dll not found in '$releaseOut' or '$debugOut'. Run dotnet build first."
    }
}
$BuildOutputDir = (Resolve-Path $BuildOutputDir).Path

if ([string]::IsNullOrWhiteSpace($OutputSbomPath)) {
    $OutputSbomPath = Join-Path $RepoRoot 'compliance\sbom.generated.json'
}

$failures = [System.Collections.Generic.List[string]]::new()

# 1. Verify mandatory legal and documentation files exist
$requiredFiles = @(
    'LICENSE',
    'THIRD-PARTY-NOTICES.md',
    'README.md',
    'licenses\MPL-2.0.txt',
    'licenses\LGPL-2.1.txt',
    'licenses\Apache-2.0.txt',
    'licenses\BSD-3-Clause.txt',
    'licenses\MIT.txt',
    'licenses\MIT-PresentMon.txt'
)
foreach ($rel in $requiredFiles) {
    $full = Join-Path $RepoRoot $rel
    if (-not (Test-Path -LiteralPath $full)) {
        $failures.Add("Missing required compliance file in repo: $rel")
    }
    if (-not [string]::IsNullOrWhiteSpace($StagedPackageRoot)) {
        $stagedFull = Join-Path $StagedPackageRoot $rel
        if (-not (Test-Path -LiteralPath $stagedFull)) {
            $failures.Add("Missing required compliance file in staged package: $rel")
        }
    }
}

$noticesContent = if (Test-Path -LiteralPath (Join-Path $RepoRoot 'THIRD-PARTY-NOTICES.md')) {
    Get-Content -LiteralPath (Join-Path $RepoRoot 'THIRD-PARTY-NOTICES.md') -Raw -Encoding UTF8
} else {
    ''
}

# 2. Verify zero forbidden binaries (PawnIO_setup.exe, *.sys, steam_api*.dll, System.Windows.Forms)
$scanRoots = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$null = $scanRoots.Add($RepoRoot)
$null = $scanRoots.Add($BuildOutputDir)
if (-not [string]::IsNullOrWhiteSpace($StagedPackageRoot)) {
    $resolvedStaged = (Resolve-Path $StagedPackageRoot).Path
    $null = $scanRoots.Add($resolvedStaged)
}

$seenForbidden = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($scanRoot in $scanRoots) {
    $forbiddenBinaries = Get-ChildItem -Path $scanRoot -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -ieq 'PawnIO_setup.exe' -or
        $_.Extension -ieq '.sys' -or
        $_.Name -like 'steam_api*' -or
        $_.Name -like 'Steamworks*' -or
        $_.Name -ieq 'System.Windows.Forms.dll'
    }
    foreach ($fb in $forbiddenBinaries) {
        if ($seenForbidden.Add($fb.FullName)) {
            $failures.Add("Forbidden binary detected inside repository/build output: $($fb.FullName)")
        }
    }
}

# Verify zero WinForms or Steamworks package/assembly references in production csproj files
$csprojFiles = Get-ChildItem -Path (Join-Path $RepoRoot 'src') -Filter '*.csproj' -Recurse -ErrorAction SilentlyContinue
foreach ($proj in $csprojFiles) {
    $projText = Get-Content -LiteralPath $proj.FullName -Raw -Encoding UTF8
    if ($projText -match 'UseWindowsForms|System\.Windows\.Forms|Steamworks|Facepunch\.Steamworks') {
        $failures.Add("Forbidden reference detected in $($proj.FullName)")
    }
}

# 3. Verify built third-party runtime DLLs match compliance ledger hashes & THIRD-PARTY-NOTICES.md
$verifiedDlls = [System.Collections.Generic.List[object]]::new()
$dllChecks = @(
    @{ Id = 'LibreHardwareMonitorLib'; FileName = 'LibreHardwareMonitorLib.dll' },
    @{ Id = 'DiskInfoToolkit'; FileName = 'DiskInfoToolkit.dll' },
    @{ Id = 'RAMSPDToolkit-NDD'; FileName = 'RAMSPDToolkit-NDD.dll' },
    @{ Id = 'BlackSharp.Core'; FileName = 'BlackSharp.Core.dll' },
    @{ Id = 'HidSharp'; FileName = 'HidSharp.dll' },
    @{ Id = 'Mono.Posix.NETStandard'; FileName = 'Mono.Posix.NETStandard.dll' },
    @{ Id = 'System.IO.Ports'; FileName = 'System.IO.Ports.dll' },
    @{ Id = 'System.Management'; FileName = 'System.Management.dll' },
    @{ Id = 'System.CodeDom'; FileName = 'System.CodeDom.dll' }
)

foreach ($check in $dllChecks) {
    $node = $ledger.nugetDependencies | Where-Object { $_.id -eq $check.Id -and $_.activeOnWinX64Net10 -eq $true } | Select-Object -First 1
    if ($null -eq $node) {
        $failures.Add("Ledger entry missing for active package: $($check.Id)")
        continue
    }

    $dllPath = Resolve-RuntimeDllPath -OutputDir $BuildOutputDir -FileName $check.FileName
    if ($null -eq $dllPath) {
        $failures.Add("Built runtime DLL missing in '$BuildOutputDir': $($check.FileName)")
        continue
    }

    $actualHash = Get-FileSha256Lower -Path $dllPath
    $actualSize = (Get-Item -LiteralPath $dllPath).Length
    $expectedHash = $node.primaryRuntimeDll.sha256.ToLowerInvariant()
    $expectedSize = [long]$node.primaryRuntimeDll.sizeBytes

    if ($actualHash -ne $expectedHash -or $actualSize -ne $expectedSize) {
        $failures.Add("DLL integrity mismatch for $($check.FileName): expected sha256=$expectedHash size=$expectedSize, actual sha256=$actualHash size=$actualSize")
    }

    if ($noticesContent -notmatch [regex]::Escape($node.id) -or
        $noticesContent -notmatch [regex]::Escape($node.version) -or
        $noticesContent -notmatch [regex]::Escape($node.licenseSpdx)) {
        $failures.Add("THIRD-PARTY-NOTICES.md missing id/version/license for $($node.id)@$($node.version) ($($node.licenseSpdx))")
    }

    $verifiedDlls.Add([ordered]@{
        id                   = $node.id
        version              = $node.version
        licenseSpdx          = $node.licenseSpdx
        fileName             = $check.FileName
        sizeBytes            = $actualSize
        sha256               = $actualHash
        upstreamRepository   = $node.upstreamRepositoryUrl
        upstreamCommit       = $node.upstreamCommit
        matchedLedger        = ($actualHash -eq $expectedHash -and $actualSize -eq $expectedSize)
    })
}

# Verify all active NuGet dependencies + PresentMon are referenced in THIRD-PARTY-NOTICES.md
foreach ($dep in ($ledger.nugetDependencies | Where-Object { $_.activeOnWinX64Net10 -eq $true })) {
    if ($noticesContent -notmatch [regex]::Escape($dep.id)) {
        $failures.Add("THIRD-PARTY-NOTICES.md missing active NuGet dependency: $($dep.id)")
    }
}
if ($noticesContent -notmatch 'PresentMon' -or $noticesContent -notmatch '1\.9\.2') {
    $failures.Add('THIRD-PARTY-NOTICES.md missing PresentMon 1.9.2 MIT attribution.')
}

# 4. Extract and verify all 12 embedded PawnIO.Modules SHA-256 hashes from built LibreHardwareMonitorLib.dll
$lhmDllPath = Resolve-RuntimeDllPath -OutputDir $BuildOutputDir -FileName 'LibreHardwareMonitorLib.dll'
$verifiedPawnModules = [System.Collections.Generic.List[object]]::new()
if ($null -ne $lhmDllPath) {
    $lhmResources = Get-EmbeddedResourceHashes -AssemblyPath $lhmDllPath
    $actualPawnKeys = @($lhmResources.Keys | Where-Object { $_ -like 'LibreHardwareMonitor.Resources.PawnIo.*.bin' } | Sort-Object)
    if ($actualPawnKeys.Count -ne $ledger.embeddedPawnIoModules.Count) {
        $failures.Add("Embedded PawnIO module count mismatch: ledger=$($ledger.embeddedPawnIoModules.Count), built DLL=$($actualPawnKeys.Count)")
    }

    foreach ($mod in $ledger.embeddedPawnIoModules) {
        $resName = $mod.resourceName
        if (-not $lhmResources.ContainsKey($resName)) {
            $failures.Add("Missing embedded PawnIO module resource in built LibreHardwareMonitorLib.dll: $resName")
            continue
        }

        $actual = $lhmResources[$resName]
        $expectedHash = $mod.sha256.ToLowerInvariant()
        $expectedSize = [long]$mod.sizeBytes
        $hashMatch = ($actual.Sha256 -eq $expectedHash -and $actual.SizeBytes -eq $expectedSize)

        if (-not $hashMatch) {
            $failures.Add("PawnIO module hash mismatch for ${resName}: expected=$expectedHash ($expectedSize B), actual=$($actual.Sha256) ($($actual.SizeBytes) B)")
        }

        if ($noticesContent -notmatch [regex]::Escape($resName) -or
            $noticesContent -notmatch [regex]::Escape($expectedHash)) {
            $failures.Add("THIRD-PARTY-NOTICES.md missing PawnIO module name or SHA-256 for $resName")
        }

        $verifiedPawnModules.Add([ordered]@{
            moduleName         = $mod.moduleName
            resourceName       = $resName
            licenseSpdx        = $mod.licenseSpdx
            sizeBytes          = $actual.SizeBytes
            sha256             = $actual.Sha256
            upstreamRepository = $mod.upstreamRepositoryUrl
            matchedLedger      = $hashMatch
        })
    }
}

# 5. Extract and verify embedded pci.ids.gz and usb.ids.gz inside built DiskInfoToolkit.dll
$diskDllPath = Resolve-RuntimeDllPath -OutputDir $BuildOutputDir -FileName 'DiskInfoToolkit.dll'
$verifiedDataResources = [System.Collections.Generic.List[object]]::new()
if ($null -ne $diskDllPath) {
    $diskResources = Get-EmbeddedResourceHashes -AssemblyPath $diskDllPath
    foreach ($dataRes in $ledger.otherEmbeddedDataResources) {
        $resName = $dataRes.resourceName
        if (-not $diskResources.ContainsKey($resName)) {
            $failures.Add("Missing embedded dataset resource in built DiskInfoToolkit.dll: $resName")
            continue
        }

        $actual = $diskResources[$resName]
        $expectedHash = $dataRes.sha256.ToLowerInvariant()
        $expectedSize = [long]$dataRes.sizeBytes
        $match = ($actual.Sha256 -eq $expectedHash -and $actual.SizeBytes -eq $expectedSize)
        if (-not $match) {
            $failures.Add("Embedded dataset hash mismatch for ${resName}: expected=$expectedHash, actual=$($actual.Sha256)")
        }
        if ($noticesContent -notmatch [regex]::Escape($expectedHash)) {
            $failures.Add("THIRD-PARTY-NOTICES.md missing SHA-256 for embedded dataset $resName")
        }

        $verifiedDataResources.Add([ordered]@{
            resourceName       = $resName
            datasetVersion     = $dataRes.datasetVersion
            electedLicenseSpdx = 'BSD-3-Clause'
            upstreamLicense    = $dataRes.licenseSpdx
            sizeBytes          = $actual.SizeBytes
            sha256             = $actual.Sha256
            matchedLedger      = $match
        })
    }
}

# 6. Build machine-readable SBOM JSON
$sbom = [ordered]@{
    bomFormat            = 'NeonCat-Compliance-SBOM'
    specVersion          = '1.0.0'
    generatedAtUtc       = [DateTimeOffset]::UtcNow.ToString('O')
    component            = [ordered]@{
        name       = 'NeonCat.SensorHost'
        version    = $ComponentVersion
        license    = 'MIT'
        repository = 'NeonCat.SensorHost'
    }
    buildOutputDirectory = [System.IO.Path]::GetRelativePath($RepoRoot, $BuildOutputDir)
    verificationPassed   = ($failures.Count -eq 0)
    summary              = [ordered]@{
        verifiedRuntimeDllsCount       = $verifiedDlls.Count
        verifiedPawnIoModulesCount     = $verifiedPawnModules.Count
        verifiedEmbeddedDatasetsCount  = $verifiedDataResources.Count
        bundledKernelDriversCount      = 0
        failureCount                   = $failures.Count
    }
    runtimeDependencies      = $verifiedDlls
    embeddedPawnIoModules    = $verifiedPawnModules
    embeddedHardwareDatasets = $verifiedDataResources
    optionalExternalHelpers  = @(
        [ordered]@{
            name               = 'PresentMon'
            version            = '1.9.2'
            licenseSpdx        = 'MIT'
            upstreamRepository = 'https://github.com/GameTechDev/PresentMon'
            bundledByDefault   = $false
        }
    )
    externalPrerequisites    = @(
        [ordered]@{
            name               = 'PawnIO'
            licenseSpdx        = 'GPL-2.0-or-later'
            officialSite       = 'https://pawnio.eu/'
            upstreamRepository = 'https://github.com/namazso/PawnIO'
            bundled            = $false
        }
    )
    failures                 = $failures
}

$sbomDir = Split-Path -Parent $OutputSbomPath
if (-not [string]::IsNullOrWhiteSpace($sbomDir) -and -not (Test-Path -LiteralPath $sbomDir)) {
    New-Item -ItemType Directory -Path $sbomDir -Force | Out-Null
}
$sbom | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $OutputSbomPath -Encoding UTF8

if ($failures.Count -gt 0) {
    Write-Error "Compliance bundle verification FAILED ($($failures.Count) issue(s)):`n - $($failures -join "`n - ")"
    exit 1
}

Write-Host "[PASS] NeonCat.SensorHost compliance bundle verified."
Write-Host "  Built output audited : $BuildOutputDir"
Write-Host "  Runtime DLLs matched : $($verifiedDlls.Count)/$($dllChecks.Count)"
Write-Host "  PawnIO modules exact : $($verifiedPawnModules.Count)/12 SHA-256 verified against built LibreHardwareMonitorLib.dll"
Write-Host "  Embedded ID datasets : $($verifiedDataResources.Count)/2 SHA-256 verified against built DiskInfoToolkit.dll"
Write-Host "  Forbidden binaries   : 0 (no PawnIO_setup.exe, no .sys driver, no Steamworks, no WinForms)"
Write-Host "  SBOM JSON written    : $OutputSbomPath"
exit 0
