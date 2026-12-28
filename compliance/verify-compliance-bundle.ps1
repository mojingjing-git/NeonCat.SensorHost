#Requires -Version 7.0
[CmdletBinding()]
param(
    [string]$RepoRoot = (Split-Path -Parent $PSScriptRoot),
    [string]$BuildOutputDir = '',
    [string]$OutputSbomPath = '',
    [string]$StagedPackageRoot = '',
    [string]$ComponentVersion = '0.6.1'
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
        (Join-Path $OutputDir "runtimes\win-x64\native\$FileName"),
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
    'licenses\MIT-PresentMon.txt',
    'licenses\Zlib.txt',
    'licenses\DotNet-10-THIRD-PARTY-NOTICES.txt'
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

if (-not [string]::IsNullOrWhiteSpace($StagedPackageRoot)) {
    $repoLicensesDir = Join-Path $RepoRoot 'licenses'
    $stagedLicensesDir = Join-Path $StagedPackageRoot 'licenses'
    if (Test-Path -LiteralPath $repoLicensesDir) {
        foreach ($repoLic in (Get-ChildItem -LiteralPath $repoLicensesDir -File)) {
            $stagedLicPath = Join-Path $stagedLicensesDir $repoLic.Name
            if (-not (Test-Path -LiteralPath $stagedLicPath)) {
                $failures.Add("Missing license file in staged package: licenses\$($repoLic.Name)")
                continue
            }
            $repoSha = Get-FileSha256Lower -Path $repoLic.FullName
            $stagedSha = Get-FileSha256Lower -Path $stagedLicPath
            if ($repoSha -ne $stagedSha) {
                $failures.Add("Staged license SHA-256 mismatch for licenses\$($repoLic.Name): repo=$repoSha, staged=$stagedSha")
            }
        }
    }
}

# 1b. Verify license text completeness and characteristic clauses (reject truncated license stubs)
$licenseChecks = @(
    @{
        RelPath = 'licenses\MPL-2.0.txt'
        MinBytes = 15000
        Patterns = @(
            '5\.1\.',
            '5\.2\.',
            '6\.\s+Disclaimer of Warranty',
            '7\.\s+Limitation of Liability',
            '8\.\s+Litigation',
            '9\.\s+Miscellaneous',
            '10\.\s+Versions of the License',
            'Exhibit A',
            'Exhibit B',
            'Incompatible With Secondary Licenses'
        )
    },
    @{
        RelPath = 'licenses\Apache-2.0.txt'
        MinBytes = 10000
        Patterns = @(
            '4\.\s+Redistribution',
            '\(d\)',
            '7\.\s+Disclaimer of Warranty',
            '8\.\s+Limitation of Liability',
            '9\.\s+Accepting Warranty or Additional Liability',
            'APPENDIX:\s+How to apply the Apache License'
        )
    },
    @{
        RelPath = 'licenses\Zlib.txt'
        MinBytes = 700
        Patterns = @('Jean-loup Gailly', 'Mark Adler', 'zlib')
    },
    @{
        RelPath = 'licenses\DotNet-10-THIRD-PARTY-NOTICES.txt'
        MinBytes = 50000
        Patterns = @('brotli', 'msquic', 'zlib-ng')
    },
    @{
        RelPath = 'licenses\BSD-3-Clause.txt'
        MinBytes = 1200
        Patterns = @('Martin Mares', 'Albert Pool', 'Stephen J\. Gowdy')
    }
)
foreach ($lc in $licenseChecks) {
    $lcPath = Join-Path $RepoRoot $lc.RelPath
    if (-not (Test-Path -LiteralPath $lcPath)) {
        continue
    }
    $item = Get-Item -LiteralPath $lcPath
    if ($item.Length -lt $lc.MinBytes) {
        $failures.Add("License file appears truncated ($($item.Length) B < $($lc.MinBytes) B): $($lc.RelPath)")
    }
    $lcText = Get-Content -LiteralPath $lcPath -Raw -Encoding UTF8
    foreach ($pat in $lc.Patterns) {
        if ($lcText -notmatch $pat) {
            $failures.Add("License file '$($lc.RelPath)' missing expected clause matching '$pat'")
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
if ($noticesContent -notmatch [regex]::Escape('licenses/DotNet-10-THIRD-PARTY-NOTICES.txt') -or
    $noticesContent -notmatch 'Brotli' -or
    $noticesContent -notmatch 'msquic\.dll' -or
    $noticesContent -notmatch 'zlib-ng') {
    $failures.Add('THIRD-PARTY-NOTICES.md missing DotNet-10-THIRD-PARTY-NOTICES.txt / Brotli / msquic.dll / zlib-ng attribution.')
}

# 3a-2. Reject Microsoft.DiaSymReader.Native.amd64.dll on disk and in .deps.json
$diaScanRoots = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$null = $diaScanRoots.Add($BuildOutputDir)
if (-not [string]::IsNullOrWhiteSpace($StagedPackageRoot)) {
    $null = $diaScanRoots.Add((Resolve-Path $StagedPackageRoot).Path)
}
foreach ($diaRoot in $diaScanRoots) {
    $diaDiskHits = Get-ChildItem -Path $diaRoot -Filter 'Microsoft.DiaSymReader.Native.amd64.dll' -Recurse -File -ErrorAction SilentlyContinue
    foreach ($hit in $diaDiskHits) {
        $failures.Add("Forbidden stripped binary Microsoft.DiaSymReader.Native.amd64.dll found on disk: $($hit.FullName)")
    }
    $depsFiles = Get-ChildItem -Path $diaRoot -Filter '*.deps.json' -Recurse -File -ErrorAction SilentlyContinue
    foreach ($df in $depsFiles) {
        $dfText = Get-Content -LiteralPath $df.FullName -Raw -Encoding UTF8
        if ($dfText -match [regex]::Escape('Microsoft.DiaSymReader.Native.amd64.dll')) {
            $failures.Add("Forbidden stripped binary Microsoft.DiaSymReader.Native.amd64.dll referenced in $($df.FullName)")
        }
    }
}

# 3b. Verify Mono.Posix.NETStandard native helper DLLs (libMonoPosixHelper.dll / MonoPosixHelper.dll)
$verifiedNativeHelpers = [System.Collections.Generic.List[object]]::new()
$monoPosixNode = $ledger.nugetDependencies | Where-Object { $_.id -eq 'Mono.Posix.NETStandard' -and $_.activeOnWinX64Net10 -eq $true } | Select-Object -First 1
$nativeHelperTargets = @(
    @{ FileName = 'libMonoPosixHelper.dll'; LedgerRelPath = 'runtimes/win-x64/native/libMonoPosixHelper.dll' },
    @{ FileName = 'MonoPosixHelper.dll'; LedgerRelPath = 'runtimes/win-x64/native/MonoPosixHelper.dll' }
)
foreach ($nh in $nativeHelperTargets) {
    $asset = $null
    if ($null -ne $monoPosixNode) {
        $asset = $monoPosixNode.nativeRuntimeAssets | Where-Object { $_.relativePath -eq $nh.LedgerRelPath } | Select-Object -First 1
    }
    if ($null -eq $asset) {
        $failures.Add("Ledger entry missing for native helper asset: $($nh.LedgerRelPath)")
        continue
    }

    $nhPath = Resolve-RuntimeDllPath -OutputDir $BuildOutputDir -FileName $nh.FileName
    if ($null -eq $nhPath) {
        $failures.Add("Built native helper DLL missing in '$BuildOutputDir': $($nh.FileName)")
        continue
    }

    $actualHash = Get-FileSha256Lower -Path $nhPath
    $actualSize = (Get-Item -LiteralPath $nhPath).Length
    $expectedHash = $asset.sha256.ToLowerInvariant()
    $expectedSize = [long]$asset.sizeBytes
    $matched = ($actualHash -eq $expectedHash -and $actualSize -eq $expectedSize)
    if (-not $matched) {
        $failures.Add("Native helper DLL integrity mismatch for $($nh.FileName): expected sha256=$expectedHash size=$expectedSize, actual sha256=$actualHash size=$actualSize")
    }
    if ($noticesContent -notmatch [regex]::Escape($nh.FileName) -or
        $noticesContent -notmatch [regex]::Escape($expectedHash)) {
        $failures.Add("THIRD-PARTY-NOTICES.md missing native helper name or SHA-256 for $($nh.FileName)")
    }

    $verifiedNativeHelpers.Add([ordered]@{
        id            = 'Mono.Posix.NETStandard'
        fileName      = $nh.FileName
        sizeBytes     = $actualSize
        sha256        = $actualHash
        matchedLedger = $matched
    })
}

# 3c. Release-mode deps.json & disk DLL audit (verify zero unregistered third-party DLLs)
$isReleaseMode = (-not [string]::IsNullOrWhiteSpace($StagedPackageRoot)) -and
    -not (Test-Path -LiteralPath (Join-Path $BuildOutputDir 'testhost.dll')) -and
    -not (Test-Path -LiteralPath (Join-Path $BuildOutputDir 'xunit.core.dll'))

if ($isReleaseMode) {
    $depsJsonPath = Join-Path $BuildOutputDir 'NeonCat.SensorHost.deps.json'
    if (-not (Test-Path -LiteralPath $depsJsonPath)) {
        $failures.Add("Release mode requires NeonCat.SensorHost.deps.json in '$BuildOutputDir'.")
    } else {
        $deps = Get-Content -LiteralPath $depsJsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $runtimePackDlls = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $nonRuntimePackDlls = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

        foreach ($targetProp in $deps.targets.PSObject.Properties) {
            foreach ($pkgProp in $targetProp.Value.PSObject.Properties) {
                $isRuntimePack = $pkgProp.Name -like 'runtimepack.Microsoft.NETCore.App.Runtime.win-x64/*'
                foreach ($sec in @('runtime', 'native')) {
                    $secProp = $pkgProp.Value.PSObject.Properties[$sec]
                    if ($null -eq $secProp -or $null -eq $secProp.Value) {
                        continue
                    }
                    foreach ($assetName in $secProp.Value.PSObject.Properties.Name) {
                        if (-not $assetName.EndsWith('.dll', [System.StringComparison]::OrdinalIgnoreCase)) {
                            continue
                        }
                        $baseName = [System.IO.Path]::GetFileName($assetName)
                        if ($isRuntimePack) {
                            $null = $runtimePackDlls.Add($baseName)
                        } else {
                            $null = $nonRuntimePackDlls.Add($baseName)
                        }
                    }
                }
            }
        }

        if ($runtimePackDlls.Count -eq 0) {
            $failures.Add("Failed to locate runtimepack.Microsoft.NETCore.App.Runtime.win-x64/* entries in '$depsJsonPath'.")
        }

        $registeredDlls = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($fn in @('NeonCat.SensorHost.dll', 'NeonCat.Contracts.dll', 'NeonCat.Protocol.dll')) {
            $null = $registeredDlls.Add($fn)
        }
        foreach ($c in $dllChecks) {
            $null = $registeredDlls.Add($c.FileName)
        }
        foreach ($nh in $nativeHelperTargets) {
            $null = $registeredDlls.Add($nh.FileName)
        }

        foreach ($depDll in $nonRuntimePackDlls) {
            if (-not $registeredDlls.Contains($depDll) -and -not $runtimePackDlls.Contains($depDll)) {
                $failures.Add("Unregistered third-party DLL in NeonCat.SensorHost.deps.json: $depDll")
            }
        }

        $diskDlls = Get-ChildItem -Path $BuildOutputDir -Filter '*.dll' -Recurse -File -ErrorAction SilentlyContinue
        foreach ($diskDll in $diskDlls) {
            if (-not $registeredDlls.Contains($diskDll.Name) -and -not $runtimePackDlls.Contains($diskDll.Name)) {
                $failures.Add("Unregistered third-party DLL on disk in release output: $($diskDll.Name)")
            }
        }
    }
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
    buildOutputDirectory = if ($isReleaseMode) { 'SensorHost' } else { [System.IO.Path]::GetRelativePath($RepoRoot, $BuildOutputDir) }
    verificationPassed   = ($failures.Count -eq 0)
    summary              = [ordered]@{
        verifiedRuntimeDllsCount       = $verifiedDlls.Count
        verifiedNativeHelpersCount     = $verifiedNativeHelpers.Count
        verifiedPawnIoModulesCount     = $verifiedPawnModules.Count
        verifiedEmbeddedDatasetsCount  = $verifiedDataResources.Count
        bundledKernelDriversCount      = 0
        failureCount                   = $failures.Count
    }
    runtimeDependencies      = $verifiedDlls
    nativeRuntimeHelpers     = $verifiedNativeHelpers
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
