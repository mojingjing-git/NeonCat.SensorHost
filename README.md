# NeonCat.SensorHost

`NeonCat.SensorHost` is an independent, open-source Windows telemetry host implementing the public read-only `NeonCat.OpenSensors.v1` Named Pipe protocol (`NeonCat.Contracts` & `NeonCat.Protocol`).

## Architecture Overview

- **`src/NeonCat.SensorHost`**: Read-only Named Pipe server and telemetry providers (`net10.0-windows`, `x64`):
  - **Hardened Named Pipe Server** (`Server/HardenedSensorPipeServer.cs`):
    - Enforces `FILE_FLAG_FIRST_PIPE_INSTANCE` and `PIPE_REJECT_REMOTE_CLIENTS`.
    - Applies an explicit `SE_DACL_PROTECTED` security descriptor separating the Owner/Service SID (`0x001F01FF`) from the Authorized Client SID (`0x00100083`: `FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE`, excluding `FILE_CREATE_PIPE_INSTANCE`, `WRITE_DAC`, `WRITE_OWNER`, and `GENERIC_WRITE`).
    - Verifies client `SECURITY_IDENTIFICATION` SQOS level, client SID, and client session isolation on connection.
    - Enforces `SensorProtocolValidator` (`NeonCat.Protocol`), `Enum.IsDefined` 8-operation whitelist (`Hello`, `GetCapabilities`, `Subscribe`, `GetDiagnostics`, `Unsubscribe`, `GetCatalogPage`, `RequestRescan`, `ConfigureNetworkExclusion`), 64 KiB frame limit, JSON depth-8 limit, bounded per-connection send queues with outbound write timeouts for stalled clients, session-isolated per-generation network exclusion state, redacted diagnostics, and a 15-second idle zero-poll sleep state machine.
    - Enforces an atomic unified **Authorized Capability Gate** before activating any hardware or ETW provider, invalidates in-flight samples on policy downgrade, and refreshes cached driver posture on `GetCapabilities` so newly installed drivers become available without restarting the host.
  - **PawnIO Detector** (`Providers/PawnIoDetector.cs`): Read-only inspection of `HKLM\SYSTEM\CurrentControlSet\Services\PawnIO`, driver version/status, HVCI (Memory Integrity) posture, and official installation guidance (`winget install --id namazso.PawnIO -e` or `https://pawnio.eu/`), backed by a 10-second monotonic TTL cache and process-lifetime `winget` availability caching. Never bundles `PawnIO_setup.exe` or `.sys` drivers and never modifies OS security settings.
  - **LibreHardwareMonitor Provider** (`Providers/LhmSensorProvider*.cs`, `Providers/LhmSensorClassifier.cs`, `Providers/LhmHardwareReader.cs` & `Providers/GpuPowerStateProbe.cs`): Separates metric resolution/classification (`LhmSensorClassifier`) from hardware polling (`LhmHardwareReader`) over `LibreHardwareMonitorLib 0.9.6` to expose CPU package temperature, CPU package power, motherboard temperatures, case/AIO fans, liquid cooling sensors, and GPU hotspot temperature as `NeonCat.Contracts.MetricSample` values with monotonic timestamps, per-poll `(HardwareType, SensorType)` bucketed lookup, and normalized discrete GPU sleep-guard checks (`GpuPowerStateProbe.NormalizePowerState` / `ShouldSkipDiscreteGpuUpdate`). Invalidates and bumps catalog version on driver state transitions, closes hardware handles cleanly after idle-sleep catalog lookups, and reports explicit `Unavailable` when PawnIO or a sensor is absent instead of fabricating `0`.
  - **Shared ETW Telemetry & FPS Providers** (`Providers/EtwSessionHelpers.cs`, `Providers/HostIpExclusionRuleSet.cs`, `Providers/WindowsHostLocalAddressResolver.cs`, `Providers/NativeNetEtwContracts.cs`, `Providers/NativeEtwNetworkProvider*.cs`, `Providers/NativeEtwFpsProvider.cs`): Completely decoupled from PawnIO and gated independently by `EtwFpsAuthorized` / network authorization. Shares unified session lifecycle, orphan cleanup, and `EventsLost` accounting helpers (`EtwSessionHelpers`), uses unique per-host ETW session names, filters to interactive user processes only, performs zero game injection, leaks zero process paths or command lines, and supports instant one-click disable for anti-cheat compatibility.
  - **Bounded Runtime Self-Test** (`SelfTest/SensorHostSelfTestRunner.cs`): `--self-test [--json] [--report <path>]` exercises an ephemeral `NeonCat.OpenSensors.v1` Named Pipe round-trip (`Hello`, `GetCapabilities`, `Subscribe`, token-reusing `ConfigureNetworkExclusion`, `GetDiagnostics`, `Unsubscribe`) and direct pre-fallback initialization probes for `LhmHardwareReader`, WMI (`System.Management`), `DiskInfoToolkit`, `HidSharp`, `NativeEtwNetworkProvider`, and `NativeEtwFpsProvider` within a bounded timeout.
- **`src/NeonCat.SensorHost.Installer`**: ECDSA P-256 signed transactional installer and SCM service manager (`net10.0-windows`, `x64`):
  - Verifies ECDSA P-256 signatures against the pinned public key and enforces monotonic anti-downgrade policy.
  - Stages and SHA-256 verifies all payload files using handle-locked `CreateFileW(FILE_SHARE_READ, FILE_FLAG_OPEN_REPARSE_POINT)` to prevent TOCTOU swaps and reparse-point redirection.
  - Persists a 7-state recoverable transaction (`Verified -> Staged -> Installed -> ServiceStopped -> ServiceConfigurationSwitched -> HealthChecked -> Committed`) guarded by a cross-process `InstallRoot` named mutex, explicit required service/uninstall adapters on `InstallTransactionManager` (with isolated self-test file-backed adapters encapsulated in `Transactions/IsolatedSelfTestAdapters.cs` and ACL/path validation in `Transactions/InstallSecurityAndAclValidator.cs`), pre-created `pending-upgrade` staging recovery, verified SCM binary-path/account identity checks before upgrades, bounded service stop/start polling, automatic rollback on health check failure or crash recovery, and preservation of user `EnableEtwFps` posture across upgrades.
  - Registers a strictly quoted service path (`"%ProgramFiles%\NeonCat.SensorHost\versions\<version>-m<monotonic>\NeonCat.SensorHost.exe" --service`) for SCM service `NeonCatSensorHost` with restricted service account options, explicit `SE_DACL_PROTECTED` SCM DACL hardening, Windows Add/Remove Programs registration, and clean 3-state `Active / Disabled / Uninstalled` lifecycle management that never removes a shared system `PawnIO` driver.

## Building & Testing Independently

Prerequisites: `.NET 10 SDK` (`10.0.404` or compatible feature band), PowerShell 7 (`pwsh`), and the MIT `NeonCat.OpenSpec` contract packages packed into `../.local-feed`:

```powershell
# 0. Pack public MIT contract packages from sibling NeonCat.OpenSpec repository
git clone https://github.com/mojingjing-git/NeonCat.OpenSpec.git ..\NeonCat.OpenSpec
dotnet pack ..\NeonCat.OpenSpec\NeonCat.OpenSpec.slnx -c Release -o ..\.local-feed

# 1. Build all projects in Release configuration
dotnet build NeonCat.SensorHost.sln -c Release

# Run full unit, security, provider, installer, and compliance test suite
dotnet test NeonCat.SensorHost.sln -c Release

# Run non-elevated dry-run hardware/PawnIO capability probe
.\src\NeonCat.SensorHost\bin\Release\net10.0-windows\NeonCat.SensorHost.exe --dry-run-probe

# Run bounded non-elevated protocol & provider runtime self-test
.\src\NeonCat.SensorHost\bin\Release\net10.0-windows\NeonCat.SensorHost.exe --self-test --json

# Run non-elevated isolated transactional installer self-test
.\src\NeonCat.SensorHost.Installer\bin\Release\net10.0-windows\NeonCat.SensorHost.Installer.exe --self-test

# Verify compliance bundle and generate SBOM JSON
pwsh -NoProfile -File .\compliance\verify-compliance-bundle.ps1
```

## Pairing with NeonCat or Any Third-Party Client

Any client speaking `NeonCat.OpenSensors.v1` (via the MIT `NeonCat.Contracts` and `NeonCat.Protocol` packages) can connect to `\\.\pipe\NeonCat.OpenSensors.v1` (service mode) or a custom pipe in console mode using least-privilege access (`FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES`, `0x00000083`) and anti-impersonation SQOS (`SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`).

Supported operations:
1. `Hello`
2. `GetCapabilities`
3. `Subscribe`
4. `GetDiagnostics`
5. `Unsubscribe`
6. `GetCatalogPage`
7. `RequestRescan`
8. `ConfigureNetworkExclusion`

## Custom Host Replacement (LGPL-2.1 / MPL-2.0 Compliance)

To comply fully with LGPL-2.1 (for embedded `PawnIO.Modules` inside `LibreHardwareMonitorLib.dll` `0.9.6`, commit `3d331e3370efb858411f19511373eff65a218701`) and MPL-2.0 (for `LibreHardwareMonitorLib`, `DiskInfoToolkit`, `RAMSPDToolkit-NDD`, and `BlackSharp.Core`):

1. `LibreHardwareMonitorLib.dll` is dynamically linked and never statically merged into `NeonCat.SensorHost.exe`. You may rebuild `LibreHardwareMonitorLib` or `PawnIO.Modules` from their upstream repositories and replace `%ProgramFiles%\NeonCat.SensorHost\versions\<version>-m<monotonic>\LibreHardwareMonitorLib.dll` in-place after stopping the `NeonCatSensorHost` Windows service (`sc.exe stop NeonCatSensorHost` / `sc.exe start NeonCatSensorHost`).
2. You may build and run your own custom `NeonCat.SensorHost` binary from this repository without proprietary dependencies:

```powershell
dotnet build src\NeonCat.SensorHost\NeonCat.SensorHost.csproj -c Release
.\src\NeonCat.SensorHost\bin\Release\net10.0-windows\NeonCat.SensorHost.exe --console --pipe NeonCat.OpenSensors.Custom.v1
```

## Optional Prerequisites

- **PawnIO (Advanced Hardware Sensors)**: Not bundled. Install separately via `winget install --id namazso.PawnIO -e` or from `https://pawnio.eu/`. PawnIO is a signed driver compatible with Windows HVCI (Memory Integrity) and Secure Boot — keep Windows security features enabled.
- **Native ETW FPS Telemetry**: Built directly into `NeonCat.SensorHost` over Win32 `advapi32.dll` real-time ETW (`Microsoft-Windows-DXGI` / `Microsoft-Windows-D3D9`), completely independent of PawnIO. Explicitly pass `--enable-etw-fps` when desired.

## Licensing, Source Repository & Contact

- Project Repository: https://github.com/mojingjing-git/NeonCat.SensorHost
- Issue Tracker & LGPL-2.1 §6(c) Written Source Offer Contact: https://github.com/mojingjing-git/NeonCat.SensorHost/issues (open an issue to request corresponding machine-readable source code under LGPL-2.1 §6(c), valid for at least 3 years from distribution; see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md))
- `NeonCat.SensorHost` (`0.6.1`) & `NeonCat.SensorHost.Installer.exe` (`0.6.1`) wrapper source: [LICENSE](LICENSE) (MIT)
- `NeonCat.Contracts` / `NeonCat.Protocol`: `0.6.4` (MIT, https://github.com/mojingjing-git/NeonCat.OpenSpec)
- Third-party attributions & SHA-256 inventory: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) & [compliance/third-party-ledger.json](compliance/third-party-ledger.json)
- Full third-party license texts & `.NET 10.0.15` notices (`Brotli`, `msquic.dll`, `zlib-ng`): [licenses/](licenses/) and [licenses/DotNet-10-THIRD-PARTY-NOTICES.txt](licenses/DotNet-10-THIRD-PARTY-NOTICES.txt)
