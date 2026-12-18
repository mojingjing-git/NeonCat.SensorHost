# NeonCat.SensorHost

`NeonCat.SensorHost` is an independent, open-source Windows telemetry host implementing the public read-only `NeonCat.OpenSensors.v1` Named Pipe protocol (`NeonCat.Contracts` & `NeonCat.Protocol`).

## Architecture Overview

- **`src/NeonCat.SensorHost`**: Read-only Named Pipe server and telemetry providers (`net10.0-windows`, `x64`):
  - **Hardened Named Pipe Server** (`Server/HardenedSensorPipeServer.cs`):
    - Enforces `FILE_FLAG_FIRST_PIPE_INSTANCE` and `PIPE_REJECT_REMOTE_CLIENTS`.
    - Applies an explicit `SE_DACL_PROTECTED` security descriptor separating the Owner/Service SID (`0x001F01FF`) from the Authorized Client SID (`0x00100083`: `FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE`, excluding `FILE_CREATE_PIPE_INSTANCE`, `WRITE_DAC`, `WRITE_OWNER`, and `GENERIC_WRITE`).
    - Verifies client `SECURITY_IDENTIFICATION` SQOS level, client SID, and client session isolation on connection.
    - Enforces `SensorProtocolValidator` (`NeonCat.Protocol`), `Enum.IsDefined` 5-operation read-only whitelist (`Hello`, `GetCapabilities`, `Subscribe`, `GetDiagnostics`, `Unsubscribe`), 64 KiB frame limit, JSON depth-8 limit, bounded per-connection send queues, redacted diagnostics, and a 15-second idle zero-poll sleep state machine.
    - Enforces an atomic **Authorized Capability Gate** before activating any hardware or ETW provider.
  - **PawnIO Detector** (`Providers/PawnIoDetector.cs`): Read-only inspection of `HKLM\SYSTEM\CurrentControlSet\Services\PawnIO`, driver version/status, HVCI (Memory Integrity) posture, and official installation guidance (`winget install --id namazso.PawnIO -e` or `https://pawnio.eu/`). Never bundles `PawnIO_setup.exe` or `.sys` drivers and never modifies OS security settings.
  - **LibreHardwareMonitor Provider** (`Providers/LhmSensorProvider.cs`): Wraps `LibreHardwareMonitorLib 0.9.6` to expose CPU package temperature, CPU package power, motherboard temperatures, case/AIO fans, liquid cooling sensors, and GPU hotspot temperature as `NeonCat.Contracts.MetricSample` values with monotonic timestamps. Reports explicit `Unavailable` when PawnIO or a sensor is absent instead of fabricating `0`.
  - **Independent PresentMon ETW FPS Provider** (`Providers/PresentMonFpsProvider.cs`): Completely decoupled from PawnIO and gated independently by `EtwFpsAuthorized`. Uses a unique per-host ETW session name (`NeonCatFps_<pid>`), cleans up orphan sessions on start and stop, filters to interactive user processes only, performs zero game injection, leaks zero process paths or command lines, and supports instant one-click disable for anti-cheat compatibility.
- **`src/NeonCat.SensorHost.Installer`**: ECDSA P-256 signed transactional installer and SCM service manager (`net10.0-windows`, `x64`):
  - Verifies ECDSA P-256 signatures against the pinned public key and enforces monotonic anti-downgrade policy.
  - Stages and SHA-256 verifies all payload files using handle-locked `CreateFileW(FILE_SHARE_READ, FILE_FLAG_OPEN_REPARSE_POINT)` to prevent TOCTOU swaps and reparse-point redirection.
  - Persists a 7-state recoverable transaction (`Verified -> Staged -> Installed -> ServiceStopped -> ServiceConfigurationSwitched -> HealthChecked -> Committed`) with automatic rollback on health check failure and crash recovery.
  - Registers a strictly quoted service path (`"%ProgramFiles%\NeonCat.SensorHost\<version>\NeonCat.SensorHost.exe" --service`) with restricted service account options, explicit `SE_DACL_PROTECTED` SCM DACL hardening, Windows Add/Remove Programs registration, and clean 3-state `Active / Disabled / Uninstalled` lifecycle management that never removes a shared system `PawnIO` driver.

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

# Run non-elevated isolated transactional installer self-test
.\src\NeonCat.SensorHost.Installer\bin\Release\net10.0-windows\NeonCat.SensorHost.Installer.exe --self-test

# Verify compliance bundle and generate SBOM JSON
pwsh -NoProfile -File .\compliance\verify-compliance-bundle.ps1
```

## Pairing with NeonCat or Any Third-Party Client

Any client speaking `NeonCat.OpenSensors.v1` (via the MIT `NeonCat.Contracts` and `NeonCat.Protocol` packages) can connect to `\\.\pipe\NeonCat.OpenSensors.v1` (service mode) or a custom pipe in console mode using least-privilege access (`FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES`, `0x00000083`) and anti-impersonation SQOS (`SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`).

Supported read-only operations:
1. `Hello`
2. `GetCapabilities`
3. `Subscribe`
4. `GetDiagnostics`
5. `Unsubscribe`

## Custom Host Replacement (LGPL-2.1 / MPL-2.0 Compliance)

To comply fully with LGPL-2.1 (for embedded `PawnIO.Modules` inside `LibreHardwareMonitorLib.dll`) and MPL-2.0 (for `LibreHardwareMonitorLib`, `DiskInfoToolkit`, `RAMSPDToolkit-NDD`, and `BlackSharp.Core`):

1. `LibreHardwareMonitorLib.dll` is dynamically linked and never statically merged into `NeonCat.SensorHost.exe`; you may rebuild `LibreHardwareMonitorLib` or `PawnIO.Modules` from their upstream repositories and replace the DLL in-place.
2. You may build and run your own custom `NeonCat.SensorHost` binary from this repository without proprietary dependencies:

```powershell
dotnet build src\NeonCat.SensorHost\NeonCat.SensorHost.csproj -c Release
.\src\NeonCat.SensorHost\bin\Release\net10.0-windows\NeonCat.SensorHost.exe --console --pipe NeonCat.OpenSensors.Custom.v1
```

## Optional Prerequisites

- **PawnIO (Advanced Hardware Sensors)**: Not bundled. Install separately via `winget install --id namazso.PawnIO -e` or from `https://pawnio.eu/`. PawnIO is a signed driver compatible with Windows HVCI (Memory Integrity) and Secure Boot — keep Windows security features enabled.
- **PresentMon (Optional ETW FPS Telemetry)**: Completely independent of PawnIO. Place official MIT `PresentMon.exe` (`https://github.com/GameTechDev/PresentMon`) alongside `NeonCat.SensorHost.exe` and explicitly pass `--enable-etw-fps` when desired.

## Licensing & Compliance

- `NeonCat.SensorHost` wrapper source: [LICENSE](LICENSE) (MIT)
- Third-party attributions & SHA-256 inventory: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) & [compliance/third-party-ledger.json](compliance/third-party-ledger.json)
- Full third-party license texts: [licenses/](licenses/)
