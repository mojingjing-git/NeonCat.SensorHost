# Third-Party Software Notices

`NeonCat.SensorHost` original source code and `NeonCat.SensorHost.Installer.exe` are licensed under the MIT License (see [LICENSE](LICENSE)).
The following third-party libraries, embedded resources, distributed runtime/native helpers, optional helpers, and external prerequisites are used or referenced by `NeonCat.SensorHost`. This document is synchronized with [compliance/third-party-ledger.json](compliance/third-party-ledger.json).

---

## 1. Active .NET Runtime & NuGet Dependencies (`net10.0-windows`, `win-x64`)

| Component | Version | License (SPDX) | Copyright Holder(s) | Upstream Repository / URL | Upstream Commit | Primary Runtime DLL SHA-256 |
| --- | --- | --- | --- | --- | --- | --- |
| `LibreHardwareMonitorLib` | `0.9.6` | `MPL-2.0` | Copyright (c) LibreHardwareMonitor Contributors | https://github.com/LibreHardwareMonitor/LibreHardwareMonitor | `3d331e3370efb858411f19511373eff65a218701` | `984b539048880d37257a5edeab36378152c54943069f400d68a34565292d35da` |
| `DiskInfoToolkit` | `1.1.2` | `MPL-2.0` | Copyright (c) Florian K. | https://github.com/Blacktempel/DiskInfoToolkit | `25319eae5781e75bcf141e844ceab2afe94d40ea` | `f3e9030740e6351fd3586d38b72bdeb21d530cd7ccde5d18743c25d28584226d` |
| `RAMSPDToolkit-NDD` | `1.4.2` | `MPL-2.0` | Copyright (c) Florian K. | https://github.com/Blacktempel/RAMSPDToolkit | `3b47b960e0830fef344624ad5e389675d5f0a1ce` | `42c1ccaf90592542ec64e801ae599ed803bb98f4039b2abb7119cb8ea2087cba` |
| `BlackSharp.Core` | `1.0.7` | `MPL-2.0` | Copyright (c) Florian K. | https://github.com/Blacktempel/BlackSharp | `c70b735c6cec123ee8a046ac4a0bc6c606f52cf0` | `fbacd3ae711be82f35edbf0dd1da00d01cc2629e19d3cbf24a1b5eadcd9d4872` |
| `HidSharp` | `2.6.4` | `Apache-2.0` | Copyright 2010-2025 James F. Bellinger | https://software.seekye.com/hidsharp | N/A | `79f2bc8ddff102e6dbede84b2c211a3aea2ed675bf762fa0f02ecb65f61ee812` |
| `Mono.Posix.NETStandard` | `1.0.0` | `MIT` | Copyright (c) Microsoft Corporation; Mono Project Contributors | https://github.com/mono/mono.posix | N/A | `be0215d90462adbae5f03d6e5c3a969c9842a866b013df7a395769c5c352fa7e` |
| `System.IO.FileSystem.AccessControl` | `5.0.0` | `MIT` | Copyright (c) .NET Foundation and Contributors | https://github.com/dotnet/runtime | N/A | Inbox in `.NET 10` shared framework |
| `System.IO.Ports` | `10.0.3` | `MIT` | Copyright (c) .NET Foundation and Contributors | https://github.com/dotnet/dotnet | `c2435c3e0f46de784341ac3ed62863ce77e117b4` | `331ff3528809bf54382461fdf0fbdfdcb6c221d770da7c755ef531801a80554a` |
| `runtime.native.System.IO.Ports` | `10.0.3` | `MIT` | Copyright (c) .NET Foundation and Contributors | https://github.com/dotnet/dotnet | `c2435c3e0f46de784341ac3ed62863ce77e117b4` | Meta-package (non-Windows RIDs excluded) |
| `System.Management` | `10.0.2` | `MIT` | Copyright (c) .NET Foundation and Contributors | https://github.com/dotnet/dotnet | `44525024595742ebe09023abe709df51de65009b` | `7e84191a217de1647d75e3f7bf52d09b85bf14a303c30a3974cc47266819f468` |
| `System.CodeDom` | `10.0.2` | `MIT` | Copyright (c) .NET Foundation and Contributors | https://github.com/dotnet/dotnet | `44525024595742ebe09023abe709df51de65009b` | `4601240981dae4637ad8bd2e731dd18aa69298e83d61e9b1b67bd679e401eeeb` |
| `NeonCat.Contracts` / `NeonCat.Protocol` | `0.6.4` | `MIT` | Copyright (c) 2026 NeonCat Project | https://github.com/mojingjing-git/NeonCat.OpenSpec | N/A | Suite open protocol & contract packages |

- **MPL-2.0 License Text**: [licenses/MPL-2.0.txt](licenses/MPL-2.0.txt). `LibreHardwareMonitorLib`, `DiskInfoToolkit`, `RAMSPDToolkit-NDD`, and `BlackSharp.Core` are consumed as unmodified dynamically linked NuGet assemblies; complete upstream source code is available at the repositories listed above.
- **Apache-2.0 License Text**: [licenses/Apache-2.0.txt](licenses/Apache-2.0.txt). `HidSharp` Copyright 2010-2025 James F. Bellinger.
- **MIT License Text**: [licenses/MIT.txt](licenses/MIT.txt). Covers `NeonCat.SensorHost`, `NeonCat.SensorHost.Installer.exe`, `NeonCat.Contracts`, `NeonCat.Protocol`, `Mono.Posix.NETStandard`, `System.IO.FileSystem.AccessControl`, `System.IO.Ports`, `runtime.native.System.IO.Ports`, `System.Management`, and `System.CodeDom`.

---

## 2. Distributed Runtime, Native Helpers & Installer Binaries

The self-contained `win-x64` distribution of `NeonCat.SensorHost` includes the following runtime, native helper, and installer components:

| Component / Binary | Version / Origin | License | Copyright Holder(s) | SHA-256 (win-x64) / Notes |
| --- | --- | --- | --- | --- |
| `libMonoPosixHelper.dll` | `Mono.Posix.NETStandard 1.0.0` (embeds `zlib 1.2.5`) | `MIT` / `Zlib` | Copyright (c) Microsoft Corporation; Mono Project Contributors; `zlib 1.2.5` Copyright (C) 1995-2010 Jean-loup Gailly and Mark Adler | `b16f77c155a36559a44da32e17e0bf63d899db0bb48c6590bc8eba7bb0ff87a8` (`1,495,800` bytes); see [licenses/Zlib.txt](licenses/Zlib.txt) |
| `MonoPosixHelper.dll` | `Mono.Posix.NETStandard 1.0.0` | `MIT` | Copyright (c) Microsoft Corporation; Mono Project Contributors | `a57141b26d6ea3326b165bdcb15ca2bcd34737370f52358e12ffc8df41b92c62` (`87,600` bytes); see [licenses/MIT.txt](licenses/MIT.txt) |
| `.NET 10 Runtime` (`Microsoft.NETCore.App.Runtime.win-x64`, `Brotli`, `msquic.dll`, `System.IO.Compression.Native.dll` / `zlib-ng`) | `10.0.15` | `MIT` / `Zlib` / Third-Party Notices | Copyright (c) .NET Foundation and Contributors; `Brotli` (MIT); `msquic.dll` (MIT); `zlib-ng` Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler | Self-contained CoreCLR runtime & compression (`Microsoft.DiaSymReader.Native.amd64.dll` excluded); see [licenses/MIT.txt](licenses/MIT.txt), [licenses/Zlib.txt](licenses/Zlib.txt), and [licenses/DotNet-10-THIRD-PARTY-NOTICES.txt](licenses/DotNet-10-THIRD-PARTY-NOTICES.txt) |
| `NeonCat.SensorHost.Installer.exe` | `0.6.1` | `MIT` | Copyright (c) 2026 NeonCat Project | Transactional SCM installer & manifest verifier; see [LICENSE](LICENSE) |

---

## 3. Embedded `PawnIO.Modules` Resources inside `LibreHardwareMonitorLib.dll` (`0.9.6`)

`LibreHardwareMonitorLib.dll` (`0.9.6`, upstream commit `3d331e3370efb858411f19511373eff65a218701`) embeds **12** compiled `PawnIO.Modules` bytecode modules licensed under **`LGPL-2.1-or-later`** (Copyright (c) namazso & PawnIO.Modules Contributors).
- **License Text**: [licenses/LGPL-2.1.txt](licenses/LGPL-2.1.txt)
- **Corresponding Upstream Source Code**:
  - `PawnIO.Modules`: https://github.com/namazso/PawnIO.Modules
  - `LibreHardwareMonitorLib` (`0.9.6`, commit `3d331e3370efb858411f19511373eff65a218701`): https://github.com/LibreHardwareMonitor/LibreHardwareMonitor/tree/3d331e3370efb858411f19511373eff65a218701
  - `NeonCat.SensorHost` Source Repository: https://github.com/mojingjing-git/NeonCat.SensorHost
- **LGPL-2.1 §6(c) Three-Year Written Source Offer**: In addition to the upstream public source repositories above, NeonCat Project offers—valid for at least **three (3) years** from the date you received this distribution—to provide any third party, for a charge no more than the cost of physically performing source distribution, a complete machine-readable copy of the corresponding source code for the `LGPL-2.1-or-later` `PawnIO.Modules` and `LibreHardwareMonitorLib` (`0.9.6`, commit `3d331e3370efb858411f19511373eff65a218701`) components covered by this notice (exact SHA-256 inventory below). Requests may be submitted directly via the project issue tracker at https://github.com/mojingjing-git/NeonCat.SensorHost/issues (open a source-request issue) or via GitHub contact at https://github.com/mojingjing-git/NeonCat.SensorHost.
- **LGPL-2.1 §6 User Modification & Debugging / Reverse-Engineering Notice**: Pursuant to Section 6 of `LGPL-2.1`, users are expressly permitted to modify the `LGPL-2.1`-covered library modules for their own use and to perform reverse engineering for the sole purpose of debugging such modifications; no end-user license terms of `NeonCat` restrict these `LGPL-2.1` rights.
- **Dynamic Replaceability Instructions**:
  1. **Custom Pipe Replacement (`--console --pipe <custom>`)**: Build a custom `NeonCat.SensorHost` or modified `LibreHardwareMonitorLib.dll` from source and launch `NeonCat.SensorHost.exe --console --pipe <custom>` (for example, `NeonCat.OpenSensors.Custom.v1`).
  2. **In-Place Replacement with Windows SCM Management**: To replace `LibreHardwareMonitorLib.dll` in an installed service deployment:
     - Stop the Windows service: `sc.exe stop NeonCatSensorHost` (or manage via Services / `NeonCat.SensorHost.Installer.exe --disable`).
     - Replace `LibreHardwareMonitorLib.dll` inside the active versioned directory (`%ProgramFiles%\NeonCat.SensorHost\versions\<version>-m<monotonic>\LibreHardwareMonitorLib.dll`) with your rebuilt compatible assembly.
     - Restart the Windows service: `sc.exe start NeonCatSensorHost`.

| # | Module | Embedded Manifest Resource Name | Size (Bytes) | SHA-256 |
| --- | --- | --- | --- | --- |
| 1 | `AMDFamily0F` | `LibreHardwareMonitor.Resources.PawnIo.AMDFamily0F.bin` | `8404` | `1788550c02100ad6bbc91604399ed6e055058ea0f6c0c828c02d9b01a09ad27f` |
| 2 | `AMDFamily10` | `LibreHardwareMonitor.Resources.PawnIo.AMDFamily10.bin` | `16836` | `79be1396621aa44eb149c5dc6d1bab4519b9cfa49a32af5e022cb9f9ca887658` |
| 3 | `AMDFamily17` | `LibreHardwareMonitor.Resources.PawnIo.AMDFamily17.bin` | `9300` | `099dc01d6db97ea997fec4a461e191cc64b9d7ce47c9d2153c451c56c2adcf50` |
| 4 | `IntelMSR` | `LibreHardwareMonitor.Resources.PawnIo.IntelMSR.bin` | `4068` | `ed41a0d0de082f4668a9caccb9681ebbad97a8ed3452c41918dda1eb454b77a9` |
| 5 | `IsaBridgeEC` | `LibreHardwareMonitor.Resources.PawnIo.IsaBridgeEC.bin` | `51628` | `7218c633384bd019cce09e8df91f74996f980765ac44dde0f22b0b5318c20f03` |
| 6 | `LpcACPIEC` | `LibreHardwareMonitor.Resources.PawnIo.LpcACPIEC.bin` | `2612` | `c38fd116e7aff4d1fdb0a494e296be0a6708e5a22fc72f14587442fb7f8f7906` |
| 7 | `LpcCrOSEC` | `LibreHardwareMonitor.Resources.PawnIo.LpcCrOSEC.bin` | `19692` | `277ed6ce6b5f647d5dae9b06c83ed39e904974b06f95598d49f4737237974776` |
| 8 | `LpcIO` | `LibreHardwareMonitor.Resources.PawnIo.LpcIO.bin` | `17172` | `3dcf8b2bc80ff642d97c4608511a818642b5bf315ff53df3df393d043e71d101` |
| 9 | `RyzenSMU` | `LibreHardwareMonitor.Resources.PawnIo.RyzenSMU.bin` | `38036` | `0cf0fe1296c5c38f4bee0f96352b35f14d32ab97cb58fd17600646d98507d8aa` |
| 10 | `SmbusI801` | `LibreHardwareMonitor.Resources.PawnIo.SmbusI801.bin` | `40788` | `76b082a144027244fe7bbf3ca0e987e7dfa279aa87e0ccc2a6a918e10e2038e1` |
| 11 | `SmbusNCT6793` | `LibreHardwareMonitor.Resources.PawnIo.SmbusNCT6793.bin` | `17548` | `385bd1b229faa44aefe2eb1f938ac629f6d897f1a4931dab5341b18b3bd432c1` |
| 12 | `SmbusPIIX4` | `LibreHardwareMonitor.Resources.PawnIo.SmbusPIIX4.bin` | `37260` | `3f8b44c93eb030d59fb68c6fdc6857c61313eab2b6aa0ed64595396d71bf3ea3` |

---

## 4. Embedded Hardware ID Datasets inside `DiskInfoToolkit.dll` (`1.1.2`)

Dual-licensed upstream under `GPL-2.0-or-later OR BSD-3-Clause`; redistributed under **`BSD-3-Clause`** (see [licenses/BSD-3-Clause.txt](licenses/BSD-3-Clause.txt)).

| Resource Name | Dataset Version | Copyright Holder(s) | Size (Bytes) | SHA-256 | Upstream Source |
| --- | --- | --- | --- | --- | --- |
| `DiskInfoToolkit.Resources.pci.ids.gz` | `2025.11.16` | Copyright (c) Martin Mares and Albert Pool, and contributors from the PCI ID Project | `367833` | `719b15819752a579f9b365be229d3e09c4d0a3eca83600f95bc8f37275c5864b` | https://pci-ids.ucw.cz/ |
| `DiskInfoToolkit.Resources.usb.ids.gz` | `2025.09.15` | Copyright (c) Stephen J. Gowdy and contributors from the Linux USB IDs Repository | `262947` | `6262e2af5a3f99cf91f8c7d93a0a6ab6a23eef0f92b86ba61320ad1ef3906955` | http://www.linux-usb.org/usb-ids.html |

---

## 5. Optional ETW FPS Helper Sidecar

| Component | Version | License (SPDX) | Copyright | Upstream Repository |
| --- | --- | --- | --- | --- |
| `PresentMon` | `v1.9.2` | `MIT` | Copyright (C) 2017-2023 Intel Corporation | https://github.com/GameTechDev/PresentMon |

- **License Text**: [licenses/MIT-PresentMon.txt](licenses/MIT-PresentMon.txt)
- `NeonCat.SensorHost` invokes official upstream `PresentMon.exe` only when `GameFpsEtw` is explicitly authorized by host policy. ETW capture operates read-only with zero game DLL injection and is completely independent of PawnIO.

---

## 6. External Optional Kernel Driver Prerequisite (NOT Bundled)

| Component | License (SPDX) | Official Site | Upstream Source | Bundled in `NeonCat.SensorHost`? |
| --- | --- | --- | --- | --- |
| `PawnIO` Kernel Driver | `GPL-2.0-or-later` | https://pawnio.eu/ | https://github.com/namazso/PawnIO | **No** (never bundled) |

`NeonCat.SensorHost` NEVER bundles `PawnIO_setup.exe` or any `.sys` kernel driver binary. Users who want advanced hardware sensors (CPU package temperature/power, motherboard temperatures, case/AIO fans, liquid cooling sensors) install PawnIO separately from the official upstream publisher (`winget install --id namazso.PawnIO -e` or `https://pawnio.eu/`).
