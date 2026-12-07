<p align="center">
  <img src="Assets/fireguard_v2.png" alt="FireGuard Logo" width="96" />
</p>

# FireGuard for Windows (v2.1)

**FireGuard** is an open-source Windows WPF client for **WireGuard** built with **.NET 8**, featuring **Wildcard Domain & IP/CIDR Split Tunneling**, **Kernel WFP Per-Application Bypass**, **Dynamic WFP DNS Leak Guard**, **Browser Secure DNS (DoH) Diagnostics**, and **IPv6 Leak Protection**.

---

## Features

- **Wildcard Domain & IP/CIDR Split Tunneling**: Bypass specific domains (`*.ir`, `*.local`, `*.bankmellat.ir`), IPs, CIDR ranges, or the built-in national GeoIP CIDR list (`data/iran_cidrs.json`) via an embedded local Split DNS proxy (`127.0.0.1:53`) and `/32` Windows kernel route injection.
- **Kernel WFP Per-Application Bypass**: Exclude selected Windows applications (browsers, games, messaging apps) from the VPN tunnel at the kernel level using the WHQL-signed Mullvad split-tunnel driver (`mullvad-split-tunnel.sys`, verified by SHA-256) with **Smart App DNS** attribution via ETW.
- **Dynamic WFP DNS Leak Guard (`Block DNS Leak`)**: Blocks stray port-53 DNS fallback on physical adapters (Wi-Fi/Ethernet) using an auto-cleaned dynamic Windows Filtering Platform (WFP) session, while permitting FireGuard's split DNS proxy and explicitly bypassed apps.
- **Browser Secure DNS (DoH) Diagnostics**: Read-only diagnostics detecting Chromium and Firefox Secure DNS settings and physical-adapter DNS servers that can trigger automatic DoH upgrades bypassing local split-tunnel DNS.
- **IPv6 Leak Protection**: Prevents IPv6 traffic leaks while tunnels are active.
- **Rule Simulator & Active Routes Inspector**: Test how any domain or IP will be routed and inspect live injected Windows kernel routes and engine health.
- **Native Windows Experience**: Light & Dark themes with DWM titlebar sync, system tray quick-connect, drag-and-drop `.conf` import, single-instance IPC, and battery-safe elevated Task Scheduler startup.

---

## Download & Install (Windows 10 / 11 x64)

1. Download **`FireGuard_Lite_2.1.zip`** from the [Releases](https://github.com/Stinkfist96/FireGuard-Windows/releases) page.
2. Verify the download checksum against `SHA256SUMS.txt` (optional).
3. Extract the zip to any folder and double-click **`Setup_FireGuard.bat`** (accept the Administrator UAC prompt).
   - Automatically checks for **Microsoft .NET Desktop Runtime 8.0+ (x64)** and installs it via `winget` if missing (or opens Microsoft's official download page).
   - Detects any existing FireGuard installation and updates `FireGuard.exe` in place without disconnecting active WireGuard VPN tunnels.
   - Creates/updates the **`FireGuard`** Desktop shortcut and launches FireGuard.

You can also double-click **`FireGuard.exe`** directly if `.NET Desktop Runtime 8.0+ (x64)` is already installed.

---

## Build from Source

### Prerequisites
- Windows 10 / 11 (x64)
- [.NET 8 SDK](https://dotnet.microsoft.com/en-us/download/dotnet/8.0)

### Build & Run Tests
```powershell
dotnet restore FireGuard.sln
dotnet build FireGuard.sln -c Release --no-restore
dotnet test tests/FireGuard.Tests/FireGuard.Tests.csproj -c Release --no-build
```

### Publish Single-File Lite Binary
```powershell
dotnet publish FireGuard.csproj -c Release -r win-x64 --self-contained false `
  -p:PublishSingleFile=true `
  -p:EnableCompressionInSingleFile=false `
  -p:IncludeNativeLibrariesForSelfExtract=true `
  -p:DebugType=none `
  -p:DebugSymbols=false `
  -o dist/lite
```

---

## Repository Structure

```text
FireGuard-Windows/
├── .github/workflows/
│   └── build-and-release.yml   # CI tests + automated GitHub Releases on v* tags
├── Assets/                     # Application icons and light/dark UI assets
├── Converters/                 # WPF value converters
├── Models/                     # WireGuard config, bypass rule, app & tunnel models
├── Services/                   # WireGuard NT service, Split DNS proxy, RouteManager,
│                               # Kernel WFP app bypass, WFP DNS Leak Guard, DoH diagnostics
├── ViewModels/                 # MVVM ViewModels (Tunnels, Bypass, Routes, Simulator, Logs)
├── bin/                        # Bundled static WireGuard binaries & WHQL Mullvad driver
├── data/                       # Built-in national GeoIP CIDR database (iran_cidrs.json)
├── installer/                  # Clean Setup_FireGuard.bat & packaged README
├── tests/FireGuard.Tests/      # 336 automated xUnit tests
├── App.xaml / App.xaml.cs      # Startup, UAC elevation, single-instance IPC, lifecycle
├── MainWindow.xaml(.cs)        # Main WPF UI and DWM/drag-drop integration
├── FireGuard.csproj            # .NET 8 WPF project file
├── FireGuard.sln               # Visual Studio solution
├── LICENSE                     # MIT License
└── THIRD_PARTY_NOTICES.md      # WireGuard (GPLv2) & Mullvad driver (MPL-2.0) notices
```

---

## License & Attribution

FireGuard is licensed under the **MIT License** — see [LICENSE](LICENSE).

Bundled third-party components (`mullvad-split-tunnel.sys` under **MPL-2.0**, `wireguard.exe` & `wg.exe` under **GPL-2.0**) are documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
