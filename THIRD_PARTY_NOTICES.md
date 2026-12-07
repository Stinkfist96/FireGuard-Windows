# Third-Party Notices

FireGuard for Windows bundles the following third-party components. Each remains governed by its respective license.

---

## 1. Mullvad Windows Split-Tunnel Driver (`mullvad-split-tunnel.sys`)

- **Component**: `bin/mullvad-split-tunnel.sys` (v1.3.0.0, WHQL-signed)
- **Copyright**: Copyright (C) Mullvad VPN AB
- **License**: Mozilla Public License, Version 2.0 (MPL-2.0)
- **Source Code**: https://github.com/mullvad/win-split-tunnel
- **License Text**: https://www.mozilla.org/en-US/MPL/2.0/

`mullvad-split-tunnel.sys` is distributed unmodified and verified by SHA-256 at runtime before loading.

---

## 2. WireGuard for Windows (`wireguard.exe`, `wg.exe`)

- **Components**: `bin/wireguard.exe`, `bin/wg.exe`
- **Copyright**: Copyright (C) WireGuard LLC
- **License**: GNU General Public License v2.0 (GPL-2.0)
- **Source Code**: https://git.zx2c4.com/wireguard-windows/
- **License Text**: https://www.gnu.org/licenses/old-licenses/gpl-2.0.en.html

`wireguard.exe` and `wg.exe` are distributed unmodified and invoked as standalone external processes / Windows NT services.
