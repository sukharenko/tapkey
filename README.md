<p align="center">
  <img src="assets/icon.png" width="128" height="128" alt="TapKey App Icon" />
</p>

<h1 align="center">TapKey</h1>

<p align="center">
  <strong>Native macOS YubiKey Authenticator, Dual-Key OATH Sync &amp; FIDO2 Passkeys Auditor</strong><br />
  100% Swift &amp; SwiftUI · Native macOS 26+ Liquid Glass · Zero Electron · Zero Cloud
</p>

<p align="center">
  <img src="https://img.shields.io/badge/macOS-14.0%2B-064E3B?style=flat-square&logo=apple&logoColor=white" alt="macOS 14.0+" />
  <img src="https://img.shields.io/badge/Swift-5.9%2B-F05138?style=flat-square&logo=swift&logoColor=white" alt="Swift 5.9+" />
  <img src="https://img.shields.io/badge/Architecture-Apple%20Silicon%20(arm64)-34D399?style=flat-square" alt="Apple Silicon" />
  <img src="https://img.shields.io/badge/License-MIT-FBBF24?style=flat-square" alt="MIT License" />
  <a href="https://sukharenko.com/projects/tapkey"><img src="https://img.shields.io/badge/Project%20Page-sukharenko.com-0F172A?style=flat-square" alt="Project Page on sukharenko.com" /></a>
</p>

<p align="center">
  <img src="assets/screenshot-authenticator.png" width="880" alt="TapKey Authenticator — Demo Mode Preview" />
</p>

<details>
<summary><strong>More screenshots (Passkeys Audit — Demo Mode)</strong></summary>
<p align="center">
  <img src="assets/screenshot-passkeys.png" width="880" alt="TapKey Passkeys Audit — Demo Mode Preview" />
</p>
</details>

---

## Download & Install

Self-contained builds for Apple Silicon (`arm64`) — `libfido2`, `libcbor`, and `libcrypto` are bundled inside `TapKey.app`, so **no Homebrew installation is required to run TapKey**.

| Package | Format | Size | Download |
|---|---|---|---|
| **Disk Image (Recommended)** | `.dmg` (drag to Applications) | 4.0 MB | [**TapKey-1.0.0-arm64.dmg**](https://github.com/sukharenko/tapkey/releases/latest/download/TapKey-1.0.0-arm64.dmg) |
| **macOS Installer** | `.pkg` (installs to `/Applications`) | 3.6 MB | [**TapKey-1.0.0-arm64.pkg**](https://github.com/sukharenko/tapkey/releases/latest/download/TapKey-1.0.0-arm64.pkg) |
| **Checksums** | SHA-256 | — | [**SHA256SUMS.txt**](https://github.com/sukharenko/tapkey/releases/latest/download/SHA256SUMS.txt) |

<details>
<summary><strong>Verify SHA-256 Checksums</strong></summary>

```bash
shasum -a 256 -c dist/SHA256SUMS.txt
```

```text
4b7abb554e44bf54c5bceb16220318ae167e1a110596a5ef30d77b57200b6ef2  TapKey-1.0.0-arm64.dmg
4bd9ba84273eb58d0469dcd38968899eaac3bfa53d1a3b9e9abb477dadd2cd28  TapKey-1.0.0-arm64.pkg
```

</details>

> [!NOTE]
> **Unsigned Open Source Build (macOS Gatekeeper)**
> TapKey is distributed as an open-source, ad-hoc signed build without a paid Apple Developer ID certificate. If macOS Gatekeeper warns on first launch after downloading from the internet, remove the quarantine attribute once:
> ```bash
> xattr -cr /Applications/TapKey.app
> ```
> Or inspect the source code and build it yourself in 30 seconds below.

---

## Key Features

### ⚡ Instant Menu Bar & Hybrid Window Mode
- Lives in the macOS Menu Bar (`MenuBarExtra`) with a customizable global hotkey (default **`⌘⇧K`**).
- Auto-focused instant search, keyboard navigation (`↑` / `↓` / `Enter`), smooth radial 30-second countdown rings, 1-click copy with clipboard auto-clear (verifying `NSPasteboard.changeCount` so newer clipboard contents are never wiped).
- Configurable Dock icon behavior: keep in Dock always or show in Menu Bar only when the main window is closed.

### 🔑 Native YKOATH over `CryptoTokenKit`
- Real-time USB hot-plug detection via `TKSmartCardSlotManager` KVO (`com.apple.security.smartcard`).
- Reads hardware serial number, firmware version, and form factor via the YubiKey Management Applet (`READ CONFIG`).
- Full YKOATH APDU support: `SELECT`, `LIST`, `CALCULATE ALL` with chained `SEND REMAINING`, single `CALCULATE` (for `requireTouch` and HOTP accounts), `PUT`, `DELETE`, in-place `RENAME` (`INS = 0x06`, FW 5.3.1+), and OATH password `VALIDATE` / `SET CODE`.
- **Edit & Secret Inspection:** Rename credentials directly on the YubiKey, reveal Base32 secrets / `otpauth://` URIs / QR codes behind Touch ID (for Vault-backed accounts), or safely overwrite rotated secrets with explicit confirmation.

### 📷 In-Memory Screen QR Scanner
- Interactive drag-to-select crosshair overlay powered by `ScreenCaptureKit` + Apple `Vision` (`VNDetectBarcodesRequest`).
- Decodes `otpauth://` QR codes strictly in RAM — zero temporary screenshots are ever written to disk. Also supports importing QR image files, pasting `otpauth://` URIs, or manual Base32 entry.

### 🔒 Opt-In Local Encrypted Vault & Dual-Key Sync
- **Off by default:** TapKey works statelessly with your physical YubiKey without writing any secrets to disk.
- When enabled via Settings or Key Sync, stores an **AES-256-GCM** encrypted local Vault (`~/Library/Application Support/TapKey/vault.enc`) with a 256-bit master key in your local macOS Login Keychain, optionally gated by **Touch ID** (`LocalAuthentication`). Zero cloud sync, zero network access.
- One-way **Vault → Key** comparison matrix (`Synced` / `Missing on Key` / `Key Only`) to replicate OATH accounts onto your backup YubiKey in one click.
- Export and restore portable encrypted **`.tapkey`** backups derived with pure-Swift RFC 9106 **Argon2id** + **AES-256-GCM**.

### 🛡️ FIDO2 Passkeys Audit (`libfido2`)
- Native C-interop with `libfido2` (`fido_credman_*`) to enumerate FIDO2 Discoverable Credentials (Resident Keys) on your YubiKeys.
- Side-by-side comparison matrix across registered keys (`Primary Key` vs `Backup Key`) highlighting discrepancies (*Missing on Backup Key*) so you never get locked out.

---

## Security Architecture

- **Bundle Identifier:** `com.sukharenko.tapkey`
- **No Telemetry / No Cloud:** TapKey makes zero outbound network requests.
- **No Secret Logging:** OATH shared secrets, PINs, and sensitive APDU payloads are never logged.
- **Hardware Write-Only Semantics:** YubiKey hardware never allows reading back previously stored OATH secrets. Accounts written to a YubiKey prior to TapKey appear as *Hardware Only* (can still be renamed in-place via YKOATH `RENAME`); accounts added or replaced through TapKey with the local Vault enabled can be synced to backup keys and inspected behind Touch ID.
- **Entitlements:** Only `com.apple.security.smartcard` is declared in [TapKey.entitlements](TapKey/TapKey.entitlements).

---

## Build from Source

### Prerequisites
- macOS 14.0+ (macOS 26+ renders native Liquid Glass)
- Xcode 16+ (Swift 5.9+)
- Homebrew packages:
  ```bash
  brew install libfido2 xcodegen
  ```

### Run Unit Tests
```bash
xcodegen generate
xcodebuild -project TapKey.xcodeproj -scheme TapKey -configuration Debug test
```

### Build Self-Contained `.dmg` & `.pkg` Release
```bash
./scripts/build-release.sh
```
This builds the `Release` binary, embeds `libfido2`, `libcbor`, and `libcrypto` inside `TapKey.app/Contents/Frameworks`, verifies zero external Homebrew runtime references via `otool -L`, ad-hoc signs with `TapKey.entitlements`, and outputs `TapKey-1.0.0-arm64.dmg`, `TapKey-1.0.0-arm64.pkg`, and `SHA256SUMS.txt` into `dist/`.

---

## Project Page & License

- Case study & project overview: [**sukharenko.com/projects/tapkey**](https://sukharenko.com/projects/tapkey)
- Released under the [MIT License](LICENSE).
