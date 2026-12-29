# Microsoft Store packaging (MSIX)

This folder builds an **unsigned** MSIX package of the OSB Bridge tray app for
submission to the Microsoft Store. The Store re-signs MSIX packages with a
Microsoft certificate after certification, so no code-signing certificate is
needed.

## Contents

| File | Purpose |
| --- | --- |
| `AppxManifest.xml` | Package manifest with placeholder identity values, `runFullTrust`, an optional startup task (off by default) and an `osb-bridge.exe` app execution alias. |
| `logo-master.png` | 2048x2048 render of `assets/favicon.svg`, the source for all package icons. |
| `Assets/` | Generated icons: Square44x44Logo (scales and target sizes 16-256, plated/unplated), Square71x71Logo, Square150x150Logo, Square310x310Logo, Wide310x150Logo, StoreLogo, and `StoreTile300x300.png` and `StoreLogo300x300.png` for the Store listing. |
| `build-msix.ps1` | Windows build script (Go build, `makepri`, `makeappx`). |

Regenerate the icons after changing the logo:

```sh
python3 tools/gen_msix_assets.py
python3 tools/gen_msix_assets.py --check
```

## Identity values (from Partner Center)

After the app name is reserved, open Partner Center > the app > **Product
management** > **Product identity** and copy these three values exactly
(case-sensitive):

| Partner Center field | Manifest location | Placeholder |
| --- | --- | --- |
| Package/Identity/Name | `Identity/@Name` | `OSBStoreIdentityNamePlaceholder` |
| Package/Identity/Publisher | `Identity/@Publisher` | `CN=OSBStorePublisherPlaceholder` |
| Package/Properties/PublisherDisplayName | `Properties/PublisherDisplayName` | `OSBStorePublisherDisplayNamePlaceholder` |

Pass them as environment variables with the same names, or store them as GitHub
repository variables so the **Store MSIX** workflow uses them.

## Build

On Windows with the Windows SDK installed:

```powershell
$env:OSB_STORE_IDENTITY_NAME = "<Package/Identity/Name>"
$env:OSB_STORE_PUBLISHER = "<Package/Identity/Publisher>"
$env:OSB_STORE_PUBLISHER_DISPLAY_NAME = "<Package/Properties/PublisherDisplayName>"
packaging\msix\build-msix.ps1 -PackageVersion 1.0.2.0 -Arch x64,arm64
```

Or run the **Store MSIX** GitHub Actions workflow (`.github/workflows/store-msix.yml`)
and download the `osb-bridge-msix-unsigned` artifact. It contains
`osb-bridge-<version>-x64.msix`, `osb-bridge-<version>-arm64.msix`,
`osb-bridge-<version>.msixbundle`, `osb-bridge-<version>.msixupload` and
`SHA256SUMS-msix.txt`. The upload contains the single bundle, which includes
both architectures. Upload the `.msixupload` on the submission's Packages page.

Without the identity values the workflow builds a test package that still has
the placeholders; Partner Center rejects such a package, so fill them in before
uploading.

## Version numbers

The Store requires the first part of the package version to be above 0 and the
fourth part to be 0. App version 0.2.0 is therefore packaged as **1.0.2.0**;
0.3.0 would be 1.0.3.0, and 1.0.0 would be 1.1.0.0. Each Store update must use
a higher version.

## Behaviour when packaged

- The app does not update itself; the Store delivers updates.
- It writes no files next to the executable (the install folder is read-only).
  When packaged, its log is written to `%LOCALAPPDATA%\OSB Bridge\osb-bridge.log`,
  which Windows keeps in the package's per-user storage and removes on uninstall.
- It listens only on `127.0.0.1:47621`. Full-trust packaged desktop apps are not
  subject to AppContainer network isolation, so no loopback exemption is needed.
- "Start when I sign in" is declared as a startup task but is **off** by default.
  Users can turn it on in Settings > Apps > Startup.
- If the tray build cannot start (for example it is already running), it shows a
  message box instead of failing silently.
- Wired Ethernet mode uses Npcap if the user installed it separately. Npcap is
  not bundled. Wi-Fi/NAT mode needs no driver.

