# Security policy

## Reporting a vulnerability

Please report security issues privately by opening a [GitHub security advisory](https://github.com/osblab/osb-bridge/security/advisories/new) for this repository. If that is not available, contact the maintainers through the Open Source Box website, <https://opensourcebox.com>.

Please include the osb-bridge version (`osb-bridge -version`), your operating system, and steps to reproduce. Do not open a public issue for an unpatched vulnerability.

We aim to acknowledge reports within 7 days.

## Supported versions

Only the latest release of osb-bridge receives security fixes.

## Code signing policy

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).

Status: Open Source Box is preparing an application to the SignPath Foundation open-source program. Until the application is accepted and signing is enabled, release binaries are **not** code signed. Verify downloads with the `SHA256SUMS.txt` file published with each release. Once signing is enabled, Windows releases will be signed with a SignPath Foundation certificate.

### What is signed

- Windows executables (`osb-bridge.exe` and `osb-bridge-console.exe`) published on the [GitHub Releases](https://github.com/osblab/osb-bridge/releases) page and offered for download from <https://opensourcebox.com>.

### Build provenance

- Release binaries are built from this repository by the GitHub Actions workflow [`.github/workflows/release.yml`](.github/workflows/release.yml) on GitHub-hosted runners, triggered by version tags (`v*`).
- The workflow runs the tests (`go test ./...`), checks that the embedded Windows resources are up to date, and builds with `CGO_ENABLED=0`, `-trimpath` and a fixed Go version, so builds are reproducible.
- The unsigned binaries are uploaded as a GitHub Actions workflow artifact. Once SignPath Foundation signing is enabled, that artifact is submitted to SignPath with [`signpath/github-action-submit-signing-request`](https://docs.signpath.io/trusted-build-systems/github), and only the artifact built by this workflow is submitted.
- Every signing request must be approved manually by an approver before it is signed.
- Changes to workflows, build scripts and resource generation receive the same review as application code.

### Team roles

osb-bridge is maintained by the Open Source Box team ([@osblab](https://github.com/osblab)).

- **Committers / Authors** (trusted to modify the source without additional review): [@osblab](https://github.com/osblab)
- **Reviewers** (review every change proposed by people who are not committers, such as pull requests, before it is merged): [@osblab](https://github.com/osblab)
- **Approvers** (approve each signing request): [@osblab](https://github.com/osblab)

All team members use multi-factor authentication for GitHub and for SignPath.

## Privacy policy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

osb-bridge does not collect or transmit telemetry, analytics, crash reports or personal data. It does not check for updates automatically.

When you connect osb-bridge from the Open Source Box page, it exchanges:

- relay traffic with Open Source Box (`wss://opensourcebox.com`) carrying the simulated board's network frames for that simulation run; and
- network traffic between the simulated board and your local network (or the internet, through your computer, in NAT mode), as the simulated sketch requests.

Log messages are shown only in the osb-bridge window, tray or console on your computer and are not sent anywhere.

The optional [Npcap](https://npcap.com/) driver, which is only needed for wired Ethernet mode on Windows, is a separate third-party product with its own license and privacy terms.
