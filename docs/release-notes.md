WhiteDNS v1.4.8 fixes Android DNS result sharing and missing resolver results. It includes Android v1.4.8, updated terminal binaries, and the existing desktop GUI v0.2.1 packages.

## DNS scanner fixes

- The Android Share button can export DNS reports from both app-specific and public storage. Sharing failures now show an error.
- Every accepted DNS result reaches the live preview, including resolvers that finish together. Saved reports include every tested resolver and its failure reason.
- DNS previews show compact resolver summaries, with correct saved counts and full-report search.
- A smaller default TXT probe avoids failures caused by large `google.com` TXT responses. Custom A and TXT probe domains are available.
- New Android scan forms use five queries per second. Existing saved settings are preserved; select **Restricted network (5/s)** to enable paced probing.
- Every UDP compatibility retry respects the configured query rate and cancellation.
- Missing or malformed DNSTT server settings are caught before scanning rather than making every resolver look unavailable.

The **TXT-ready** count describes the scanner's A/TXT checks. CottenDNS, CottenMax, and Soar use their own tunnel protocols; this release does not add a protocol-specific scanner for those clients. The optional end-to-end test requires a compatible DNSTT server and its public key.

## Downloads

| App | System | File |
|---|---|---|
| Desktop | Windows 10/11 (64-bit) | `WhiteDNS-Scanner-windows-amd64.zip` |
| Desktop | macOS (Intel and Apple silicon) | `WhiteDNS-Scanner-darwin-universal.zip` |
| Desktop | Linux x64 | `WhiteDNS-Scanner-linux-amd64.tar.gz` |
| Desktop | Linux ARM64 | `WhiteDNS-Scanner-linux-arm64.tar.gz` |
| Android | Most phones (64-bit) | `WhiteDNS-IP-Scanner-arm64-v8a-release.apk` |
| Android | Older 32-bit phones | `WhiteDNS-IP-Scanner-armeabi-v7a-release.apk` |
| Android | All supported architectures | `WhiteDNS-IP-Scanner-universal-release.apk` |
| Android | Emulators / x86 devices | `WhiteDNS-IP-Scanner-x86_64-release.apk`, `WhiteDNS-IP-Scanner-x86-release.apk` |
| Android | Google Play upload | `WhiteDNS-IP-Scanner-release.aab` |
| Terminal | Windows | `whitedns-windows-amd64.exe` |
| Terminal | Linux | `whitedns-linux-amd64`, `whitedns-linux-arm64` |
| Terminal | macOS | `whitedns-macos-arm64`, `whitedns-macos-amd64` |
| Terminal | Android (Termux) | `whitedns-termux-arm64` |

Checksums for every file are in `SHA256SUMS.txt`. Android release packages use the persistent signing key so they can update previous releases.

## Validation

Go regression tests and 16 Android unit tests cover resolver retention, result previews, report sharing paths, compatibility retries, and tunnel configuration errors. Release CI runs the Go tests, scanner/mobile vet checks, Android unit tests, and platform builds before publication.
