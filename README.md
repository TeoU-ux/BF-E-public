# BF&E — Browse Files & Execute

BF&E is a Windows file browser with a read-only web client and an Android
editor prototype. The Android app keeps edits in encrypted local drafts
and lets you compare a draft with a changed PC file. Windows write-back
and remote command execution are disabled.

See the [preview development report](docs/PREVIEW-UPDATES.md) for the
Rust performance measurements and Android comparison changes under development.
This checkout uses the TypeScript preview implementation and requires no Rust toolchain.
The [Windows performance baseline](docs/RUST-BASELINE.md) and [Rust roadmap](docs/RUST-ROADMAP.md)
describe the separate development build and proposed watcher experiment.

**Development preview.** Use disposable folders and test credentials.
Physical-phone qualification and Windows replacement safety are incomplete.
Keep the admin listener on loopback. Do not expose this project to the internet.

## Local browser demo

Use Windows, Node.js 26, npm and an installed Microsoft Edge browser.
Run these commands from the repository root in an interactive PowerShell window:

```powershell
npm ci
npm run demo
```

Click **Connect** and enter the six digits shown in the browser into the
terminal. The demo uses temporary sample files. Close the tab to end it.

## Android emulator

Install Android Studio, a Java 21 JDK, the Android SDK and an Android
`Medium_Phone_API_37.0` virtual device. Set `JAVA_HOME` and `ANDROID_HOME`.
Use a checkout path without spaces or shell metacharacters, such as `C:\src\bfe`.
Run Capacitor from the checkout's actual directory. A Windows junction
can cause it to generate an invalid path for `:capacitor-android`. If Gradle
reports a missing project directory, rerun `npm run build:apk` from the
actual directory before retrying Gradle.
The emulator launcher uses Gradle offline. On a fresh machine, populate
the dependency cache once with network access before running the demo:

```powershell
npm run build:apk
.\android\gradlew.bat -p android :app:assembleDebug
npm run demo:android
```

This builds the web assets, runs Capacitor sync and launches the sample app.
Run `npm run build:apk` before opening the Android project directly;
sync generates the local Gradle settings. Debug builds are emulator-only.

For the optional read-only folder demo, create a dedicated folder of
non-sensitive sample files outside the checkout. Its names and selected
file contents will be sent to a local emulator. Use the exact canonical path.

```powershell
$env:BFE_DEMO_FOLDER = 'C:\DemoFolder'
npm run demo:folder
```

## Development

- `protocol/` defines the API. Run `npm run generate` after contract changes.
- `server/` contains the Windows service and file access checks.
- `client/` contains the web client and sample UI.
- `android/` contains native pairing, transport, editor and draft storage.
- `npm test` builds and tests the protocol, server and client on Windows.
  Android instrumentation requires a separate emulator run.

Read the [architecture](docs/ARCHITECTURE.md), [protocol](docs/PROTOCOL.md)
and [security design](docs/SECURITY.md) for the intended system. Some
controls are still under development. The [remote access plan](docs/runbooks/remote-access.md)
describes the checks required before enabling remote access.

Keep actual `.env` files, keys, device data, backups, logs, screenshots and
local configuration outside Git. Review staged changes and scan for secrets
before publishing. Report security issues privately without sharing credentials
or file contents.
