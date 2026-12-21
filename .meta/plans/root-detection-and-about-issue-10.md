# Plan: root-detection avoidance + About screen (issue #10)

First release works great. This plan adds two things.

## 1. Avoid root detection (Settings toggle, ON by default)

Goal: traced apps should not easily detect root / Frida and refuse to run.

### Setting
- New Settings toggle: "Avoid root detection", default **enabled**, persisted.
- Applies to new trace sessions; toggling mid-session takes effect next session.
- When off, tracing behaves exactly like the current release.

### Countermeasure layers (apply inside the traced process)
1. **Filesystem hiding**
   - Intercept file existence / open / stat checks for known root paths:
     `/system/bin/su`, `/system/xbin/su`, `/sbin/su`, `/data/adb/magisk`,
     `/data/adb/ksu`, BusyBox paths, Magisk/KernelSU manager data dirs.
   - Return "not found" for those paths only; never break normal file access.
2. **Build / property spoofing**
   - `Build.TAGS` -> `release-keys`, `Build.TYPE` -> `user`.
   - System properties: `ro.build.tags`, `ro.debuggable=0`, `ro.secure=1`,
     verified-boot state reported as locked/green where readable via properties.
3. **Package visibility filtering**
   - Hide root-manager packages (Magisk, KernelSU, APatch managers and
     common root-checker / hide-list packages) from PackageManager queries
     made by the traced app.
4. **Process / mount masking**
   - Filter `/proc/self/maps` and mountinfo views so injected agent libraries
     and overlay mounts are not obvious.
   - Mask Frida artifacts where feasible: default Frida ports, agent thread
     names, and library names.
5. **Command execution**
   - Block / fake failure for `su`, `which su`, `mount` greps and similar
     shell probes spawned by the traced app.

### Explicitly out of scope
- Play Integrity / hardware key attestation: cannot be bypassed from userspace
  hooks; apps requiring strong integrity will still fail. Document this in
  the UI copy next to the toggle (short note, no promises).
- Kernel-level detection (custom kernels, SUSFS state) beyond the vectors above.

### Validation
- Pick at least one root-detecting test app that currently refuses or alters
  behavior under trace; with the toggle on it must run and trace normally.
- Regression: with the toggle off, existing trace/report/MCP flows unchanged.
- Overhead check: anti-detection hooks must not visibly slow app startup.

## 2. About screen (always, every published app)

- Add an About screen reachable from the app (Settings or overflow menu).
- Shows: app name, version, short description, and a tappable link to the
  GitHub project: https://github.com/Jon2G/FridaScope
- Standing convention: **every published app always ships an About screen
  with a link to its GitHub project.** Apply to future apps by default.

## Done when
- Toggle exists in Settings, defaults on, persists across restarts.
- Root-detecting test app traces successfully with toggle on.
- About screen present, version correct, GitHub link opens the repo.
