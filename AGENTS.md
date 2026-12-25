# Beacon
Portable Windows 10/11 app: a small file explorer whose main job is turning SMB folder sharing on and off safely.
Read features/beacon/spec.md and STATUS.md first.

- Stack: Tauri 2 + Rust (`windows` crate), plain HTML/CSS/JS in `ui/` (no npm, no framework, no CDN).
- Build: `scripts\build.cmd` (release) or `scripts\build.cmd cargo test --manifest-path src-tauri\Cargo.toml -j 6`. Uses the toolchain in F:\My_Lab\Toolchains\lanty. One build at a time.
- Portable only: no installer, no writes to AppData; app data lives in `beacon-data\` beside the exe.
- Never run a test or command that changes this PC's shares, accounts, firewall, registry, tasks or folder permissions. The user's existing shares (RTB Share, Seeds) are read-only to us.
