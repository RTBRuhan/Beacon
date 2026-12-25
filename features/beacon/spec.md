# Beacon v1 — spec

## Goal
A single portable `Beacon.exe` (Windows 10/11 x64) where a non-technical person can browse folders, share/unshare one with two clicks, see at a glance what they share and what other PCs share, without ever making the PC quietly less secure.

## Look
What Apple or Google would ship: Finder layout + Google Files clarity. Left sidebar (This PC: drives and known folders; Shared by me; On the network; bottom: Safety, Settings). Toolbar with back/forward, breadcrumb, search-in-folder, grid/list toggle, New folder. Right-click menu and a right-side info panel holding the sharing switch. Light + dark (follow Windows), one accent colour, system font (Segoe UI Variable), inline SVG icons (own/simple, no icon CDN), 8px grid, soft radius, keyboard usable, visible focus. Shared folders show a badge in every view (people icon + "View only"/"Can edit"). Plain words: never say SMB/ACL/NTFS outside an "Advanced details" line. Every state designed: empty, loading, error, access denied.

## Screens / behaviour
1. **Browse**: drives, folders, files (name, modified, size); sort by column; hidden/system files hidden by default. Open (default app), copy, cut, paste, rename, new folder, delete to Recycle Bin. Paste never overwrites: "name (2).ext". Delete on a network location is permanent: confirm with those words. Launching an executable/script from a network location asks first.
2. **Share sheet** (right-click → Share…, or panel switch): share name (suggested), "View only" (default, preselected) / "Can edit", who: "Only my sign-in" or "My sign-in + Beacon guest" (guest default when it exists; offer to create it), turn off: Never / in 1 hour / end of today. Clear sentence of what will happen, then one Windows permission prompt. Refused folders explain why. If any active network is Public: sharing is disabled with the reason.
3. **Shared by me**: every non-administrative share on this PC (including ones not made by Beacon), folder, who + level, risk chip, expiry, actions: Stop sharing, Change to view only, Open folder, Connection info (\\PC\Name, smb://IP/Name, user name, copy buttons, short phone steps). "Stop all sharing made by Beacon".
4. **On the network**: computers found by scanning the local /24 subnet(s) of Private networks for port 445 (bounded concurrency, short timeout), plus mapped drives' hosts and hosts typed by the user. Click → its shares; browse them like local folders. If sign-in is needed, call WNetAddConnection3W with CONNECT_INTERACTIVE|CONNECT_PROMPT so Windows shows its own dialog; Beacon never sees that password.
5. **Safety**: checklist with green/amber: network type, file sharing allowed through firewall on Private (button: allow, Private profile only, recorded and undoable), SMB1 off, guest access off, risky existing shares. **Guest account** card: create / show password / new password / delete. **Remove everything Beacon changed**: stops Beacon shares, removes its folder permissions, scheduled tasks, guest account, firewall change. Says plainly: deleting Beacon.exe does NOT stop shares; use this first.

## Architecture
- `beacon.exe` runs unelevated (manifest asInvoker). WebView2 data and ledger live in `beacon-data\` beside the exe; if that folder is not writable, show an error, do not fall back to AppData. Missing WebView2 → plain message box.
- All changes go through `beacon.exe --elevated <pipe-name>` launched with ShellExecuteExW "runas", one batch per prompt. The request (JSON) travels over a named pipe with an unguessable name created by the parent (never on the command line: it can carry a password); the reply comes back on the same pipe. The elevated side accepts only a closed enum of typed operations and re-validates every field itself (canonical path, name, policy) — it never trusts the UI, and never runs a shell with interpolated strings. UAC cancelled → friendly message, nothing changed.
- Reads are unelevated (NetShareEnum / Get-SmbShare + Get-SmbShareAccess via a fixed hidden PowerShell script with no interpolated input, or WMI).
- Ledger `beacon-data\ledger.json` records each change (share name, path, ACE added, task name, firewall, previous security descriptor) so it can be undone. Beacon shares also carry the comment marker "Shared with Beacon". The UI process's ledger is never trusted for destructive scope: the elevated side only removes things that are verifiably Beacon's (share comment marker, account comment marker, task name prefix, guest SID's ACEs) or an explicit user-chosen share.

## Security rules (hard requirements)
- Share permissions never grant Everyone, Anonymous or Guests. View only → Read; Can edit → Change (never Full). Principals: the current (unelevated caller's) user SID, plus BeaconGuest when chosen.
- Folder (NTFS) permissions: add only an inheritable allow entry for BeaconGuest (read+execute, or modify). Never remove or edit entries for anyone else. Removing = only BeaconGuest's explicit entries, and only when no other share still needs them.
- Never enable SMB1 or the Guest account, never turn off password-protected sharing, never change network profile.
- Refuse to share (checked on the fully resolved path, after following links, and again in the elevated side): drive roots; Windows, Program Files, ProgramData and anything inside; the Users folder, any user profile root; anything in AppData; $Recycle.Bin, System Volume Information, Recovery; any ancestor of these; network or relative paths; any folder that contains Beacon.exe/beacon-data or is inside the Beacon folder.
- BeaconGuest: random strong password (CSPRNG), comment marker, denied local and Remote Desktop logon, hidden from the sign-in screen, member of no privileged group. Password kept DPAPI-encrypted in beacon-data. Never touch an account of that name lacking the marker.
- Auto-off: one-shot scheduled task running as SYSTEM `%SystemRoot%\System32\net.exe share "<validated name>" /delete /y`, start-when-available, removes itself or is cleaned up. It must never execute anything in a user-writable location (never Beacon.exe).
- WebView: no remote content, strict CSP, file/share/computer names rendered as text only, no innerHTML with data.

## Pure policy API (`beacon_lib::policy`) — exercised by tests/acceptance/policy.rs, which must not be edited by the builder
See that file for signatures.

## Layout
`ui/` (index.html, app.js, styles.css, …) talks to the backend only through `ui/api.js`. `features/beacon/mock.html` loads the same UI with a fake api (sample data) so it can be viewed in a normal browser; fake data must never ship in `ui/`. Unit tests beside the Rust code; `scripts/check.py` runs cargo test.

## Acceptance checklist
- [ ] `scripts\build.cmd` produces `dist\Beacon.exe` (single file, static CRT) with no warnings that matter
- [ ] `cargo test` passes, including tests/acceptance
- [ ] App starts unelevated, creates beacon-data beside itself, nothing in AppData
- [ ] Lists this PC's existing shares (RTB Share, Seeds) with a high-risk chip, changes nothing
- [ ] Browse/copy/paste/rename/new folder/recycle work (tested on temp folders)
- [ ] Every security rule above is implemented in the elevated path
- [ ] Screenshots of Browse, Share sheet, Shared by me, Network, Safety (light and dark) in verification/
- [ ] Real share on/off test (needs the user's UAC click; may be left pending)
