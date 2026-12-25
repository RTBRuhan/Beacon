# Beacon status
v1 is built; waiting for the first real share test by the user.

## Decisions (approved by the user at kickoff, 2026-12-24)
- Clients: Windows PCs and phone file apps, home/office network only.
- File explorer basics only. Sharing is the focus.
- Default View only. Optional limited guest account, created only on click.
- Shares persist after the app closes/is deleted; Stop all sharing + Remove everything buttons; optional auto-off.
- Existing shares: warn, offer fix, change nothing without a click.
- Working name Beacon. Nothing published. Temporary test shares on a new test folder are approved; a UAC click needs the user.

## Build state (2026-12-24)
- v1 built on feature/beacon; `dist\Beacon.exe`. Evidence in features/beacon/verification/.
- Fix rounds 1 and 2 done (review-1.md, review-2.md). A folder is locked while shared by a temporary file held inside it.
- Not yet run for real: any change that needs the Windows permission prompt (share, unshare, view only, guest,
  folder permissions, firewall, timer). Also not run: the ignored folder-permission test.
- Manual check, on a new test folder that already has files in it:
  1. Share it with the guest; from another device open an existing file (the guest permission must reach existing files).
  2. Share it again under a second name with Only me, then Make view only; check the other shares are unchanged.
  3. Stop sharing, then Safety > Remove everything; check the folder's Security tab, user accounts and firewall.
- Round 3 (review-3.md) passed. Its small finding about hand-set guest permissions is fixed (check.py and clippy re-run; not re-reviewed).
- Left as is: admin actions rewrite every recorded guest folder, which may be slow on very large folders.
- Branch stays unmerged (changes permissions and accounts) until the manual check passes.
