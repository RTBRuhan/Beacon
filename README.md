# Beacon

A small file explorer for Windows 10 and 11 that shares folders on your home or office network and shows you what is shared.

> **Early version.** Turning sharing on and off, the guest account, the firewall change and auto-off have not yet been tested on a real PC. Try it on a test folder first. There is no ready-made download yet: build it from the code.

![Browsing folders, with shared ones marked](docs/browse.png)

![Sharing a folder](docs/share.png)

The pictures show sample data.

## What it does

- Browse your drives and folders: open, copy, cut, paste, rename, new folder, delete.
- Right-click a folder and choose **Share**. It starts as **View only**. Windows asks for permission once per change.
- **Shared by me** lists every folder this PC shares, including ones made without Beacon, with a risk label.
- **On the network** finds other computers that share files and lets you browse them.
- **Safety** checks the important settings, manages the optional guest account and can undo Beacon's changes.
- Sharing is refused on a Public network, and for whole drives, Windows folders and user account folders.

## How to run

1. Put `Beacon.exe` in a folder you can write to, such as `D:\Tools\Beacon`. Do not put it at the top of a drive or inside a folder you want to share.
2. Double-click it. There is nothing to install.
3. Beacon keeps its settings in `beacon-data` beside the program.

It needs the Microsoft Edge WebView2 Runtime, which Windows 11 and most Windows 10 PCs already have.

## Important: deleting Beacon.exe does not stop sharing

Shares belong to Windows, so they stay on after you close or delete Beacon.

## How to remove everything

1. Open Beacon, go to **Safety**, and choose **Remove everything**.
   This stops the shares Beacon made and removes its folder permissions, timers, guest account and firewall change.
2. Close Beacon.
3. Delete `Beacon.exe` and the `beacon-data` folder.

Your files are not touched. Shares you made without Beacon stay as they are. You can stop them one by one in **Shared by me**.

## The guest account

`BeaconGuest` is created only if you ask. It cannot sign in to the PC. It reaches the folders you share with it, and also any share already open to every account ("Everyone", "Users" or "Authenticated Users"). Beacon names those before it creates the guest.

## For developers

- You need [Rust](https://rustup.rs) (MSVC toolchain), Visual Studio with the C++ tools, and Python 3 for the check script.
- Build: `scripts\build.cmd` makes `dist\Beacon.exe`.
- Test: `py -3 scripts/check.py`. One folder-permission test is manual: add `-- --ignored`.
- Look at the interface in a browser: open `features/beacon/mock.html?screen=browse` (sample data only).

## License

[MIT](LICENSE). Free to use, change and share. It comes with no warranty.
