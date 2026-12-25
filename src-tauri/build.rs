fn main() {
    // Imported DLLs come only from System32, so a file planted beside Beacon.exe is never loaded.
    println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    let windows = tauri_build::WindowsAttributes::new().app_manifest(include_str!("beacon.manifest"));
    tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows)).expect("tauri build failed");
}
