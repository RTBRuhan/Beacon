// No console window behind the app in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use windows::Win32::System::LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32};

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    if let [_, flag, pipe] = arguments.as_slice() {
        if flag == "--elevated" {
            // As administrator, load DLLs only from Windows, never from beside the program.
            if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }.is_err() {
                std::process::exit(1);
            }
            std::process::exit(beacon_lib::elevated::run(pipe));
        }
    }
    beacon_lib::app::run();
}
