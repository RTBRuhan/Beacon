//! The short-lived administrator helper: `beacon.exe --elevated <pipe>`.
//! It reads one request from the pipe, performs it, answers, and exits.

pub mod folder;
pub mod guest;
pub mod held;
mod operations;
pub mod share;
pub mod task;

use std::fs::File;
use std::os::windows::io::{FromRawHandle, RawHandle};

use windows::core::{Owned, PCWSTR, PWSTR};
use windows::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_MODE, OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::pipe::{is_pipe_name, read_message, write_message};
use crate::protocol::{parse_request, Reply};
use crate::winutil::{from_wide, process_user_sid, wide};

/// Confirms the other end of the pipe is this same program, and returns its user.
pub(crate) fn caller_sid(pipe: HANDLE) -> Result<String, String> {
    unsafe {
        let mut process_id = 0;
        GetNamedPipeServerProcessId(pipe, &mut process_id).map_err(|e| e.message())?;
        let process = Owned::new(
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, process_id).map_err(|e| e.message())?,
        );
        let mut image = vec![0u16; 32 * 1024];
        let mut length = image.len() as u32;
        QueryFullProcessImageNameW(*process, PROCESS_NAME_WIN32, PWSTR(image.as_mut_ptr()), &mut length)
            .map_err(|e| e.message())?;
        let own = std::env::current_exe().map_err(|e| e.to_string())?;
        // Compare the real files, so a substituted drive letter does not matter.
        let real = |path: &std::path::Path| std::fs::canonicalize(path).map_err(|e| e.to_string());
        if real(from_wide(&image).as_ref())? != real(&own)? {
            return Err("The request did not come from Beacon.".into());
        }
        process_user_sid(*process)
    }
}

pub(crate) fn connect(pipe_name: &str) -> Result<File, String> {
    if !is_pipe_name(pipe_name) {
        return Err("Unexpected pipe name.".into());
    }
    let name = wide(pipe_name);
    let handle = unsafe {
        CreateFileW(
            PCWSTR(name.as_ptr()),
            (GENERIC_READ | GENERIC_WRITE).0,
            FILE_SHARE_MODE(0),
            None,
            OPEN_EXISTING,
            // The other side may learn who we are, but may not act as us.
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            None,
        )
    }
    .map_err(|e| e.message())?;
    // `File` takes ownership and closes the handle.
    Ok(unsafe { File::from_raw_handle(handle.0 as RawHandle) })
}

fn serve(pipe_name: &str) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    let mut pipe = connect(pipe_name)?;
    let owner = caller_sid(HANDLE(pipe.as_raw_handle() as _))?;
    let bytes = read_message(&mut pipe).map_err(|e| e.to_string())?;
    let reply = match parse_request(&bytes) {
        Ok(request) => operations::execute(request, &owner),
        Err(error) => Reply { error: Some(error), ..Default::default() },
    };
    let encoded = serde_json::to_vec(&reply).map_err(|e| e.to_string())?;
    write_message(&mut pipe, &encoded).map_err(|e| e.to_string())
}

/// Returns the process exit code.
pub fn run(pipe_name: &str) -> i32 {
    match serve(pipe_name) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}
