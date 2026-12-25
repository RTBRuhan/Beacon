//! The normal-rights side of the helper: one Windows permission prompt per batch.

use std::fs::File;
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::time::{Duration, Instant};

use windows::core::{Owned, PCWSTR};
use windows::Win32::Foundation::{
    ERROR_CANCELLED, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, HANDLE, WAIT_OBJECT_0,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, SetNamedPipeHandleState, PIPE_NOWAIT,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::Threading::{GetProcessId, WaitForSingleObject};
use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

use crate::elevated::guest::random_bytes;
use crate::pipe::{read_message, write_message, PIPE_PREFIX};
use crate::protocol::{Reply, Request, MAX_MESSAGE};
use crate::winutil::{current_user_sid, wide, LocalMem};

pub enum BrokerError {
    /// The person said no to the Windows prompt. Nothing changed.
    Cancelled,
    Failed(String),
}

impl From<windows::core::Error> for BrokerError {
    fn from(error: windows::core::Error) -> Self {
        BrokerError::Failed(error.message())
    }
}

impl From<String> for BrokerError {
    fn from(message: String) -> Self {
        BrokerError::Failed(message)
    }
}

fn lost(error: std::io::Error) -> BrokerError {
    BrokerError::Failed(format!(
        "Lost contact with the helper ({error}). Check Shared by me to see what changed."
    ))
}

fn random_pipe_name() -> Result<String, String> {
    let mut token = [0u8; 16];
    random_bytes(&mut token)?;
    Ok(token.iter().fold(PIPE_PREFIX.to_string(), |name, byte| name + &format!("{byte:02x}")))
}

/// A one-use pipe that only this user and administrators can open, from this PC only.
fn create_pipe(name: &str) -> Result<File, BrokerError> {
    let sddl = wide(&format!("D:P(A;;GA;;;BA)(A;;GA;;;{})", current_user_sid()?));
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )?;
    }
    let _memory = LocalMem(descriptor.0);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: false.into(),
    };
    let name = wide(name);
    let handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(name.as_ptr()),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            // Non-blocking only while waiting, so a helper that dies cannot hang us.
            PIPE_TYPE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            MAX_MESSAGE as u32,
            MAX_MESSAGE as u32,
            0,
            Some(&attributes),
        )
    };
    if handle.is_invalid() {
        return Err(windows::core::Error::from_win32().into());
    }
    // `File` takes ownership and closes the handle.
    Ok(unsafe { File::from_raw_handle(handle.0 as RawHandle) })
}

fn start_helper(pipe_name: &str) -> Result<Owned<HANDLE>, BrokerError> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let (verb, file) = (wide("runas"), wide(&exe.to_string_lossy()));
    let parameters = wide(&format!("--elevated {pipe_name}"));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(parameters.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    if let Err(error) = unsafe { ShellExecuteExW(&mut info) } {
        return Err(if error.code() == ERROR_CANCELLED.to_hresult() {
            BrokerError::Cancelled
        } else {
            error.into()
        });
    }
    Ok(unsafe { Owned::new(info.hProcess) })
}

/// Waits for the helper to connect, and makes sure it is the helper.
fn accept(pipe: HANDLE, helper: HANDLE) -> Result<(), BrokerError> {
    const POLL_MS: u32 = 50;
    const PATIENCE: Duration = Duration::from_secs(30);
    let started = Instant::now();
    loop {
        match unsafe { ConnectNamedPipe(pipe, None) } {
            Ok(()) => {}
            Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => break,
            Err(e) if e.code() == ERROR_PIPE_LISTENING.to_hresult() => {}
            Err(e) => return Err(e.into()),
        }
        if unsafe { WaitForSingleObject(helper, POLL_MS) } == WAIT_OBJECT_0 || started.elapsed() > PATIENCE {
            return Err(BrokerError::Failed("The helper did not start. Nothing was changed.".into()));
        }
    }
    let mut client = 0;
    unsafe { GetNamedPipeClientProcessId(pipe, &mut client)? };
    if client != unsafe { GetProcessId(helper) } {
        return Err(BrokerError::Failed("Another program tried to take the helper's place.".into()));
    }
    unsafe { SetNamedPipeHandleState(pipe, Some(&PIPE_WAIT), None, None)? };
    Ok(())
}

pub fn run(request: &Request) -> Result<Reply, BrokerError> {
    let name = random_pipe_name()?;
    let mut pipe = create_pipe(&name)?;
    let helper = start_helper(&name)?;
    accept(HANDLE(pipe.as_raw_handle() as _), *helper)?;
    let body = serde_json::to_vec(request).map_err(|e| e.to_string())?;
    write_message(&mut pipe, &body).map_err(lost)?;
    let answer = read_message(&mut pipe).map_err(lost)?;
    serde_json::from_slice(&answer).map_err(|e| BrokerError::Failed(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elevated::{caller_sid, connect};
    use windows::Win32::System::Threading::GetCurrentProcess;

    // Both ends live in this test process: the real pipe, permissions and identity checks,
    // without a permission prompt and without performing any operation.
    #[test]
    fn helper_and_window_can_talk_over_the_private_pipe() {
        let name = random_pipe_name().unwrap();
        let mut server = create_pipe(&name).map_err(|_| "pipe").unwrap();
        let client_name = name.clone();
        let helper = std::thread::spawn(move || {
            let mut pipe = connect(&client_name).unwrap();
            let sid = caller_sid(HANDLE(pipe.as_raw_handle() as _)).unwrap();
            let request = read_message(&mut pipe).unwrap();
            write_message(&mut pipe, &request).unwrap();
            sid
        });
        accept(HANDLE(server.as_raw_handle() as _), unsafe { GetCurrentProcess() }).map_err(|_| "accept").unwrap();
        write_message(&mut server, b"ping").unwrap();
        assert_eq!(read_message(&mut server).unwrap(), b"ping");
        assert_eq!(helper.join().unwrap(), current_user_sid().unwrap());
    }
}
