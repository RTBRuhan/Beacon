//! The "turn off later" scheduled task. It runs Windows' own tools as SYSTEM and
//! never anything from a folder a normal user can write to.

use windows::core::BSTR;
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
use windows::Win32::System::TaskScheduler::{
    ITaskFolder, ITaskService, TaskScheduler, TASK_CREATE_OR_UPDATE, TASK_ENUM_HIDDEN, TASK_LOGON_SERVICE_ACCOUNT,
};
use windows::Win32::System::Variant::VARIANT;

use crate::policy::check_share_name;
use crate::winutil::init_com;

pub const PREFIX: &str = "BeaconAutoOff-";

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// "2026-12-24T18:30:00Z" for seconds since 1970 (days-to-date after Howard Hinnant).
pub fn utc_timestamp(seconds: u64) -> String {
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 { month_index + 3 } else { month_index - 9 };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rest / 3600, rest % 3600 / 60, rest % 60)
}

pub fn task_name(share: &str) -> Result<String, String> {
    check_share_name(share).map_err(str::to_string)?;
    Ok(format!("{PREFIX}{share}"))
}

/// The task definition: stop the share at `at`, then delete the task itself.
pub fn task_xml(share: &str, system32: &str, at: u64) -> Result<String, String> {
    let task = task_name(share)?;
    let action = |program: &str, arguments: String| {
        format!(
            "<Exec><Command>{}</Command><Arguments>{}</Arguments></Exec>",
            escape(&format!(r"{system32}\{program}")),
            escape(&arguments)
        )
    };
    Ok(format!(
        concat!(
            r#"<?xml version="1.0" encoding="UTF-16"?>"#,
            r#"<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">"#,
            "<RegistrationInfo><Description>Beacon: turns off a shared folder at the chosen time.</Description></RegistrationInfo>",
            "<Triggers><TimeTrigger><StartBoundary>{start}</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>",
            r#"<Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>"#,
            "<Settings><StartWhenAvailable>true</StartWhenAvailable>",
            "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
            "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><Enabled>true</Enabled></Settings>",
            r#"<Actions Context="Author">{stop}{remove}</Actions></Task>"#
        ),
        start = utc_timestamp(at),
        stop = action("net.exe", format!(r#"share "{share}" /delete /y"#)),
        remove = action("schtasks.exe", format!(r#"/delete /tn "{task}" /f"#)),
    ))
}

fn root_folder() -> Result<ITaskFolder, String> {
    init_com();
    let empty = VARIANT::default();
    unsafe {
        let service: ITaskService =
            CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER).map_err(|e| e.message())?;
        service.Connect(&empty, &empty, &empty, &empty).map_err(|e| e.message())?;
        service.GetFolder(&BSTR::from("\\")).map_err(|e| e.message())
    }
}

pub fn register(share: &str, xml: &str) -> Result<String, String> {
    let name = task_name(share)?;
    let empty = VARIANT::default();
    let system = VARIANT::from(BSTR::from("SYSTEM"));
    unsafe {
        root_folder()?
            .RegisterTask(
                &BSTR::from(name.as_str()),
                &BSTR::from(xml),
                TASK_CREATE_OR_UPDATE.0,
                &system,
                &empty,
                TASK_LOGON_SERVICE_ACCOUNT,
                &empty,
            )
            .map_err(|e| format!("Could not set the turn-off timer: {}", e.message()))?;
    }
    Ok(name)
}

fn our_tasks(folder: &ITaskFolder) -> Result<Vec<String>, String> {
    let read = || -> windows::core::Result<Vec<String>> {
        unsafe {
            let tasks = folder.GetTasks(TASK_ENUM_HIDDEN.0)?;
            let mut names = Vec::new();
            for index in 1..=tasks.Count()? {
                let name = tasks.get_Item(&VARIANT::from(index))?.Name()?.to_string();
                if name.starts_with(PREFIX) {
                    names.push(name);
                }
            }
            Ok(names)
        }
    };
    read().map_err(|e| e.message())
}

/// Removes the timer of one share, or of every share when `share` is `None`.
pub fn remove(share: Option<&str>) -> Result<(), String> {
    let folder = root_folder()?;
    let wanted = match share {
        // A share made elsewhere may have a name Beacon never uses; it has no timer of ours.
        Some(share) => match task_name(share) {
            Ok(name) => Some(name.to_lowercase()),
            Err(_) => return Ok(()),
        },
        None => None,
    };
    for name in our_tasks(&folder)? {
        if wanted.as_ref().is_none_or(|w| *w == name.to_lowercase()) {
            unsafe { folder.DeleteTask(&BSTR::from(name.as_str()), 0) }.map_err(|e| e.message())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_are_correct() {
        assert_eq!(utc_timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc_timestamp(951_827_696), "2000-02-29T12:34:56Z");
        assert_eq!(utc_timestamp(1_798_113_599), "2026-12-24T11:59:59Z");
    }

    #[test]
    fn task_runs_only_windows_tools_with_the_name_quoted() {
        let xml = task_xml("Tom & Jerry's", r"C:\Windows\System32", 0).unwrap();
        assert!(xml.contains(r"<Command>C:\Windows\System32\net.exe</Command>"));
        assert!(xml.contains("share &quot;Tom &amp; Jerry&apos;s&quot; /delete /y"));
        assert!(xml.contains("<UserId>S-1-5-18</UserId>"));
        assert_eq!(xml.matches("<Exec>").count(), 2);
        assert!(!xml.to_lowercase().contains("beacon.exe"));
    }

    // Task Scheduler parses the definition in memory; nothing is registered.
    #[test]
    fn task_scheduler_accepts_the_definition() {
        init_com();
        let empty = VARIANT::default();
        let xml = task_xml("Family Photos & more", r"C:\Windows\System32", 1_798_113_599).unwrap();
        unsafe {
            let service: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER).unwrap();
            service.Connect(&empty, &empty, &empty, &empty).unwrap();
            service.NewTask(0).unwrap().SetXmlText(&BSTR::from(xml.as_str())).unwrap();
        }
    }

    #[test]
    fn unsafe_names_never_reach_a_task() {
        for bad in ["a\" /grant", "x$(Arg0)", "%TEMP%", r"a\b", ""] {
            assert!(task_xml(bad, "s", 0).is_err(), "{bad:?}");
        }
    }
}
