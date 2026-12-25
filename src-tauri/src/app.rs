//! The window and the commands it can call. Everything here runs with normal rights.

use serde::Serialize;
use tauri::{Manager, State, WebviewUrl, WebviewWindow, WebviewWindowBuilder};
use windows::core::PCWSTR;
use windows::Win32::Foundation::HWND;
use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

use crate::actions::{self, Action, Outcome};
use crate::discovery::Computer;
use crate::files::{self, Entry, FsError, FsResult, PasteReport};
use crate::paths::Policy;
use crate::sharemap::{self, Affected, Badge};
use crate::store::{Settings, Store};
use crate::system::{self, Connection, Drive, Place, RemoteShares, Safety, ShareOptions, ShareView};
use crate::winutil::{computer_name, wide};

struct AppState {
    store: Store,
    policy: Policy,
}

fn text_error(error: std::io::Error) -> String {
    format!("Beacon could not use its data folder: {error}")
}

#[derive(Serialize)]
struct Start {
    places: Vec<Place>,
    drives: Vec<Drive>,
    settings: Settings,
    computer: String,
}

#[tauri::command(async)]
fn start(state: State<AppState>) -> Result<Start, String> {
    Ok(Start {
        places: system::places(),
        drives: system::drives(),
        settings: state.store.settings().map_err(text_error)?,
        computer: computer_name(),
    })
}

#[derive(Serialize)]
struct Item {
    #[serde(flatten)]
    entry: Entry,
    /// Every share this folder can be seen through; `None` if that could not be checked.
    shares: Option<Vec<Badge>>,
}

#[derive(Serialize)]
struct Folder {
    items: Vec<Item>,
    network: bool,
    shares: Option<Vec<Badge>>,
}

#[tauri::command(async)]
fn list_folder(path: String) -> FsResult<Folder> {
    let entries = files::list(&path)?;
    let network = files::is_network(&path);
    let index = if network { None } else { system::share_index().ok() };
    let folder = system::path_forms(&path);
    let real = folder.last().cloned().unwrap_or_else(|| path.clone());
    let covering = |forms: &[String]| {
        let forms: Vec<&str> = forms.iter().map(String::as_str).collect();
        index.as_ref().map(|shares| sharemap::covering(shares, &forms))
    };
    Ok(Folder {
        network,
        shares: covering(&folder),
        items: entries
            .into_iter()
            .map(|entry| {
                let shares = entry.is_dir.then(|| {
                    if entry.link {
                        covering(&system::path_forms(&entry.path))
                    } else {
                        let inside = format!(r"{}\{}", real.trim_end_matches('\\'), entry.name);
                        covering(&[entry.path.clone(), inside])
                    }
                });
                Item { shares: shares.flatten(), entry }
            })
            .collect(),
    })
}

#[tauri::command(async)]
fn affected_shares(paths: Vec<String>) -> Result<Vec<Affected>, String> {
    system::affected_shares(&paths)
}

#[tauri::command(async)]
fn new_folder(parent: String, name: String) -> FsResult<String> {
    files::new_folder(&parent, &name)
}

#[tauri::command(async)]
fn rename_item(path: String, name: String) -> FsResult<String> {
    files::rename(&path, &name)
}

#[tauri::command(async)]
fn paste_items(sources: Vec<String>, folder: String, cut: bool) -> FsResult<PasteReport> {
    files::paste(&sources, &folder, cut)
}

#[tauri::command(async)]
fn delete_items(paths: Vec<String>, confirmed: bool) -> FsResult<()> {
    files::delete(&paths, confirmed)
}

#[tauri::command(async)]
fn open_item(path: String, confirmed: bool) -> Result<(), FsError> {
    files::open(&path, confirmed)
}

#[tauri::command(async)]
fn list_shares(state: State<AppState>) -> Result<Vec<ShareView>, String> {
    system::share_views(&state.store.ledger().map_err(text_error)?)
}

#[tauri::command(async)]
fn share_options(state: State<AppState>, path: String) -> Result<ShareOptions, String> {
    system::share_options(&path, &state.policy)
}

#[tauri::command(async)]
fn perform(state: State<AppState>, action: Action) -> Result<Outcome, String> {
    actions::perform(&state.store, action)
}

#[tauri::command(async)]
fn safety(state: State<AppState>) -> Result<Safety, String> {
    system::safety(&state.store.ledger().map_err(text_error)?)
}

#[tauri::command(async)]
fn connection() -> Result<Connection, String> {
    system::connection()
}

#[tauri::command(async)]
fn guest_password(state: State<AppState>) -> Result<Option<String>, String> {
    state.store.guest_password().map_err(text_error)
}

#[tauri::command(async)]
fn computers(state: State<AppState>) -> Result<Vec<Computer>, String> {
    system::computers(&state.store.settings().map_err(text_error)?.added_computers)
}

#[tauri::command(async)]
fn computer_shares(host: String) -> Result<RemoteShares, String> {
    system::computer_shares(&host)
}

#[tauri::command(async)]
fn sign_in(window: WebviewWindow, host: String) -> Result<(), String> {
    let handle = window.hwnd().map_err(|e| e.to_string())?;
    system::sign_in(HWND(handle.0), &host)
}

#[tauri::command(async)]
fn save_settings(state: State<AppState>, settings: Settings) -> Result<(), String> {
    if settings.added_computers.iter().any(|h| !crate::discovery::valid_host(h)) {
        return Err("Use a computer name or address, without slashes or spaces.".into());
    }
    state.store.save_settings(&settings).map_err(text_error)
}

fn message_box(text: &str) {
    let (title, text) = (wide("Beacon"), wide(text));
    unsafe { MessageBoxW(None, PCWSTR(text.as_ptr()), PCWSTR(title.as_ptr()), MB_OK | MB_ICONERROR) };
}

fn prepare() -> Result<AppState, String> {
    let app_dir = crate::paths::app_dir()?;
    let policy = Policy::current()?;
    let store = Store::open(&app_dir).map_err(|e| {
        format!("Beacon keeps its settings next to itself and cannot write there ({e}).\n\nMove Beacon.exe into a folder you can write to, then start it again.")
    })?;
    tauri::webview_version().map_err(|_| {
        "Beacon needs the Microsoft Edge WebView2 Runtime, which is missing on this PC.\n\nInstall it from Microsoft, then start Beacon again.".to_string()
    })?;
    Ok(AppState { store, policy })
}

fn open_window(app: &tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    let profile = app.state::<AppState>().store.folder().join("webview");
    WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("Beacon")
        .inner_size(1180.0, 740.0)
        .min_inner_size(860.0, 540.0)
        .data_directory(profile)
        // The window only ever shows Beacon's own pages.
        .on_navigation(|url| url.host_str() == Some("tauri.localhost"))
        .build()?;
    Ok(())
}

pub fn run() {
    let state = match prepare() {
        Ok(state) => state,
        Err(message) => return message_box(&message),
    };
    let result = tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            start,
            list_folder,
            affected_shares,
            new_folder,
            rename_item,
            paste_items,
            delete_items,
            open_item,
            list_shares,
            share_options,
            perform,
            safety,
            connection,
            guest_password,
            computers,
            computer_shares,
            sign_in,
            save_settings
        ])
        .setup(|app| open_window(app))
        .run(tauri::generate_context!());
    if let Err(error) = result {
        message_box(&format!("Beacon could not start: {error}"));
    }
}
