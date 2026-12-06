#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use pkimgr_catalog::{Catalog, Collection, WestarcticaCatalog};
use std::path::PathBuf;
use tauri::{AppHandle, State};
use tauri_plugin_dialog::DialogExt;

struct DesktopCatalog {
    catalog: Catalog,
    publication_error: Option<String>,
}

#[tauri::command]
fn list_collections<'a>(state: State<'a, DesktopCatalog>) -> (&'a [Collection], Option<&'a str>) {
    let state = state.inner();
    (
        state.catalog.collections(),
        state.publication_error.as_deref(),
    )
}

#[tauri::command]
async fn save_download(
    app: AppHandle,
    state: State<'_, DesktopCatalog>,
    collection_id: String,
    id: String,
) -> Result<bool, String> {
    let download = state
        .catalog
        .download(&collection_id, &id)
        .ok_or("This download is unavailable.")?;
    let selected = app
        .dialog()
        .file()
        .set_title("Save public certificate")
        .set_file_name(download.filename.as_ref())
        .blocking_save_file();
    let Some(selected) = selected else {
        return Ok(false);
    };
    let path = selected.into_path().map_err(|err| err.to_string())?;
    download
        .save_to(&path)
        .map_err(|err| format!("Could not save the file: {err}"))?;
    Ok(true)
}

fn publication_input() -> Result<Option<(PathBuf, WestarcticaCatalog)>, &'static str> {
    let mut args = std::env::args_os().skip(1);
    let Some(flag) = args.next() else {
        return Ok(None);
    };
    let usage = "Usage: pkimgr [--westarctica-catalog DIRECTORY]";
    let kind = match flag.to_str() {
        Some("--westarctica-catalog") => WestarcticaCatalog::Approved,
        #[cfg(debug_assertions)]
        Some("--westarctica-test-catalog") => WestarcticaCatalog::Test,
        _ => return Err(usage),
    };
    let path = args.next().filter(|path| !path.is_empty()).ok_or(usage)?;
    if args.next().is_some() {
        return Err(usage);
    }
    Ok(Some((path.into(), kind)))
}

fn main() {
    let input = publication_input().unwrap_or_else(|error| {
        eprintln!("{error}");
        std::process::exit(2)
    });
    let load_default = || Catalog::load().expect("The bundled Demo certificate must be valid");
    let (catalog, publication_error) = match input {
        Some((path, kind)) => match Catalog::load_westarctica_directory(&path, kind) {
            Ok(catalog) => (catalog, None),
            Err(error) => (
                load_default(),
                Some(format!("Westarctica publication failed: {error}")),
            ),
        },
        None => (load_default(), None),
    };
    tauri::Builder::default()
        .manage(DesktopCatalog {
            catalog,
            publication_error,
        })
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![list_collections, save_download])
        .run(tauri::generate_context!())
        .expect("Could not run PKIMGR");
}
