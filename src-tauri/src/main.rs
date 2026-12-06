#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use pkimgr_catalog::{Catalog, Collection};
use tauri::{AppHandle, State};
use tauri_plugin_dialog::DialogExt;

#[tauri::command]
fn list_collections<'a>(catalog: State<'a, Catalog>) -> &'a [Collection] {
    catalog.inner().collections()
}

#[tauri::command]
async fn save_download(
    app: AppHandle,
    catalog: State<'_, Catalog>,
    collection_id: String,
    id: String,
) -> Result<bool, String> {
    let download = catalog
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

fn main() {
    let catalog = Catalog::load().expect("The bundled certificate catalog must be valid");
    tauri::Builder::default()
        .manage(catalog)
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![list_collections, save_download])
        .run(tauri::generate_context!())
        .expect("Could not run PKIMGR");
}
