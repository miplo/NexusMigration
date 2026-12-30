// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if std::env::args().nth(1).as_deref() == Some(tauri_app_lib::READER_ARGUMENT) {
        tauri_app_lib::serve_content_reader();
    } else {
        tauri_app_lib::run()
    }
}
