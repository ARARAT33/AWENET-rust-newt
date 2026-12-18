use std::{
    process::{Child, Command, Stdio},
    sync::Mutex,
};

#[cfg(not(target_os = "android"))]
use tauri::Manager;

/// Owns the local node process for the lifetime of the desktop application.
/// Keeping the Child handle prevents the node from becoming an unmanaged
/// background process and lets the app shut it down cleanly on exit.
#[cfg(not(target_os = "android"))]
struct NodeProcess(Mutex<Option<Child>>);

#[cfg(not(target_os = "android"))]
fn start_node(app: &tauri::AppHandle) -> Option<Child> {
    let resource_dir = app.path().resource_dir().ok()?;
    let bin_dir = resource_dir.join("binaries");
    let entries = std::fs::read_dir(&bin_dir).ok()?;

    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|value| value.to_str()).unwrap_or("");
        if !name.starts_with("awe-node") {
            continue;
        }

        let mut command = Command::new(&path);
        command
            .current_dir(&resource_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        // The node's default command starts the complete local product:
        // local API/UI listener plus the configured node services.
        return command.spawn().ok();
    }

    None
}

#[cfg(not(target_os = "android"))]
fn stop_node(app: &tauri::AppHandle) {
    if let Some(state) = app.try_state::<NodeProcess>() {
        if let Ok(mut child) = state.0.lock() {
            if let Some(mut process) = child.take() {
                // A node that has already exited is harmless; otherwise
                // terminate the child owned by this desktop application.
                if process.try_wait().ok().flatten().is_none() {
                    let _ = process.kill();
                }
                let _ = process.wait();
            }
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default();

    #[cfg(not(target_os = "android"))]
    let builder = builder.setup(|app| {
        let child = start_node(app.handle());
        app.manage(NodeProcess(Mutex::new(child)));
        Ok(())
    });

    let app = builder
        .build(tauri::generate_context!())
        .expect("error while building AWEp2P");

    #[cfg(not(target_os = "android"))]
    app.run(|handle, event| {
        if matches!(event, tauri::RunEvent::Exit) {
            stop_node(handle);
        }
    });

    #[cfg(target_os = "android")]
    app.run(|_, _| {});
}
