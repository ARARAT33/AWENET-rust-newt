use std::{
    net::{SocketAddr, TcpStream},
    process::{Child, Command, Stdio},
    sync::Mutex,
    thread,
    time::Duration,
};

#[cfg(not(target_os = "android"))]
use tauri::Manager;

#[cfg(not(target_os = "android"))]
const NODE_UI_ADDR: SocketAddr = SocketAddr::from(([127, 0, 0, 1], 41800));

/// Owns the node child when this desktop process started it.
/// An already-running local node is reused and is not terminated on exit.
#[cfg(not(target_os = "android"))]
struct NodeProcess(Mutex<Option<Child>>);

#[cfg(not(target_os = "android"))]
fn node_is_listening() -> bool {
    TcpStream::connect_timeout(&NODE_UI_ADDR, Duration::from_millis(150)).is_ok()
}

#[cfg(not(target_os = "android"))]
fn start_node(app: &tauri::AppHandle) -> Result<Option<Child>, String> {
    // Reuse an existing local node rather than starting a second instance
    // that would collide with the fixed local API/UI port.
    if node_is_listening() {
        return Ok(None);
    }

    let resource_dir = app
        .path()
        .resource_dir()
        .map_err(|error| format!("cannot locate AWENET application resources: {error}"))?;
    let bin_dir = resource_dir.join("binaries");
    let entries = std::fs::read_dir(&bin_dir)
        .map_err(|error| format!("cannot locate bundled awe-node binary: {error}"))?;

    let executable = entries
        .flatten()
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .and_then(|value| value.to_str())
                .is_some_and(|name| name.starts_with("awe-node"))
        })
        .ok_or_else(|| "bundled awe-node executable is missing".to_string())?;

    let mut child = Command::new(&executable)
        .current_dir(&resource_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("cannot start local AWENET node: {error}"))?;

    // The WebView opens the node-served UI on the same origin as its API.
    // Wait until the listener is accepting connections before the window
    // navigates there, avoiding a startup race that previously left a blank
    // or disconnected desktop shell.
    for _ in 0..60 {
        if node_is_listening() {
            return Ok(Some(child));
        }
        if let Some(status) = child
            .try_wait()
            .map_err(|error| format!("cannot inspect AWENET node process: {error}"))?
        {
            return Err(format!("AWENET node exited during startup: {status}"));
        }
        thread::sleep(Duration::from_millis(100));
    }

    let _ = child.kill();
    let _ = child.wait();
    Err("AWENET node did not open its local UI/API listener within 6 seconds".to_string())
}

#[cfg(not(target_os = "android"))]
fn stop_node(app: &tauri::AppHandle) {
    if let Some(state) = app.try_state::<NodeProcess>() {
        if let Ok(mut child) = state.0.lock() {
            if let Some(mut process) = child.take() {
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
        let child = start_node(app.handle())
            .map_err(std::io::Error::other)?;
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
