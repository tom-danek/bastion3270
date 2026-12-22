//! Native desktop entry point for `bastion3270-gui`.
//!
//! ```text
//! bastion3270-gui [--profiles <file>] [--profile <name>] [--connect] [--tab]
//! ```
//!
//! Profiles and the diagnostics log live in the per-user directories of the platform
//! (see [`bastion3270_gui::storage`]); `--profiles` uses another catalog file instead.
//! When an instance is already running for the same profile catalog on Unix/macOS, a second
//! invocation forwards `--profile` / `--connect` / `--tab` to it over a per-user Unix domain
//! socket and exits so all windows stay grouped under one application.

// Release builds on Windows are GUI applications: no console window opens next to the client.
// Diagnostics then go only to the log file. Debug builds keep the console for development.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Mutex;

use bastion3270_gui::icon;
use bastion3270_gui::instance::{
    socket_path_for_profiles, try_send_to_running, OpenRequest, SingleInstanceServer,
};
use bastion3270_gui::storage::{open_log, AppDirs, ProfileStore, LOG_FILE, PROFILES_FILE};
use bastion3270_gui::Bastion3270GuiApp;
use tracing_subscriber::fmt::writer::{BoxMakeWriter, MakeWriterExt};

const USAGE: &str =
    "usage: bastion3270-gui [--profiles <file>] [--profile <name>] [--connect] [--tab]";

#[derive(Debug, Default, PartialEq, Eq)]
struct CliArgs {
    profiles: Option<PathBuf>,
    profile: Option<String>,
    connect: bool,
    tab: bool,
}

fn main() -> ExitCode {
    let cli = match parse_cli_args(std::env::args_os().skip(1)) {
        Ok(args) => args,
        Err(msg) => {
            eprintln!("{msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    let dirs = AppDirs::from_env();
    let profiles_path = cli
        .profiles
        .map(resolve_cli_path)
        .or_else(|| dirs.as_ref().map(|d| d.config.join(PROFILES_FILE)));

    let socket_path = socket_path_for_profiles(
        dirs.as_ref().map(|d| d.config.as_path()),
        profiles_path.as_deref(),
    );
    let open_request = OpenRequest {
        profile: cli.profile.clone(),
        connect: cli.connect,
        in_tab: cli.tab,
    };
    if try_send_to_running(&socket_path, &open_request) {
        return ExitCode::SUCCESS;
    }

    let log_path = dirs.as_ref().map(|d| d.logs.join(LOG_FILE));
    let log_error = init_logging(log_path.as_deref());
    if let Some(err) = &log_error {
        tracing::warn!(%err, "diagnostics log file not available, logging to stderr only");
    }

    let (_instance_server, open_rx) = match SingleInstanceServer::bind(socket_path) {
        Ok((server, rx)) => (Some(server), Some(rx)),
        Err(err) => {
            tracing::warn!(%err, "single-instance IPC socket unavailable");
            (None, None)
        }
    };

    let app = match Bastion3270GuiApp::new() {
        Ok(app) => app,
        Err(err) => {
            tracing::error!(%err, "failed to initialize the bastion3270-gui runtime");
            return ExitCode::from(1);
        }
    };
    let mut app = if let Some(path) = profiles_path {
        let opened = ProfileStore::open(path);
        if let Some(notice) = &opened.notice {
            tracing::warn!(target: "bastion3270_gui::profiles", "{notice}");
        }
        app.with_profiles(opened, log_path.filter(|_| log_error.is_none()))
    } else {
        tracing::warn!("no per-user directory in the environment; profiles are not saved");
        app
    };
    if let Some(rx) = open_rx {
        app = app.with_open_requests(rx);
    }

    let can_connect = match cli.profile.as_deref() {
        Some(name) => app.select_profile_by_name(name),
        None => true,
    };
    if cli.connect && can_connect {
        app.connect_selected_profile();
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_title(app.window_title())
        .with_app_id(icon::APP_ID)
        .with_inner_size([1024.0, 680.0])
        .with_min_inner_size([400.0, 280.0]);
    if let Some(icon) = icon::app_icon() {
        viewport = viewport.with_icon(icon);
    }

    let native_options = eframe::NativeOptions {
        viewport,
        ..eframe::NativeOptions::default()
    };

    match eframe::run_native(
        "bastion3270",
        native_options,
        Box::new(|_cc| Ok(Box::new(app))),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(%err, "bastion3270-gui exited with an error");
            ExitCode::from(1)
        }
    }
}

/// Diagnostics go to stderr and, when it can be opened, to the log file of this run.
/// The level comes from `RUST_LOG` (default `warn`; `RUST_LOG=bastion3270_gui=debug` shows
/// mouse and clipboard handling). Returns why the log file is not used, if it is not.
fn init_logging(log_path: Option<&std::path::Path>) -> Option<String> {
    let (writer, error) = match log_path.map(open_log) {
        Some(Ok(file)) => (
            BoxMakeWriter::new(std::io::stderr.and(Mutex::new(file))),
            None,
        ),
        Some(Err(err)) => (BoxMakeWriter::new(std::io::stderr), Some(err.to_string())),
        None => (
            BoxMakeWriter::new(std::io::stderr),
            Some("no per-user directory in the environment".to_string()),
        ),
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        // Plain text: the same lines go to a file, where colour codes would be noise.
        .with_ansi(false)
        .with_writer(writer)
        .init();
    error
}

fn resolve_cli_path(path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path
    }
}

/// Parses desktop CLI flags. Anything unrecognized or duplicated is an error, never ignored.
fn parse_cli_args(mut args: impl Iterator<Item = OsString>) -> Result<CliArgs, String> {
    let mut parsed = CliArgs::default();
    while let Some(arg) = args.next() {
        if arg == "--profiles" {
            match args.next() {
                Some(value) if parsed.profiles.is_none() => {
                    parsed.profiles = Some(PathBuf::from(value));
                }
                Some(_) => return Err("--profiles given more than once".to_string()),
                None => return Err("--profiles needs a file name".to_string()),
            }
        } else if arg == "--profile" {
            match args.next() {
                Some(value) if parsed.profile.is_none() => {
                    let name = value.to_string_lossy().into_owned();
                    if name.trim().is_empty() {
                        return Err("--profile needs a profile name".to_string());
                    }
                    parsed.profile = Some(name);
                }
                Some(_) => return Err("--profile given more than once".to_string()),
                None => return Err("--profile needs a profile name".to_string()),
            }
        } else if arg == "--connect" {
            parsed.connect = true;
        } else if arg == "--tab" {
            parsed.tab = true;
        } else {
            return Err(format!("unknown argument {}", arg.to_string_lossy()));
        }
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> std::vec::IntoIter<OsString> {
        list.iter()
            .map(OsString::from)
            .collect::<Vec<_>>()
            .into_iter()
    }

    #[test]
    fn cli_arguments_are_parsed_and_anything_else_refused() {
        assert_eq!(parse_cli_args(args(&[])), Ok(CliArgs::default()));
        assert_eq!(
            parse_cli_args(args(&[
                "--profiles",
                "team.toml",
                "--profile",
                "KB1A",
                "--connect",
                "--tab",
            ])),
            Ok(CliArgs {
                profiles: Some(PathBuf::from("team.toml")),
                profile: Some("KB1A".to_owned()),
                connect: true,
                tab: true,
            })
        );
        assert!(parse_cli_args(args(&["--profiles"])).is_err());
        assert!(parse_cli_args(args(&["--profiles", "a", "--profiles", "b"])).is_err());
        assert!(parse_cli_args(args(&["--profile"])).is_err());
        assert!(parse_cli_args(args(&["--profile", "   "])).is_err());
        assert!(parse_cli_args(args(&["--profile", "a", "--profile", "b"])).is_err());
        assert!(parse_cli_args(args(&["team.toml"])).is_err());
    }
}
