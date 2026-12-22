//! Main `Bastion3270GuiApp` Desktop Application State, Panels, Keypad Toolbar, and `eframe::App` Implementation.

use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use bastion3270_core::{ActionKey, AidKey, AttentionKey, KeyboardState, SafeScreenView};
use bastion3270_net::{ProfileTerminalModel, SessionEvent, SessionState, TlsMode};
use egui::{Color32, Context, Event, Key, KeyboardShortcut, Modifiers, Panel, RichText, Ui, Vec2};

use crate::selection::{selection_text, Selection};
use bastion3270_net::transport::{CertificateRejection, PeerCertificate};

use crate::bridge::GuiSessionBridge;
use crate::canvas::{
    desired_canvas_size, font_size_for_resize, render_terminal_canvas_with_id, TERMINAL_CANVAS_ID,
};
use crate::instance::OpenRequest;
use crate::keymap::{translate_key_event, translate_text_input, GuiKeyAction, KeyboardPreset};
use crate::message::{MessageLevel, StatusMessage};
use crate::oia::{render_oia_bar, OiaStatusModel};
use crate::profile_manager::{ManagerAction, ProfileManager};
use crate::profiles::{ProfileCatalog, SavedProfile};
use crate::storage::{OpenedProfiles, ProfileStore};
use crate::theme::{TerminalColorScheme, TerminalTheme};

/// Duration for which the visual bell / alarm banner stays highlighted in the OIA bar.
const ALARM_FLASH_DURATION: Duration = Duration::from_secs(2);
/// Period of the 3270 blink attribute cycle (`500 ms` on, `500 ms` off).
const BLINK_HALF_PERIOD: Duration = Duration::from_millis(500);
/// Quiet time after the last change of the catalog before it is written (a burst of View menu
/// changes is one write).
const PROFILE_AUTOSAVE_DELAY: Duration = Duration::from_secs(1);
/// Maximum number of concurrent session tabs in one desktop window.
pub const MAX_TABS: usize = 16;
/// Maximum number of native OS windows open inside one `bastion3270-gui` process.
pub const MAX_WINDOWS: usize = 8;

/// App-level actions requested from inside a secondary OS window during its frame.
#[derive(Debug, Default)]
struct WindowRequests {
    open_new_window: bool,
    open_profile_manager: bool,
    quit_app: bool,
    updated_profile: Option<(String, SavedProfile)>,
}

/// An additional native OS window hosted inside the same process (`egui` immediate viewport),
/// so macOS / Windows / Linux group all `bastion3270` windows under one application instance.
#[derive(Debug)]
struct SecondaryWindow {
    id: u64,
    app: Bastion3270GuiApp,
    catalog_generation: u64,
    last_outer_rect: Option<egui::Rect>,
    focus_requested: bool,
}

impl SecondaryWindow {
    fn viewport_id(&self) -> egui::ViewportId {
        egui::ViewportId::from_hash_of(("bastion3270_window", self.id))
    }
}

/// State of a background (non-active) session tab.
///
/// The active tab's fields live directly on [`Bastion3270GuiApp`] and are swapped with an
/// [`InactiveTab`] when switching tabs.
#[derive(Debug)]
struct InactiveTab {
    profile_name: String,
    profile_index: usize,
    theme: TerminalTheme,
    keyboard: KeyboardPreset,
    screen: SafeScreenView,
    oia: OiaStatusModel,
    bridge: GuiSessionBridge,
    status_message: Option<StatusMessage>,
    selection: Option<Selection>,
    drag_anchor: Option<(u16, u16)>,
    untrusted_certificate: Option<UntrustedCertificate>,
    alarm_until: Option<Instant>,
    has_unread: bool,
}

/// Complete desktop application state for `bastion3270-gui`.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct Bastion3270GuiApp {
    /// Saved connection profiles and active selection.
    pub catalog: ProfileCatalog,
    /// Visual theme (color scheme, cursor style, crosshair, zoom).
    pub theme: TerminalTheme,
    /// Active `Enter` vs `Ctrl+Enter` keyboard mode.
    pub keyboard: KeyboardPreset,
    /// Zero-Trust snapshot of the current 3270 screen.
    pub screen: SafeScreenView,
    /// Operator Information Area (OIA) bottom status bar state.
    pub oia: OiaStatusModel,
    /// Non-blocking async bridge to the background Tokio runtime and `SessionCoordinator`.
    pub bridge: GuiSessionBridge,
    /// The profile manager window with its working copy of the profiles, while it is open.
    pub profile_manager: Option<ProfileManager>,
    /// Whether the on-screen 3270 Keypad toolbar (`PF1`..`PF24`, `PA1`..`PA3`, `Clear`, `Reset`) is shown.
    pub show_keypad_bar: bool,
    ///Whether `PF13`..`PF24` bank is shown on the keypad toolbar instead of `PF1`..`PF12`.
    pub keypad_shift_pf13_24: bool,
    /// Message line above the OIA bar (client messages; the session state is in the OIA).
    pub status_message: Option<StatusMessage>,
    /// Whether the Help → About window is open.
    pub show_about: bool,
    /// Whether the Connection & Certificate details window is open.
    pub show_connection_info: bool,
    /// Where the catalog is saved; `None` keeps it in memory only.
    profile_store: Option<ProfileStore>,
    /// The catalog as last written, to notice changes.
    saved_catalog: ProfileCatalog,
    /// When the catalog first differed from [`Self::saved_catalog`].
    profiles_changed_at: Option<Instant>,
    /// Why the last automatic save failed, if it did.
    profile_save_error: Option<String>,
    /// Diagnostics log of this run, shown in Help, About.
    log_path: Option<PathBuf>,
    /// Numeric window identity (`0` for the root OS window, `>= 1` for secondary viewports).
    window_id: u64,
    /// Additional native OS windows hosted in this process (populated only on the root window).
    secondary_windows: Vec<SecondaryWindow>,
    /// Next unique id for [`Self::secondary_windows`].
    next_window_id: u64,
    /// Monotonic counter bumped whenever the shared [`Self::catalog`] changes, so secondary
    /// windows stay in sync with Profile Manager and View-menu edits.
    catalog_generation: u64,
    /// Pending app-level requests produced while rendering a secondary window.
    window_requests: WindowRequests,
    /// Set when the user explicitly chose **Session → Quit** so closing the root viewport exits
    /// the whole application even when secondary windows are open.
    quitting: bool,
    /// Incoming single-instance open requests from secondary CLI invocations (root window only).
    external_requests: Option<mpsc::Receiver<OpenRequest>>,
    /// Set when a single-instance `--tab` request wants the root window brought to the front.
    focus_root_requested: bool,
    /// Last title sent to this viewport via `ViewportCommand::Title`, to avoid redundant commands.
    last_window_title: String,
    /// Timestamp when the last audible/visual alarm (`WCC sound_alarm`) was triggered.
    alarm_until: Option<Instant>,
    /// Start instant used to compute the 500ms blink phase.
    start_instant: Instant,
    /// Rectangle selected with the mouse (copied by Ctrl+C), cleared by a new screen.
    pub selection: Option<Selection>,
    /// Cell where the current mouse drag started.
    drag_anchor: Option<(u16, u16)>,
    /// A host certificate the last connection refused: the trust dialog is open.
    pub untrusted_certificate: Option<UntrustedCertificate>,
    /// When `true`, the OS window is resized on the next frame to match the terminal grid at
    /// `theme.font_size_pt` (on startup, model change, keypad toggle, or explicit zoom).
    resize_window_to_terminal: bool,
    /// Last `(rows, cols)` of the terminal screen, used to detect geometry changes.
    last_grid_dims: (u16, u16),
    /// Last observed window inner size, used to detect user-initiated window resizing.
    last_window_size: Option<Vec2>,
    /// Target window size and remaining frames while waiting for a programmatic `InnerSize`
    /// command to be applied by the window manager.
    pending_programmatic_resize: Option<(Vec2, u8)>,
    /// Timestamp of the last user-initiated window resize, used to snap the window snugly to the
    /// terminal grid once resizing settles.
    user_resized_at: Option<Instant>,
    /// Open session tabs in this window. `tabs.get(active_tab)` is `None` because the active
    /// tab's state lives in the fields of `self`; every other slot holds `Some(InactiveTab)`.
    tabs: Vec<Option<InactiveTab>>,
    /// Zero-based index of the currently visible tab in `tabs`.
    active_tab: usize,
}

/// The trust dialog: which profile's connection refused which certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntrustedCertificate {
    /// Name of the profile the connection was opened with.
    pub profile_name: String,
    /// Why the certificate was refused, and what it says.
    pub rejection: CertificateRejection,
}

impl Bastion3270GuiApp {
    /// Creates a new [`Bastion3270GuiApp`] with default profiles and an initialized Tokio bridge.
    /// Profiles are kept in memory only until [`Self::with_profiles`] attaches a file.
    ///
    /// # Errors
    /// Returns [`bastion3270_net::NetError`] if the background Tokio runtime cannot be created.
    pub fn new() -> Result<Self, bastion3270_net::NetError> {
        let catalog = ProfileCatalog::new();
        let bridge = GuiSessionBridge::new()?;
        let mut app = Self {
            saved_catalog: catalog.clone(),
            catalog,
            theme: TerminalTheme::default(),
            keyboard: KeyboardPreset::default(),
            screen: SafeScreenView::empty(24, 80),
            oia: OiaStatusModel::default(),
            bridge,
            profile_manager: None,
            show_keypad_bar: false,
            keypad_shift_pf13_24: false,
            status_message: None,
            show_about: false,
            show_connection_info: false,
            profile_store: None,
            profiles_changed_at: None,
            profile_save_error: None,
            log_path: None,
            window_id: 0,
            secondary_windows: Vec::new(),
            next_window_id: 1,
            catalog_generation: 0,
            window_requests: WindowRequests::default(),
            quitting: false,
            external_requests: None,
            focus_root_requested: false,
            last_window_title: String::new(),
            alarm_until: None,
            start_instant: Instant::now(),
            selection: None,
            drag_anchor: None,
            untrusted_certificate: None,
            resize_window_to_terminal: true,
            last_grid_dims: (24, 80),
            last_window_size: None,
            pending_programmatic_resize: None,
            user_resized_at: None,
            tabs: vec![None],
            active_tab: 0,
        };
        app.sync_preferences_from_selected_profile();
        Ok(app)
    }

    /// Starts with the catalog loaded from a file and saves it back there: what the profile
    /// manager saves, and what the main window stores in a profile (View menu, a trusted
    /// certificate). See [`ProfileStore`]; `log_path` is only displayed.
    #[must_use]
    pub fn with_profiles(mut self, opened: OpenedProfiles, log_path: Option<PathBuf>) -> Self {
        self.saved_catalog = opened.catalog.clone();
        self.catalog = opened.catalog;
        self.catalog_generation = self.catalog_generation.wrapping_add(1);
        self.profile_store = Some(opened.store);
        self.status_message = opened.notice.map(StatusMessage::warning);
        self.log_path = log_path;
        self.sync_preferences_from_selected_profile();
        self
    }

    /// Creates a secondary OS window hosted in the same process, sharing this window's Tokio
    /// runtime and profile catalog.
    fn new_secondary_window(&self, window_id: u64) -> Self {
        let mut win = Self {
            saved_catalog: self.catalog.clone(),
            catalog: self.catalog.clone(),
            theme: TerminalTheme {
                font_size_pt: self.theme.font_size_pt,
                ..TerminalTheme::default()
            },
            keyboard: KeyboardPreset::default(),
            screen: SafeScreenView::empty(24, 80),
            oia: OiaStatusModel::default(),
            bridge: self.bridge.new_sibling(),
            profile_manager: None,
            show_keypad_bar: self.show_keypad_bar,
            keypad_shift_pf13_24: false,
            status_message: None,
            show_about: false,
            show_connection_info: false,
            profile_store: None,
            profiles_changed_at: None,
            profile_save_error: None,
            log_path: self.log_path.clone(),
            window_id,
            secondary_windows: Vec::new(),
            next_window_id: 1,
            catalog_generation: self.catalog_generation,
            window_requests: WindowRequests::default(),
            quitting: false,
            external_requests: None,
            focus_root_requested: false,
            last_window_title: String::new(),
            alarm_until: None,
            start_instant: Instant::now(),
            selection: None,
            drag_anchor: None,
            untrusted_certificate: None,
            resize_window_to_terminal: true,
            last_grid_dims: (24, 80),
            last_window_size: None,
            pending_programmatic_resize: None,
            user_resized_at: None,
            tabs: vec![None],
            active_tab: 0,
        };
        win.sync_preferences_from_selected_profile();
        win
    }

    /// Attaches a receiver for single-instance [`OpenRequest`]s forwarded from secondary CLI
    /// invocations (e.g. macOS Dock launchers).
    #[must_use]
    pub fn with_open_requests(mut self, rx: mpsc::Receiver<OpenRequest>) -> Self {
        self.external_requests = Some(rx);
        self
    }

    /// Selects a saved profile by name (exact match first, then trimmed ASCII case-insensitive),
    /// syncing UI preferences immediately. Shows a warning and returns `false` if not found.
    pub fn select_profile_by_name(&mut self, name: &str) -> bool {
        let trimmed = name.trim();
        let found = self
            .catalog
            .profiles()
            .iter()
            .position(|p| p.name == name)
            .or_else(|| {
                self.catalog
                    .profiles()
                    .iter()
                    .position(|p| p.name.trim().eq_ignore_ascii_case(trimmed))
            });
        if let Some(idx) = found {
            if self.catalog.select(idx) {
                self.sync_preferences_from_selected_profile();
                return true;
            }
        }
        self.status_message = Some(StatusMessage::warning(format!(
            "Profile '{name}' not found."
        )));
        false
    }

    /// Applies an [`OpenRequest`] received over local IPC (or programmatically), opening either a
    /// new tab in the root window or a new in-process native window and optionally connecting.
    pub fn handle_open_request(&mut self, req: &OpenRequest) {
        if req.in_tab {
            if self.new_tab() {
                let can_connect = match req.profile.as_deref() {
                    Some(name) => self.select_profile_by_name(name),
                    None => true,
                };
                if req.connect && can_connect {
                    self.connect_selected_profile();
                }
            }
            self.focus_root_requested = true;
            return;
        }

        if self.open_new_window() {
            if let Some(win) = self.secondary_windows.last_mut() {
                let can_connect = match req.profile.as_deref() {
                    Some(name) => win.app.select_profile_by_name(name),
                    None => true,
                };
                if req.connect && can_connect {
                    win.app.connect_selected_profile();
                }
            }
        }
    }

    /// Human-readable OS window title reflecting the active tab's profile (and assigned LU).
    #[must_use]
    pub fn window_title(&self) -> String {
        let name = self
            .catalog
            .selected()
            .map(|p| p.name.trim())
            .filter(|n| !n.is_empty());
        match (
            name,
            self.oia.assigned_lu.as_deref().filter(|l| !l.is_empty()),
        ) {
            (Some(profile), Some(lu)) => format!("{profile} [{lu}] — bastion3270"),
            (Some(profile), None) => format!("{profile} — bastion3270"),
            (None, _) => "bastion3270 — TN3270/TN3270E Client".to_owned(),
        }
    }

    /// Total number of open native OS windows in this application instance (always at least `1`).
    #[must_use]
    pub const fn window_count(&self) -> usize {
        1 + self.secondary_windows.len()
    }

    /// Opens a new native `bastion3270` OS window inside the same application process, so the OS
    /// groups all windows together (one Dock icon and native window switching on macOS) while
    /// sharing one Tokio runtime and one profile catalog.
    ///
    /// Returns `false` if [`MAX_WINDOWS`] has already been reached.
    pub fn open_new_window(&mut self) -> bool {
        if self.window_id != 0 {
            self.window_requests.open_new_window = true;
            return true;
        }
        if self.window_count() >= MAX_WINDOWS {
            self.status_message = Some(StatusMessage::warning(format!(
                "Maximum of {MAX_WINDOWS} windows reached."
            )));
            return false;
        }
        let id = self.next_window_id;
        self.next_window_id = self.next_window_id.wrapping_add(1);
        let app = self.new_secondary_window(id);
        self.secondary_windows.push(SecondaryWindow {
            id,
            app,
            catalog_generation: self.catalog_generation,
            last_outer_rect: None,
            focus_requested: true,
        });
        true
    }

    /// Number of open session tabs in this window (always at least `1`).
    #[must_use]
    pub const fn tab_count(&self) -> usize {
        self.tabs.len()
    }

    /// Zero-based index of the currently active session tab.
    #[must_use]
    pub const fn active_tab_index(&self) -> usize {
        self.active_tab
    }

    /// Opens a new disconnected session tab initialized from the currently selected profile
    /// (sharing this window's Tokio runtime) and switches to it.
    ///
    /// Returns `false` if [`MAX_TABS`] has already been reached.
    pub fn new_tab(&mut self) -> bool {
        if self.tabs.len() >= MAX_TABS {
            self.status_message = Some(StatusMessage::warning(format!(
                "Maximum of {MAX_TABS} tabs reached."
            )));
            return false;
        }
        let profile_index = self.catalog.selected_index();
        let selected = self.catalog.selected();
        let profile_name = selected.map_or_else(String::new, |p| p.name.clone());
        let mut theme = TerminalTheme {
            font_size_pt: self.theme.font_size_pt,
            ..TerminalTheme::default()
        };
        let mut keyboard = KeyboardPreset::default();
        let mut oia = OiaStatusModel::default();
        let mut rows = 24u16;
        let mut cols = 80u16;
        if let Some(p) = selected {
            theme.color_scheme = p.color_scheme;
            theme.cursor_style = p.cursor_style;
            theme.crosshair_enabled = p.crosshair_enabled;
            theme.highlight_input_fields = p.highlight_input_fields;
            keyboard = p.keyboard;
            oia.terminal_model = p.connection.terminal_model;
            oia.codepage.clone_from(&p.connection.codepage);
            oia.is_tls = matches!(p.connection.tls_mode, TlsMode::Enabled);
            (rows, cols) = Self::dimensions_for_model(p.connection.terminal_model);
            oia.rows = rows;
            oia.cols = cols;
        }
        let tab = InactiveTab {
            profile_name,
            profile_index,
            theme,
            keyboard,
            screen: SafeScreenView::empty(rows, cols),
            oia,
            bridge: self.bridge.new_sibling(),
            status_message: None,
            selection: None,
            drag_anchor: None,
            untrusted_certificate: None,
            alarm_until: None,
            has_unread: false,
        };
        let was_single = self.tabs.len() == 1;
        let new_idx = self.tabs.len();
        self.tabs.push(Some(tab));
        let switched = self.switch_tab(new_idx);
        if was_single {
            // The tab bar becomes visible at 2+ tabs; refit the window so the canvas keeps its size.
            self.resize_window_to_terminal = true;
        }
        switched
    }

    /// Switches the active view to tab `target`, preserving the previous tab's live session in
    /// the background.
    pub fn switch_tab(&mut self, target: usize) -> bool {
        if target == self.active_tab || target >= self.tabs.len() {
            return false;
        }
        let Some(next) = self.tabs.get_mut(target).and_then(Option::take) else {
            return false;
        };

        let current_profile_index = self.catalog.selected_index();
        let current_profile_name = self
            .catalog
            .selected()
            .map_or_else(String::new, |p| p.name.clone());

        let parked = InactiveTab {
            profile_name: current_profile_name,
            profile_index: current_profile_index,
            theme: std::mem::replace(&mut self.theme, next.theme),
            keyboard: std::mem::replace(&mut self.keyboard, next.keyboard),
            screen: std::mem::replace(&mut self.screen, next.screen),
            oia: std::mem::replace(&mut self.oia, next.oia),
            bridge: std::mem::replace(&mut self.bridge, next.bridge),
            status_message: std::mem::replace(&mut self.status_message, next.status_message),
            selection: std::mem::replace(&mut self.selection, next.selection),
            drag_anchor: std::mem::replace(&mut self.drag_anchor, next.drag_anchor),
            untrusted_certificate: std::mem::replace(
                &mut self.untrusted_certificate,
                next.untrusted_certificate,
            ),
            alarm_until: std::mem::replace(&mut self.alarm_until, next.alarm_until),
            has_unread: false,
        };

        let previous = self.active_tab;
        if let Some(slot) = self.tabs.get_mut(previous) {
            *slot = Some(parked);
        }
        self.active_tab = target;
        self.select_profile_for_tab(&next.profile_name, next.profile_index);
        true
    }

    /// Closes tab `index` and disconnects its session. The last remaining tab cannot be closed
    /// (returns `false`).
    pub fn close_tab(&mut self, index: usize) -> bool {
        if self.tabs.len() <= 1 || index >= self.tabs.len() {
            return false;
        }
        if index == self.active_tab {
            let neighbor = if index + 1 < self.tabs.len() {
                index + 1
            } else {
                index.saturating_sub(1)
            };
            self.switch_tab(neighbor);
        }
        let _removed = self.tabs.remove(index);
        if index < self.active_tab {
            self.active_tab = self.active_tab.saturating_sub(1);
        }
        if self.tabs.len() == 1 {
            // The tab bar hides again when down to one tab; refit the window cleanly.
            self.resize_window_to_terminal = true;
        }
        true
    }

    /// Switches to the next tab (wrapping around).
    pub fn select_next_tab(&mut self) {
        if self.tabs.len() > 1 {
            let next = (self.active_tab + 1) % self.tabs.len();
            self.switch_tab(next);
        }
    }

    /// Switches to the previous tab (wrapping around).
    pub fn select_prev_tab(&mut self) {
        if self.tabs.len() > 1 {
            let prev = if self.active_tab == 0 {
                self.tabs.len().saturating_sub(1)
            } else {
                self.active_tab.saturating_sub(1)
            };
            self.switch_tab(prev);
        }
    }

    fn select_profile_for_tab(&mut self, name: &str, fallback_index: usize) {
        if let Some(idx) = self.catalog.profiles().iter().position(|p| p.name == name) {
            self.catalog.select(idx);
        } else if !self.catalog.is_empty() {
            let clamped = fallback_index.min(self.catalog.len().saturating_sub(1));
            self.catalog.select(clamped);
        }
    }

    /// Removes an informational message (e.g. "Connecting…") once it no longer applies;
    /// warnings and errors stay.
    fn clear_info_message(&mut self) {
        if self
            .status_message
            .as_ref()
            .is_some_and(|m| m.level() == MessageLevel::Info)
        {
            self.status_message = None;
        }
    }

    /// Stores a setting of the main window in the selected profile. While the profile manager
    /// is open, its working copy of that profile gets the same change, so the manager's Save
    /// does not undo it.
    fn update_selected_profile(&mut self, change: impl Fn(&mut SavedProfile)) {
        let index = self.catalog.selected_index();
        let original_name = self.catalog.selected().map(|p| p.name.clone());
        if let Some(profile) = self.catalog.selected_mut() {
            change(profile);
            if self.window_id != 0 {
                if let Some(name) = original_name {
                    self.window_requests.updated_profile = Some((name, profile.clone()));
                }
            }
        }
        if self.window_id == 0 {
            self.catalog_generation = self.catalog_generation.wrapping_add(1);
        }
        if let Some(manager) = &mut self.profile_manager {
            manager.mirror(index, change);
        }
    }

    /// Sets the colour scheme for the session and the selected profile.
    pub fn set_color_scheme(&mut self, scheme: TerminalColorScheme) {
        self.theme.color_scheme = scheme;
        self.update_selected_profile(|p| p.color_scheme = scheme);
    }

    /// Shows or hides the crosshair ruler for the session and the selected profile.
    pub fn set_crosshair(&mut self, on: bool) {
        self.theme.crosshair_enabled = on;
        self.update_selected_profile(|p| p.crosshair_enabled = on);
    }

    /// Highlights input fields (or not) for the session and the selected profile.
    pub fn set_highlight_input_fields(&mut self, on: bool) {
        self.theme.highlight_input_fields = on;
        self.update_selected_profile(|p| p.highlight_input_fields = on);
    }

    /// Opens the profile manager with a working copy of the profiles (no effect if it is
    /// open already).
    pub fn open_profile_manager(&mut self) {
        if self.profile_manager.is_none() {
            self.profile_manager = Some(ProfileManager::open(&self.catalog));
        }
    }

    /// The manager's **Save**: its working copy becomes the catalog, is written to the profile
    /// file, and the window closes. Returns `false` (and keeps the window open) if a profile is
    /// not valid; the window names it.
    pub fn save_profile_manager(&mut self) -> bool {
        let Some(manager) = &self.profile_manager else {
            return false;
        };
        let Ok(catalog) = manager.to_catalog(&self.catalog) else {
            return false;
        };
        self.catalog = catalog;
        self.catalog_generation = self.catalog_generation.wrapping_add(1);
        self.profile_manager = None;
        self.sync_preferences_from_selected_profile();
        self.autosave_profiles(true);
        if self.oia.session_state.is_active() || self.bridge.is_connected() {
            self.status_message = Some(StatusMessage::info(
                "Profiles saved. Connection settings apply to the next connection.",
            ));
        }
        true
    }

    /// The manager's **Cancel**: drops its working copy and closes the window.
    pub fn cancel_profile_manager(&mut self) {
        self.profile_manager = None;
    }

    /// Writes the catalog once it has been unchanged for [`PROFILE_AUTOSAVE_DELAY`]
    /// (or at once with `now`), so a burst of edits is one write.
    fn autosave_profiles(&mut self, now: bool) {
        if self.profile_store.is_none() || self.catalog == self.saved_catalog {
            self.profiles_changed_at = None;
            return;
        }
        let changed_at = *self.profiles_changed_at.get_or_insert_with(Instant::now);
        if !now && changed_at.elapsed() < PROFILE_AUTOSAVE_DELAY {
            return;
        }
        let Some(store) = &self.profile_store else {
            return;
        };
        match store.save(&self.catalog) {
            Ok(()) => {
                self.saved_catalog = self.catalog.clone();
                self.profiles_changed_at = None;
                if let Some(err) = self.profile_save_error.take() {
                    if self
                        .status_message
                        .as_ref()
                        .is_some_and(|m| m.text() == err)
                    {
                        self.status_message = None;
                    }
                }
            }
            Err(err) => {
                let err = format!("Profiles not saved: {err}");
                // Reported once per distinct reason, not on every retry (a dismissed message
                // stays dismissed).
                if self.profile_save_error.as_deref() != Some(err.as_str()) {
                    tracing::warn!(target: "bastion3270_gui::profiles", "{err}");
                    self.status_message = Some(StatusMessage::warning(err.clone()));
                }
                self.profile_save_error = Some(err);
                // Retry after the next quiet period (the user may be fixing the profile).
                self.profiles_changed_at = Some(Instant::now());
            }
        }
    }

    /// Synchronizes theme, crosshair, cursor style, enter mode, and OIA metadata from the
    /// currently selected [`SavedProfile`](crate::profiles::SavedProfile).
    pub fn sync_preferences_from_selected_profile(&mut self) {
        if let Some(selected) = self.catalog.selected() {
            self.theme.color_scheme = selected.color_scheme;
            self.theme.cursor_style = selected.cursor_style;
            self.theme.crosshair_enabled = selected.crosshair_enabled;
            self.theme.highlight_input_fields = selected.highlight_input_fields;
            self.keyboard = selected.keyboard;
            self.oia.terminal_model = selected.connection.terminal_model;
            self.oia.codepage.clone_from(&selected.connection.codepage);
            self.oia.is_tls = matches!(selected.connection.tls_mode, TlsMode::Enabled);

            // When disconnected, reflect the configured profile geometry immediately in the
            // canvas and OIA bar so the user sees changes to the terminal model right away.
            if !self.oia.session_state.is_active() && !self.bridge.is_connected() {
                let (rows, cols) = Self::dimensions_for_model(selected.connection.terminal_model);
                if self.screen.rows() != rows || self.screen.cols() != cols {
                    self.screen = SafeScreenView::empty(rows, cols);
                }
                self.oia.rows = rows;
                self.oia.cols = cols;
            }
        }
    }

    const fn dimensions_for_model(model: ProfileTerminalModel) -> (u16, u16) {
        match model {
            ProfileTerminalModel::Model2 => (24, 80),
            ProfileTerminalModel::Model3 => (32, 80),
            ProfileTerminalModel::Model4 => (43, 80),
            ProfileTerminalModel::Model5 => (27, 132),
            ProfileTerminalModel::Dynamic { rows, cols } => (rows as u16, cols as u16),
        }
    }

    /// Initiates a connection using the currently selected profile.
    pub fn connect_selected_profile(&mut self) {
        self.sync_preferences_from_selected_profile();
        if let Some(selected) = self.catalog.selected().cloned() {
            match selected.validate() {
                Ok(()) => {
                    let (rows, cols) =
                        Self::dimensions_for_model(selected.connection.terminal_model);
                    self.screen = SafeScreenView::empty(rows, cols);
                    self.oia.rows = rows;
                    self.oia.cols = cols;
                    self.oia.cursor_row = 0;
                    self.oia.cursor_col = 0;
                    self.oia.session_state = SessionState::Connecting;
                    self.oia.keyboard_state = KeyboardState::Unlocked;
                    self.oia.connection_info = None;
                    self.status_message = Some(StatusMessage::info(format!(
                        "Connecting to {}:{} ({})...",
                        selected.connection.host, selected.connection.port, selected.name
                    )));
                    self.bridge.connect(selected.connection);
                }
                Err(err) => {
                    self.status_message =
                        Some(StatusMessage::error(format!("Profile error: {err}")));
                }
            }
        }
    }

    /// Trusts the refused certificate of the trust dialog for its profile (stores its SHA-256 as
    /// `pinned_cert_sha256`, saved with the profiles) and connects again.
    pub fn trust_refused_certificate(&mut self) {
        let Some(prompt) = self.untrusted_certificate.take() else {
            return;
        };
        // The selection changed meanwhile: never pin a certificate to another profile.
        if self.catalog.selected().map(|p| p.name.as_str()) != Some(prompt.profile_name.as_str()) {
            return;
        }
        let pin = prompt.rejection.certificate.sha256_hex();
        self.update_selected_profile(|p| p.connection.pinned_cert_sha256 = Some(pin.clone()));
        self.connect_selected_profile();
    }

    /// Disconnects the active session.
    pub fn disconnect_session(&mut self) {
        self.bridge.disconnect();
        self.oia.session_state = SessionState::Disconnected;
        self.oia.keyboard_state = KeyboardState::Unlocked;
        self.oia.connection_info = None;
        self.clear_info_message();
    }

    /// Drains all pending [`SessionEvent`]s from the active tab and every background tab,
    /// updating screen buffers, OIA states, and unread indicators so no bounded channel stalls.
    ///
    /// Returns the total number of events processed across all tabs.
    pub fn process_session_events(&mut self) -> usize {
        let now = Instant::now();
        let active_profile_name = self.catalog.selected().map(|p| p.name.clone());
        let mut total = apply_bridge_events(
            &mut self.bridge,
            &mut self.oia,
            &mut self.screen,
            &mut self.status_message,
            &mut self.selection,
            self.drag_anchor.is_some(),
            &mut self.alarm_until,
            &mut self.untrusted_certificate,
            active_profile_name.as_deref(),
            None,
            now,
        );

        for tab in self.tabs.iter_mut().flatten() {
            let mut unread = tab.has_unread;
            total += apply_bridge_events(
                &mut tab.bridge,
                &mut tab.oia,
                &mut tab.screen,
                &mut tab.status_message,
                &mut tab.selection,
                tab.drag_anchor.is_some(),
                &mut tab.alarm_until,
                &mut tab.untrusted_certificate,
                Some(tab.profile_name.as_str()),
                Some(&mut unread),
                now,
            );
            tab.has_unread = unread;
        }

        for win in &mut self.secondary_windows {
            total += win.app.process_session_events();
        }

        if let Some(rx) = &self.external_requests {
            let mut pending = Vec::new();
            while let Ok(req) = rx.try_recv() {
                pending.push(req);
            }
            for req in pending {
                self.handle_open_request(&req);
            }
        }

        total
    }

    /// Executes a [`GuiKeyAction`] (from hardware keyboard or on-screen 3270 keypad).
    pub fn apply_key_action(&mut self, action: GuiKeyAction) {
        match action {
            GuiKeyAction::Aid(aid) => {
                self.bridge.press_aid(aid);
            }
            GuiKeyAction::Action(act) => {
                self.bridge.send_action(act);
            }
            GuiKeyAction::Attention(key) => {
                self.bridge.press_attention(key);
            }
            GuiKeyAction::Char(ch) => {
                self.bridge.send_char(ch);
            }
            GuiKeyAction::ZoomIn => {
                self.theme.zoom_in();
                self.resize_window_to_terminal = true;
            }
            GuiKeyAction::ZoomOut => {
                self.theme.zoom_out();
                self.resize_window_to_terminal = true;
            }
            GuiKeyAction::ZoomReset => {
                self.theme.reset_zoom();
                self.resize_window_to_terminal = true;
            }
            GuiKeyAction::NewWindow => {
                self.open_new_window();
            }
            GuiKeyAction::NewTab => {
                self.new_tab();
            }
            GuiKeyAction::CloseTab => {
                self.close_tab(self.active_tab);
            }
            GuiKeyAction::SelectTab(idx) => {
                self.switch_tab(idx);
            }
            GuiKeyAction::NextTab => {
                self.select_next_tab();
            }
            GuiKeyAction::PrevTab => {
                self.select_prev_tab();
            }
        }
    }

    /// Renders the complete GUI for the root window, the Profile Manager viewport, and all
    /// secondary OS windows hosted inside this process.
    ///
    /// Pending session events are drained first, so every window shows the latest screen.
    pub fn render_ui(&mut self, ui: &mut Ui) {
        self.process_session_events();
        let ctx = ui.ctx().clone();

        // If the user closes the root window while other windows are still open (not an explicit
        // Quit), keep the application alive by promoting the first secondary window into the root
        // viewport so only the closed window disappears.
        if self.window_id == 0
            && !self.quitting
            && !self.secondary_windows.is_empty()
            && ui.input(|i| i.viewport().close_requested())
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.promote_first_secondary_window(&ctx);
        }

        if self.window_id == 0 && self.focus_root_requested {
            self.focus_root_requested = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }

        self.render_window_contents(ui);

        if self.window_id == 0 {
            self.render_profile_manager(&ctx);
            self.render_secondary_windows(&ctx);
        }
    }

    /// Renders one window's panels, dialogs, and terminal canvas into its own `egui::Ui`.
    fn render_window_contents(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let ctx = &ctx;

        let title = self.window_title();
        if title != self.last_window_title {
            ui.send_viewport_cmd(egui::ViewportCommand::Title(title.clone()));
            self.last_window_title = title;
        }

        // Intercept hardware keyboard input (especially Tab / Shift+Tab, Enter, PF keys, and text)
        // BEFORE rendering any GUI buttons or panels so `egui`'s built-in widget focus navigation
        // does not steal `Tab` to cycle focus across toolbar/keypad buttons.
        // Only the focused OS window processes keyboard input, so typing in one window never
        // leaks into another.
        let canvas_id = egui::Id::unique((TERMINAL_CANVAS_ID, self.window_id));
        let window_focused = ui.input(|i| i.focused);
        let profile_text_input_focused =
            self.profile_manager.is_some() && ctx.egui_wants_keyboard_input();
        if window_focused && !profile_text_input_focused {
            self.capture_keyboard_events(ctx);
        }

        // Menu bar, toolbar, and session tab bar (shown only when 2+ tabs are open)
        let win_id = self.window_id;
        Panel::top(egui::Id::unique(("bastion3270_menu_bar", win_id))).show(ui, |ui| {
            self.render_menu_bar(ui);
        });
        Panel::top(egui::Id::unique(("bastion3270_top_toolbar", win_id))).show(ui, |ui| {
            self.render_top_toolbar(ui);
        });
        if self.tabs.len() > 1 {
            Panel::top(egui::Id::unique(("bastion3270_tab_bar", win_id))).show(ui, |ui| {
                self.render_tab_bar(ui);
            });
        }

        // Optional 3270 function keypad toolbar
        if self.show_keypad_bar {
            Panel::top(egui::Id::unique(("bastion3270_keypad_bar", win_id))).show(ui, |ui| {
                self.render_keypad_bar(ui);
            });
        }

        // Bottom Operator Information Area (OIA) status bar
        Panel::bottom(egui::Id::unique(("bastion3270_oia_bar", win_id))).show(ui, |ui| {
            if render_oia_bar(ui, &self.oia) {
                self.show_connection_info = true;
            }
        });

        // Message line just above the OIA bar (panels added later sit further inside)
        if self
            .status_message
            .as_ref()
            .is_some_and(|m| m.is_expired(Instant::now()))
        {
            self.status_message = None;
        }
        if self.status_message.is_some() {
            Panel::bottom(egui::Id::unique(("bastion3270_message_line", win_id))).show(ui, |ui| {
                self.render_message_line(ui);
            });
        }

        self.render_windows(ctx);

        // Central Terminal Canvas
        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(self.theme.screen_bg())
                    .inner_margin(6.0),
            )
            .show(ui, |ui| {
                self.sync_window_and_font_size(ctx, ui);

                let blink_off =
                    (self.start_instant.elapsed().as_millis() / BLINK_HALF_PERIOD.as_millis()) % 2
                        == 1;

                let interaction = render_terminal_canvas_with_id(
                    ui,
                    &self.screen,
                    &self.theme,
                    blink_off,
                    self.selection,
                    canvas_id,
                );

                if let Some(move_act) = interaction.clicked_cursor_move {
                    self.selection = None;
                    self.drag_anchor = None;
                    self.apply_key_action(GuiKeyAction::Action(move_act));
                }
                if let Some(anchor) = interaction.drag_started_at {
                    self.drag_anchor = Some(anchor);
                    self.selection = Some(Selection::between(anchor, anchor));
                }
                if let (Some(anchor), Some(point)) = (self.drag_anchor, interaction.dragged_to) {
                    self.selection = Some(Selection::between(anchor, point));
                }
                if ui.input(|i| i.pointer.any_released()) {
                    self.drag_anchor = None;
                }
            });

        // Keep keyboard focus locked onto the 3270 terminal canvas (with `lock_focus = true` for
        // `Tab` / `Shift+Tab`) whenever this window is focused and no Profile Manager text field
        // holds focus.
        let profile_text_input_focused_after =
            self.profile_manager.is_some() && ctx.egui_wants_keyboard_input();
        if window_focused && !profile_text_input_focused_after {
            let tab_filter = egui::EventFilter {
                tab: true,
                horizontal_arrows: true,
                vertical_arrows: true,
                escape: true,
            };
            ctx.memory_mut(|m| {
                m.request_focus(canvas_id);
                m.set_focus_lock_filter(canvas_id, tab_filter);
            });
        }
    }

    /// Promotes the first secondary window into the root viewport when the user closes the root
    /// window while other windows are still open.
    fn promote_first_secondary_window(&mut self, ctx: &Context) {
        if self.secondary_windows.is_empty() {
            return;
        }
        let promoted = self.secondary_windows.remove(0);
        let target_profile_name = promoted
            .app
            .catalog
            .selected()
            .map_or_else(String::new, |p| p.name.clone());
        let target_profile_index = promoted.app.catalog.selected_index();

        self.theme = promoted.app.theme;
        self.keyboard = promoted.app.keyboard;
        self.screen = promoted.app.screen;
        self.oia = promoted.app.oia;
        self.bridge = promoted.app.bridge;
        self.show_keypad_bar = promoted.app.show_keypad_bar;
        self.keypad_shift_pf13_24 = promoted.app.keypad_shift_pf13_24;
        self.status_message = promoted.app.status_message;
        self.show_about = promoted.app.show_about;
        self.show_connection_info = promoted.app.show_connection_info;
        self.alarm_until = promoted.app.alarm_until;
        self.selection = promoted.app.selection;
        self.drag_anchor = promoted.app.drag_anchor;
        self.untrusted_certificate = promoted.app.untrusted_certificate;
        self.tabs = promoted.app.tabs;
        self.active_tab = promoted.app.active_tab;
        self.last_grid_dims = promoted.app.last_grid_dims;
        self.last_window_size = promoted.app.last_window_size;
        self.resize_window_to_terminal = false;
        self.pending_programmatic_resize = None;
        self.user_resized_at = None;
        self.select_profile_for_tab(&target_profile_name, target_profile_index);

        if let Some(rect) = promoted.last_outer_rect {
            ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(rect.min));
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(rect.size()));
        }
    }

    /// Renders every secondary OS window as an `egui` immediate viewport inside this process and
    /// applies any app-level actions (New Window, Profiles, Quit, profile edits) they requested.
    fn render_secondary_windows(&mut self, ctx: &Context) {
        let mut windows = std::mem::take(&mut self.secondary_windows);
        let mut open_new_count = 0usize;
        let mut open_profile_manager = false;
        let mut quit_app = false;
        let mut profile_updates: Vec<(String, SavedProfile)> = Vec::new();
        let mut surviving = Vec::with_capacity(windows.len());

        for mut win in windows.drain(..) {
            if win.catalog_generation != self.catalog_generation {
                let selected_name = win
                    .app
                    .catalog
                    .selected()
                    .map_or_else(String::new, |p| p.name.clone());
                let selected_idx = win.app.catalog.selected_index();
                win.app.catalog = self.catalog.clone();
                win.app.select_profile_for_tab(&selected_name, selected_idx);
                win.catalog_generation = self.catalog_generation;
            }

            let vp_id = win.viewport_id();
            let mut builder = egui::ViewportBuilder::default()
                .with_title(win.app.window_title())
                .with_app_id(crate::icon::APP_ID)
                .with_inner_size([1024.0, 680.0])
                .with_min_inner_size([400.0, 280.0]);
            if let Some(icon) = crate::icon::app_icon() {
                builder = builder.with_icon(icon);
            }

            let (closed, outer_rect) = ctx.show_viewport_immediate(vp_id, builder, |ui, class| {
                let closed = class != egui::ViewportClass::EmbeddedWindow
                    && ui.input(|i| i.viewport().close_requested());
                let outer_rect = ui.input(|i| i.viewport().outer_rect);
                win.app.render_window_contents(ui);
                (closed, outer_rect)
            });

            win.last_outer_rect = outer_rect;
            if win.focus_requested {
                ctx.send_viewport_cmd_to(vp_id, egui::ViewportCommand::Focus);
                win.focus_requested = false;
            }

            let req = std::mem::take(&mut win.app.window_requests);
            if req.open_new_window {
                open_new_count += 1;
            }
            if req.open_profile_manager {
                open_profile_manager = true;
            }
            if req.quit_app {
                quit_app = true;
            }
            if let Some(update) = req.updated_profile {
                profile_updates.push(update);
            }

            if !closed {
                surviving.push(win);
            }
        }

        self.secondary_windows = surviving;

        for (name, updated) in profile_updates {
            if let Some(idx) = self.catalog.profiles().iter().position(|p| p.name == name) {
                if let Some(slot) = self.catalog.get_mut(idx) {
                    *slot = updated.clone();
                    self.catalog_generation = self.catalog_generation.wrapping_add(1);
                }
                if let Some(manager) = &mut self.profile_manager {
                    manager.mirror(idx, |p| *p = updated.clone());
                }
            }
        }
        for _ in 0..open_new_count {
            self.open_new_window();
        }
        if open_profile_manager {
            self.show_profile_manager(ctx);
        }
        if quit_app {
            self.quitting = true;
            ctx.send_viewport_cmd_to(egui::ViewportId::ROOT, egui::ViewportCommand::Close);
        }
    }

    /// Synchronizes the OS window size and `theme.font_size_pt`:
    /// - When the terminal grid geometry (`rows × cols`) or explicit zoom changes (or on startup),
    ///   resizes the window to fit the terminal grid snugly.
    /// - When the user resizes the window, scales `theme.font_size_pt` so the terminal grid fills
    ///   the available central panel area.
    fn sync_window_and_font_size(&mut self, ctx: &Context, ui: &mut Ui) {
        let rows = self.screen.rows().max(1);
        let cols = self.screen.cols().max(1);
        if (rows, cols) != self.last_grid_dims {
            self.last_grid_dims = (rows, cols);
            self.resize_window_to_terminal = true;
        }

        let available = ui.available_size();
        let window_size = ctx.content_rect().size();
        // Skip headless tests with unbounded/default rects or tiny collapsed windows.
        if !window_size.x.is_finite()
            || !window_size.y.is_finite()
            || window_size.x > 8000.0
            || window_size.y > 8000.0
            || available.x < 64.0
            || available.y < 64.0
        {
            return;
        }

        if self.resize_window_to_terminal {
            let wanted_canvas = desired_canvas_size(ui, self.theme.font_size_pt, rows, cols);
            let chrome = (window_size - available).max(Vec2::ZERO);
            let target_window = (wanted_canvas + chrome).ceil();
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(target_window));
            self.pending_programmatic_resize = Some((target_window, 8));
            self.last_window_size = Some(window_size);
            self.resize_window_to_terminal = false;
            self.user_resized_at = None;
            return;
        }

        if let Some((target, remaining)) = self.pending_programmatic_resize {
            self.last_window_size = Some(window_size);
            if (window_size - target).length_sq() <= 9.0 || remaining <= 1 {
                self.pending_programmatic_resize = None;
            } else {
                self.pending_programmatic_resize = Some((target, remaining.saturating_sub(1)));
            }
            return;
        }

        if let Some(last_size) = self.last_window_size {
            let delta = window_size - last_size;
            if delta.length_sq() > 4.0 {
                self.last_window_size = Some(window_size);
                self.theme.font_size_pt =
                    font_size_for_resize(ui, available, rows, cols, delta.x.abs(), delta.y.abs());
                self.user_resized_at = Some(Instant::now());
                ctx.request_repaint_after(Duration::from_millis(260));
            } else if let Some(resized_at) = self.user_resized_at {
                if resized_at.elapsed() >= Duration::from_millis(250)
                    && !ui.input(|i| i.pointer.any_down())
                {
                    self.user_resized_at = None;
                    self.resize_window_to_terminal = true;
                    ctx.request_repaint();
                }
            }
        } else {
            self.last_window_size = Some(window_size);
        }
    }

    fn capture_keyboard_events(&mut self, ctx: &Context) {
        let mut actions = Vec::new();
        let keyboard = self.keyboard;
        let mut copy = false;
        let mut pastes = Vec::new();

        // Explicitly consume Tab and Shift+Tab from egui::InputState so egui's internal
        // focus navigation does not cycle focus across toolbar/keypad buttons.
        ctx.input_mut(|input| {
            let ctrl_shift = Modifiers {
                ctrl: true,
                shift: true,
                ..Modifiers::NONE
            };
            let ctrl_only = Modifiers {
                ctrl: true,
                ..Modifiers::NONE
            };
            if input.consume_key(ctrl_shift, egui::Key::Tab) {
                actions.push(GuiKeyAction::PrevTab);
            } else if input.consume_key(ctrl_only, egui::Key::Tab) {
                actions.push(GuiKeyAction::NextTab);
            } else if input.consume_key(egui::Modifiers::SHIFT, egui::Key::Tab) {
                actions.push(GuiKeyAction::Action(ActionKey::BackTab));
            } else if input.consume_key(egui::Modifiers::NONE, egui::Key::Tab) {
                actions.push(GuiKeyAction::Action(ActionKey::Tab));
            }

            for event in &input.events {
                match event {
                    Event::Key {
                        key,
                        pressed: true,
                        repeat,
                        modifiers,
                        ..
                    } => {
                        if *key != egui::Key::Tab {
                            if let Some(act) = translate_key_event(*key, *modifiers, keyboard) {
                                // Never spawn or close multiple tabs/windows on key repeat.
                                let suppress_repeat = matches!(
                                    act,
                                    GuiKeyAction::NewWindow
                                        | GuiKeyAction::NewTab
                                        | GuiKeyAction::CloseTab
                                );
                                if !*repeat || !suppress_repeat {
                                    actions.push(act);
                                }
                            }
                        }
                    }
                    Event::Text(text)
                        if !input.modifiers.ctrl
                            && !input.modifiers.command
                            && !input.modifiers.alt =>
                    {
                        actions.extend(translate_text_input(text));
                    }
                    // Ctrl+C / Ctrl+X (the platform's copy keys): the terminal has nothing to
                    // cut, both copy the selection, or the whole screen without one.
                    Event::Copy | Event::Cut => copy = true,
                    // Ctrl+V: the clipboard text goes through the core's paste rules.
                    Event::Paste(text) => pastes.push(text.clone()),
                    _ => {}
                }
            }
        });

        for act in actions {
            self.apply_key_action(act);
        }
        if copy {
            let text = selection_text(&self.screen, self.selection);
            tracing::debug!(target: "bastion3270_gui::clipboard", chars = text.chars().count(), "copy");
            ctx.copy_text(text);
        }
        for text in pastes {
            tracing::debug!(target: "bastion3270_gui::clipboard", chars = text.chars().count(), "paste");
            self.bridge.paste(text);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn render_top_toolbar(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("bastion3270").strong().monospace());
            ui.separator();

            // Profile selector ComboBox
            let current_name = self
                .catalog
                .selected()
                .map_or_else(|| "Select Profile".to_string(), |p| p.name.clone());

            let mut selected_idx = self.catalog.selected_index();
            let mut changed = false;
            egui::ComboBox::from_id_salt(("profile_selector_combo", self.window_id))
                .selected_text(current_name)
                .width(210.0)
                .show_ui(ui, |ui| {
                    for (idx, p) in self.catalog.profiles().iter().enumerate() {
                        if ui
                            .selectable_value(
                                &mut selected_idx,
                                idx,
                                format!("{} ({}:{})", p.name, p.connection.host, p.connection.port),
                            )
                            .changed()
                        {
                            changed = true;
                        }
                    }
                });
            if changed && self.catalog.select(selected_idx) {
                self.sync_preferences_from_selected_profile();
            }
            if ui
                .button("Profiles…")
                .on_hover_text("Add, edit and delete profiles")
                .clicked()
            {
                self.show_profile_manager(ui.ctx());
            }

            // Connect / Disconnect button
            let is_active = self.oia.session_state.is_active() || self.bridge.is_connected();
            if is_active {
                if ui
                    .button(
                        RichText::new("⏹ Disconnect").color(Color32::from_rgb(0xFF, 0x6B, 0x6B)),
                    )
                    .clicked()
                {
                    self.disconnect_session();
                }
            } else if ui
                .button(
                    RichText::new("▶ Connect")
                        .strong()
                        .color(Color32::from_rgb(0x2E, 0xEB, 0x5A)),
                )
                .clicked()
            {
                self.connect_selected_profile();
            }

            ui.separator();
            let new_win_shortcut = ui
                .ctx()
                .format_shortcut(&KeyboardShortcut::new(Modifiers::COMMAND, Key::N));
            if ui
                .button("+ New Window")
                .on_hover_text(format!(
                    "Open a new window for another session ({new_win_shortcut})"
                ))
                .clicked()
            {
                self.open_new_window();
            }
            let new_tab_shortcut = ui
                .ctx()
                .format_shortcut(&KeyboardShortcut::new(Modifiers::COMMAND, Key::T));
            if ui
                .add_enabled(self.tabs.len() < MAX_TABS, egui::Button::new("+ New Tab"))
                .on_hover_text(format!(
                    "Open a new session tab in this window ({new_tab_shortcut})"
                ))
                .clicked()
            {
                self.new_tab();
            }
        });
    }

    /// Builds the display metadata for every open tab so `render_tab_bar` can draw them without
    /// borrowing `self` mutably while iterating.
    fn collect_tab_summaries(&self) -> Vec<TabSummary> {
        let active_name = self
            .catalog
            .selected()
            .map_or_else(|| "Session".to_owned(), |p| p.name.clone());

        (0..self.tabs.len())
            .map(|idx| {
                if idx == self.active_tab {
                    TabSummary {
                        index: idx,
                        title: format_tab_title(idx, &active_name, self.oia.assigned_lu.as_deref()),
                        dot_color: tab_status_color(&self.oia.session_state, false),
                        has_unread: false,
                        is_active: true,
                    }
                } else if let Some(Some(tab)) = self.tabs.get(idx) {
                    TabSummary {
                        index: idx,
                        title: format_tab_title(
                            idx,
                            &tab.profile_name,
                            tab.oia.assigned_lu.as_deref(),
                        ),
                        dot_color: tab_status_color(&tab.oia.session_state, tab.has_unread),
                        has_unread: tab.has_unread,
                        is_active: false,
                    }
                } else {
                    TabSummary {
                        index: idx,
                        title: format!("{}: Session", idx + 1),
                        dot_color: Color32::from_rgb(0x7F, 0x8C, 0x8D),
                        has_unread: false,
                        is_active: false,
                    }
                }
            })
            .collect()
    }

    /// Tab bar showing every open session tab with connection status, optional LU name,
    /// background activity indicator, close button, and a `+` button to add a new tab.
    fn render_tab_bar(&mut self, ui: &mut Ui) {
        let can_close = self.tabs.len() > 1;
        let can_add = self.tabs.len() < MAX_TABS;
        let summaries = self.collect_tab_summaries();

        let mut switch_to: Option<usize> = None;
        let mut close_idx: Option<usize> = None;
        let mut open_new = false;

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            for tab in summaries {
                let fill = if tab.is_active {
                    ui.visuals().selection.bg_fill.gamma_multiply(0.35)
                } else {
                    ui.visuals().faint_bg_color
                };
                let stroke = if tab.is_active {
                    ui.visuals().selection.stroke
                } else {
                    ui.visuals().widgets.noninteractive.bg_stroke
                };
                egui::Frame::NONE
                    .fill(fill)
                    .stroke(stroke)
                    .corner_radius(4.0)
                    .inner_margin(egui::Margin::symmetric(6, 2))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            let (dot_rect, _) =
                                ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                            ui.painter()
                                .circle_filled(dot_rect.center(), 3.5, tab.dot_color);

                            let mut text = RichText::new(&tab.title);
                            if tab.is_active || tab.has_unread {
                                text = text.strong();
                            }
                            let label_resp = ui.add(
                                egui::Button::new(text)
                                    .frame(false)
                                    .sense(egui::Sense::click()),
                            );
                            if label_resp.clicked() && !tab.is_active {
                                switch_to = Some(tab.index);
                            }
                            if can_close && label_resp.middle_clicked() {
                                close_idx = Some(tab.index);
                            }

                            if can_close
                                && ui
                                    .add(egui::Button::new("×").frame(false).small())
                                    .on_hover_text("Close tab")
                                    .clicked()
                            {
                                close_idx = Some(tab.index);
                            }
                        });
                    });
            }

            let new_tab_shortcut = ui
                .ctx()
                .format_shortcut(&KeyboardShortcut::new(Modifiers::COMMAND, Key::T));
            if ui
                .add_enabled(can_add, egui::Button::new("+").small())
                .on_hover_text(format!("New session tab ({new_tab_shortcut})"))
                .clicked()
            {
                open_new = true;
            }
        });

        if let Some(idx) = close_idx {
            self.close_tab(idx);
        } else if let Some(idx) = switch_to {
            self.switch_tab(idx);
        } else if open_new {
            self.new_tab();
        }
    }

    /// Menu bar: everything that is not needed all the time.
    ///
    /// Shortcuts are only shown where they really work in the terminal (see `keymap`); the
    /// copy and paste entries go through the same clipboard events as the keyboard.
    fn render_menu_bar(&mut self, ui: &mut Ui) {
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("Session", |ui| self.render_session_menu(ui));
            ui.menu_button("Edit", Self::render_edit_menu);
            ui.menu_button("View", |ui| self.render_view_menu(ui));
            ui.menu_button("Help", |ui| {
                if ui.button("About bastion3270").clicked() {
                    self.show_about = true;
                }
            });
        });
    }

    /// Session menu: tabs, new window, connect, choose the profile (only while disconnected), quit.
    fn render_session_menu(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let shortcut = |modifiers, key| ctx.format_shortcut(&KeyboardShortcut::new(modifiers, key));
        if ui
            .add_enabled(
                self.tabs.len() < MAX_TABS,
                egui::Button::new("New Tab").shortcut_text(shortcut(Modifiers::COMMAND, Key::T)),
            )
            .on_hover_text("Open another session tab in this window")
            .clicked()
        {
            self.new_tab();
        }
        if ui
            .add_enabled(
                self.tabs.len() > 1,
                egui::Button::new("Close Tab").shortcut_text(shortcut(Modifiers::COMMAND, Key::W)),
            )
            .on_hover_text("Disconnect and close the current session tab")
            .clicked()
        {
            self.close_tab(self.active_tab);
        }
        if ui
            .add(
                egui::Button::new("New Window").shortcut_text(shortcut(Modifiers::COMMAND, Key::N)),
            )
            .on_hover_text("Open another bastion3270 window for a separate session")
            .clicked()
        {
            self.open_new_window();
        }
        ui.separator();
        let is_active = self.oia.session_state.is_active() || self.bridge.is_connected();
        if ui
            .add_enabled(!is_active, egui::Button::new("Connect"))
            .clicked()
        {
            self.connect_selected_profile();
        }
        if ui
            .add_enabled(is_active, egui::Button::new("Disconnect"))
            .clicked()
        {
            self.disconnect_session();
        }
        ui.separator();
        ui.add_enabled_ui(!is_active, |ui| {
            let mut selected = self.catalog.selected_index();
            let names: Vec<String> = self
                .catalog
                .profiles()
                .iter()
                .map(|p| p.name.clone())
                .collect();
            for (idx, name) in names.into_iter().enumerate() {
                if ui.radio_value(&mut selected, idx, name).clicked()
                    && self.catalog.select(selected)
                {
                    self.sync_preferences_from_selected_profile();
                }
            }
        });
        if ui.button("Profiles…").clicked() {
            self.show_profile_manager(ui.ctx());
        }
        ui.separator();
        if ui.button("Close Window").clicked() {
            ui.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if ui.button("Quit").clicked() {
            if self.window_id == 0 {
                self.quitting = true;
                ui.send_viewport_cmd(egui::ViewportCommand::Close);
            } else {
                self.window_requests.quit_app = true;
            }
        }
    }

    /// Edit menu: the same clipboard events as the keyboard shortcuts.
    fn render_edit_menu(ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let shortcut = |modifiers, key| ctx.format_shortcut(&KeyboardShortcut::new(modifiers, key));
        if ui
            .add(egui::Button::new("Copy").shortcut_text(shortcut(Modifiers::COMMAND, Key::C)))
            .on_hover_text("Selection, or the whole screen without one")
            .clicked()
        {
            ui.send_viewport_cmd(egui::ViewportCommand::RequestCopy);
        }
        if ui
            .add(egui::Button::new("Paste").shortcut_text(shortcut(Modifiers::COMMAND, Key::V)))
            .clicked()
        {
            ui.send_viewport_cmd(egui::ViewportCommand::RequestPaste);
        }
    }

    /// View menu: appearance settings (saved in the selected profile) and zoom.
    fn render_view_menu(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let shortcut = |modifiers, key| ctx.format_shortcut(&KeyboardShortcut::new(modifiers, key));
        ui.menu_button("Color Scheme", |ui| {
            let mut scheme = self.theme.color_scheme;
            for s in TerminalColorScheme::ALL {
                if ui.radio_value(&mut scheme, s, s.label()).clicked() {
                    self.set_color_scheme(scheme);
                }
            }
        });
        let mut crosshair = self.theme.crosshair_enabled;
        if ui.checkbox(&mut crosshair, "Crosshair").changed() {
            self.set_crosshair(crosshair);
        }
        let mut highlight = self.theme.highlight_input_fields;
        if ui
            .checkbox(&mut highlight, "Highlight Input Fields")
            .on_hover_text("Highlight editable (unprotected) 3270 input fields")
            .changed()
        {
            self.set_highlight_input_fields(highlight);
        }
        if ui.checkbox(&mut self.show_keypad_bar, "Keypad").changed() {
            self.resize_window_to_terminal = true;
        }
        ui.separator();
        if ui
            .add(
                egui::Button::new("Zoom In")
                    .shortcut_text(shortcut(Modifiers::COMMAND, Key::Equals)),
            )
            .clicked()
        {
            self.theme.zoom_in();
            self.resize_window_to_terminal = true;
        }
        if ui
            .add(
                egui::Button::new("Zoom Out")
                    .shortcut_text(shortcut(Modifiers::COMMAND, Key::Minus)),
            )
            .clicked()
        {
            self.theme.zoom_out();
            self.resize_window_to_terminal = true;
        }
        if ui
            .add(
                egui::Button::new(format!("Reset Zoom ({}%)", self.theme.zoom_percent()))
                    .shortcut_text(shortcut(Modifiers::COMMAND, Key::Num0)),
            )
            .clicked()
        {
            self.theme.reset_zoom();
            self.resize_window_to_terminal = true;
        }
        ui.separator();
        if ui.button("Connection & Certificate…").clicked() {
            self.show_connection_info = true;
        }
    }

    /// Message line above the OIA bar, with a button to dismiss the message.
    fn render_message_line(&mut self, ui: &mut Ui) {
        let Some(message) = &self.status_message else {
            return;
        };
        let (icon, color) = match message.level() {
            MessageLevel::Info => ("ℹ", Color32::from_rgb(0xA4, 0xB0, 0xBE)),
            MessageLevel::Warning => ("⚠", Color32::from_rgb(0xFF, 0xEA, 0x55)),
            MessageLevel::Error => ("✖", Color32::from_rgb(0xFF, 0x6B, 0x6B)),
        };
        let text = format!("{icon} {}", message.text());
        let mut dismiss = false;
        ui.horizontal(|ui| {
            if ui.small_button("×").on_hover_text("Dismiss").clicked() {
                dismiss = true;
            }
            ui.add(egui::Label::new(RichText::new(text).color(color)).wrap());
        });
        if dismiss {
            self.status_message = None;
        }
    }

    /// Opens the profile manager, or brings its window to the front if it is open.
    fn show_profile_manager(&mut self, ctx: &Context) {
        if self.window_id != 0 {
            self.window_requests.open_profile_manager = true;
            return;
        }
        if self.profile_manager.is_some() {
            ctx.send_viewport_cmd_to(ProfileManager::viewport_id(), egui::ViewportCommand::Focus);
        }
        self.open_profile_manager();
    }

    /// The profile manager in a window of its own (see [`ProfileManager`]), and what the user
    /// decided there. Closing the window is Cancel.
    fn render_profile_manager(&mut self, ctx: &Context) {
        // Taken out of `self` for the frame: the window's closure edits the working copy
        // while `self.catalog` is read.
        let Some(mut manager) = self.profile_manager.take() else {
            return;
        };
        let unsaved = manager.differs_from(&self.catalog);
        let mut window = egui::ViewportBuilder::default()
            .with_title("Profiles — bastion3270")
            .with_app_id(crate::icon::APP_ID)
            .with_inner_size([860.0, 640.0])
            .with_min_inner_size([680.0, 420.0]);
        if let Some(icon) = crate::icon::app_icon() {
            window = window.with_icon(icon);
        }
        let action =
            ctx.show_viewport_immediate(ProfileManager::viewport_id(), window, |ui, class| {
                let closed = class != egui::ViewportClass::EmbeddedWindow
                    && ui.input(|i| i.viewport().close_requested());
                let action = manager.ui(ui, unsaved);
                if closed {
                    Some(ManagerAction::Cancel)
                } else {
                    action
                }
            });
        self.profile_manager = Some(manager);
        match action {
            Some(ManagerAction::Save) => {
                self.save_profile_manager();
            }
            Some(ManagerAction::Cancel) => self.cancel_profile_manager(),
            None => {}
        }
    }

    /// The floating windows that are open (About, Connection & Certificate, the trust dialog).
    fn render_windows(&mut self, ctx: &Context) {
        if self.show_about {
            self.render_about_window(ctx);
        }
        if self.show_connection_info {
            self.render_connection_info_window(ctx);
        }
        if self.untrusted_certificate.is_some() {
            self.render_untrusted_certificate_window(ctx);
        }
    }

    /// View → Connection & Certificate (or clicking the TLS/TCP badge in the OIA bar):
    /// shows the active connection parameters, negotiated TLS version/cipher suite, and
    /// host certificate details.
    fn render_connection_info_window(&mut self, ctx: &Context) {
        let mut open = self.show_connection_info;
        let profile = self.catalog.selected().cloned();
        let conn_info = self
            .oia
            .connection_info
            .clone()
            .or_else(|| self.bridge.connection_info());

        egui::Window::new("Connection & Certificate")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label(RichText::new("Connection").strong());
                egui::Grid::new("connection_details_grid")
                    .num_columns(2)
                    .show(ui, |ui| {
                        if let Some(p) = &profile {
                            ui.label("Profile");
                            ui.label(&p.name);
                            ui.end_row();

                            ui.label("Target");
                            ui.label(format!("{}:{}", p.connection.host, p.connection.port));
                            ui.end_row();
                        }
                        if let Some(peer) = conn_info.as_ref().and_then(|c| c.peer_addr) {
                            ui.label("Remote address");
                            ui.label(peer.to_string());
                            ui.end_row();
                        }
                        ui.label("Status");
                        ui.label(self.oia.protocol_badge());
                        ui.end_row();

                        ui.label("Terminal");
                        ui.label(self.oia.geometry_badge());
                        ui.end_row();

                        if let Some(tls) = conn_info.as_ref().and_then(|c| c.tls.as_ref()) {
                            ui.label("Security");
                            ui.label(
                                RichText::new(format!("{} 🔒", tls.protocol_version))
                                    .color(Color32::from_rgb(0x2E, 0xEB, 0x5A))
                                    .strong(),
                            );
                            ui.end_row();

                            ui.label("Cipher suite");
                            ui.monospace(&tls.cipher_suite);
                            ui.end_row();

                            ui.label("Chain length");
                            ui.label(format!("{} cert(s)", tls.chain_len));
                            ui.end_row();
                        } else {
                            ui.label("Security");
                            let sec_text = if self.oia.session_state.is_active() {
                                if self.oia.is_tls {
                                    "TLS (negotiating)"
                                } else {
                                    "Plain TCP (unencrypted)"
                                }
                            } else {
                                "Not connected"
                            };
                            ui.label(sec_text);
                            ui.end_row();
                        }
                    });

                if let Some(cert) = conn_info
                    .as_ref()
                    .and_then(|c| c.tls.as_ref())
                    .and_then(|t| t.peer_certificate.as_ref())
                {
                    ui.separator();
                    ui.label(RichText::new("Host Certificate").strong());
                    render_certificate_grid(ui, "active_certificate_details_grid", cert);
                    ui.label("SHA-256:");
                    let hex = cert.sha256_hex();
                    ui.monospace(fingerprint_groups(&hex));
                    if ui.button("Copy SHA-256").clicked() {
                        ui.ctx().copy_text(hex);
                    }
                }
            });
        self.show_connection_info = open;
    }

    /// The host's certificate was refused: what it says, why, and the choice to trust it.
    fn render_untrusted_certificate_window(&mut self, ctx: &Context) {
        // A copy: the window's closure must not borrow `self` while the buttons decide.
        let Some(prompt) = self.untrusted_certificate.clone() else {
            return;
        };
        let (rejection, profile_name) = (&prompt.rejection, &prompt.profile_name);
        let cert = &rejection.certificate;
        let mut open = true;
        let (mut trust, mut cancel) = (false, false);
        egui::Window::new("Host certificate not trusted")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(format!("The certificate is {}.", rejection.problem)).strong(),
                );
                ui.label(rejection.problem.hint());
                ui.separator();
                render_certificate_grid(ui, "untrusted_certificate_details", cert);
                ui.label("SHA-256:");
                ui.monospace(fingerprint_groups(&cert.sha256_hex()));
                ui.separator();
                ui.label(format!(
                    "Compare the SHA-256 with the one your mainframe team gives you. Trusting \
                     it accepts exactly this certificate for the profile '{profile_name}', \
                     until the host's certificate changes."
                ));
                ui.horizontal(|ui| {
                    if ui.button("Trust this certificate").clicked() {
                        trust = true;
                    }
                    cancel = ui.button("Cancel").clicked();
                });
            });
        if trust {
            self.trust_refused_certificate();
        } else if cancel || !open {
            self.untrusted_certificate = None;
        }
    }

    /// Help → About: version, licence and where the client keeps its files.
    fn render_about_window(&mut self, ctx: &Context) {
        let mut open = self.show_about;
        egui::Window::new("About bastion3270")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(format!("bastion3270 {}", env!("CARGO_PKG_VERSION"))).strong(),
                );
                ui.label("TN3270 / TN3270E client for IBM z/OS");
                ui.label(format!("License: {}", env!("CARGO_PKG_LICENSE")));
                ui.hyperlink(env!("CARGO_PKG_REPOSITORY"));
                ui.separator();
                match &self.profile_store {
                    Some(store) => {
                        ui.label(format!("Profiles: {}", store.path().display()));
                    }
                    None => {
                        ui.label("Profiles: not saved (start with --profiles <file>)");
                    }
                }
                match &self.log_path {
                    Some(log) => ui.label(format!("Log: {}", log.display())),
                    None => ui.label("Log: stderr only"),
                };
            });
        self.show_about = open;
    }

    fn render_keypad_bar(&mut self, ui: &mut Ui) {
        let mut clicked_action: Option<GuiKeyAction> = None;

        ui.horizontal_wrapped(|ui| {
            // Bank selector PF1..PF12 vs PF13..PF24
            let bank_label = if self.keypad_shift_pf13_24 {
                "PF13–24"
            } else {
                "PF1–12"
            };
            if ui
                .selectable_label(self.keypad_shift_pf13_24, bank_label)
                .on_hover_text("Switch between PF1–PF12 and PF13–PF24")
                .clicked()
            {
                self.keypad_shift_pf13_24 = !self.keypad_shift_pf13_24;
            }
            ui.separator();

            let base: u8 = if self.keypad_shift_pf13_24 { 13 } else { 1 };
            for offset in 0..12u8 {
                let pf_num = base.saturating_add(offset);
                if let Some(aid) = AidKey::pf(pf_num) {
                    if ui.small_button(format!("PF{pf_num}")).clicked() {
                        clicked_action = Some(GuiKeyAction::Aid(aid));
                    }
                }
            }

            ui.separator();
            for pa_num in 1..=3u8 {
                if let Some(aid) = AidKey::pa(pa_num) {
                    if ui.small_button(format!("PA{pa_num}")).clicked() {
                        clicked_action = Some(GuiKeyAction::Aid(aid));
                    }
                }
            }

            ui.separator();
            if ui.small_button("Clear").clicked() {
                clicked_action = Some(GuiKeyAction::Aid(AidKey::Clear));
            }
            if ui
                .small_button(RichText::new("Reset").color(Color32::from_rgb(0xFF, 0x9E, 0x3B)))
                .on_hover_text("Unlock X PROTECTED / X NUMERIC operator lock (Esc / Ctrl+R)")
                .clicked()
            {
                clicked_action = Some(GuiKeyAction::Action(ActionKey::Reset));
            }
            if ui.small_button("Erase EOF").clicked() {
                clicked_action = Some(GuiKeyAction::Action(ActionKey::EraseEof));
            }
            if ui.small_button("Erase Inp").clicked() {
                clicked_action = Some(GuiKeyAction::Action(ActionKey::EraseInput));
            }
            if ui.small_button("Home").clicked() {
                clicked_action = Some(GuiKeyAction::Action(ActionKey::Home));
            }
            ui.separator();
            if ui
                .small_button("Attn")
                .on_hover_text("Interrupt the running host program")
                .clicked()
            {
                clicked_action = Some(GuiKeyAction::Attention(AttentionKey::Attn));
            }
            if ui
                .small_button("SysReq")
                .on_hover_text("System Request")
                .clicked()
            {
                clicked_action = Some(GuiKeyAction::Attention(AttentionKey::SysReq));
            }
            if ui
                .small_button(
                    RichText::new("↩ Enter")
                        .strong()
                        .color(Color32::from_rgb(0x2E, 0xEB, 0x5A)),
                )
                .clicked()
            {
                clicked_action = Some(GuiKeyAction::Aid(AidKey::Enter));
            }
        });

        if let Some(act) = clicked_action {
            self.apply_key_action(act);
        }
    }
}

impl eframe::App for Bastion3270GuiApp {
    /// Runs before every [`Self::ui`] call and also while the window is minimized or occluded
    /// (when `eframe` skips `ui`), so host output is drained even when nothing is drawn and the
    /// bounded session channel never stalls the connection.
    fn logic(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        // The light screen theme gets light window chrome too (as in the web client).
        let wanted = if self.theme.color_scheme == TerminalColorScheme::Light {
            egui::Theme::Light
        } else {
            egui::Theme::Dark
        };
        if ctx.theme() != wanted {
            ctx.set_theme(wanted);
        }
        self.process_session_events();
        self.autosave_profiles(false);
        // Request continuous repaint at ~20Hz while connected or blinking so incoming mainframe
        // screens and cursor blink update smoothly across all open windows.
        ctx.request_repaint_after(Duration::from_millis(50));
        for win in &self.secondary_windows {
            ctx.request_repaint_after_for(Duration::from_millis(50), win.viewport_id());
        }
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.render_ui(ui);
    }

    /// Writes pending profile edits when the window closes (no quiet period to wait for).
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.autosave_profiles(true);
    }
}

/// Summary displayed for one tab in the tab bar.
struct TabSummary {
    index: usize,
    title: String,
    dot_color: Color32,
    has_unread: bool,
    is_active: bool,
}

fn format_tab_title(index: usize, profile_name: &str, assigned_lu: Option<&str>) -> String {
    let base = if profile_name.is_empty() {
        "Session"
    } else {
        profile_name
    };
    let mut title = match assigned_lu {
        Some(lu) if !lu.is_empty() => format!("{}: {base} [{lu}]", index + 1),
        _ => format!("{}: {base}", index + 1),
    };
    if title.chars().count() > 28 {
        title = title.chars().take(25).collect::<String>();
        title.push_str("...");
    }
    title
}

const fn tab_status_color(state: &SessionState, has_unread: bool) -> Color32 {
    if has_unread {
        return Color32::from_rgb(0xFF, 0x9E, 0x3B);
    }
    match state {
        SessionState::Connected3270 => Color32::from_rgb(0x2E, 0xEB, 0x5A),
        SessionState::Connecting | SessionState::Negotiating => Color32::from_rgb(0xFF, 0xEA, 0x55),
        SessionState::Error(_) => Color32::from_rgb(0xFF, 0x6B, 0x6B),
        SessionState::Disconnected => Color32::from_rgb(0x7F, 0x8C, 0x8D),
    }
}

/// Drains pending events from one tab's [`GuiSessionBridge`] and updates its state.
///
/// When `unread` is `Some` (an inactive background tab), host screen updates, alarms, errors,
/// and disconnects mark the tab as having unread activity.
#[allow(clippy::too_many_arguments)]
fn apply_bridge_events(
    bridge: &mut GuiSessionBridge,
    oia: &mut OiaStatusModel,
    screen: &mut SafeScreenView,
    status_message: &mut Option<StatusMessage>,
    selection: &mut Option<Selection>,
    is_dragging: bool,
    alarm_until: &mut Option<Instant>,
    untrusted_certificate: &mut Option<UntrustedCertificate>,
    profile_name: Option<&str>,
    mut unread: Option<&mut bool>,
    now: Instant,
) -> usize {
    let clear_info = |msg: &mut Option<StatusMessage>| {
        if msg
            .as_ref()
            .is_some_and(|m| m.level() == MessageLevel::Info)
        {
            *msg = None;
        }
    };

    let events = bridge.poll_events();
    let count = events.len();
    for event in events {
        match event {
            SessionEvent::StateChanged(state) => {
                oia.session_state = state;
            }
            SessionEvent::NegotiationComplete {
                is_tn3270e,
                assigned_lu,
            } => {
                oia.is_tn3270e = is_tn3270e;
                oia.assigned_lu = assigned_lu;
                oia.session_state = SessionState::Connected3270;
                clear_info(status_message);
            }
            SessionEvent::ScreenUpdated(view) => {
                if !is_dragging {
                    *selection = None;
                }
                oia.rows = view.rows();
                oia.cols = view.cols();
                oia.cursor_row = view.cursor_row();
                oia.cursor_col = view.cursor_col();
                oia.is_formatted = view.is_formatted();
                *screen = view;
                if let Some(flag) = unread.as_deref_mut() {
                    *flag = true;
                }
            }
            SessionEvent::KeyboardStateChanged(kb_state) => {
                oia.keyboard_state = kb_state;
            }
            SessionEvent::Alarm => {
                *alarm_until = Some(now + ALARM_FLASH_DURATION);
                oia.alarm_active = true;
                if let Some(flag) = unread.as_deref_mut() {
                    *flag = true;
                }
            }
            SessionEvent::NvtData(bytes) => {
                let banner = String::from_utf8_lossy(&bytes).trim().to_string();
                if !banner.is_empty() {
                    *status_message = Some(StatusMessage::info(format!("NVT: {banner}")));
                }
            }
            SessionEvent::InsertModeChanged(on) => {
                oia.insert_mode = on;
            }
            // The keyboard indicator already shows what the mode allows (`X -f` in NVT).
            SessionEvent::HostModeChanged(_) => {}
            SessionEvent::Warning(msg) => {
                *status_message = Some(StatusMessage::warning(msg));
            }
            // Shown by the OIA bar (`ERR: …`); a "Connecting…" note is out of date.
            SessionEvent::Error(err) => {
                oia.session_state = SessionState::Error(err);
                oia.connection_info = None;
                clear_info(status_message);
                if let Some(flag) = unread.as_deref_mut() {
                    *flag = true;
                }
            }
            SessionEvent::Disconnected => {
                oia.session_state = SessionState::Disconnected;
                oia.connection_info = None;
                clear_info(status_message);
                if let Some(flag) = unread.as_deref_mut() {
                    *flag = true;
                }
            }
        }
    }

    if oia.session_state.is_active() {
        oia.connection_info = bridge.connection_info();
    }

    if let Some(rejection) = bridge.take_refused_certificate() {
        if let Some(name) = profile_name {
            *untrusted_certificate = Some(UntrustedCertificate {
                profile_name: name.to_owned(),
                rejection,
            });
            if let Some(flag) = unread {
                *flag = true;
            }
        }
    }

    if let Some(deadline) = *alarm_until {
        if now >= deadline {
            *alarm_until = None;
            oia.alarm_active = false;
        }
    }

    count
}

/// Renders a two-column grid of [`PeerCertificate`] fields.
fn render_certificate_grid(ui: &mut Ui, id_salt: &str, cert: &PeerCertificate) {
    let issuer = if cert.issuer == cert.subject {
        format!("{} (self-signed)", cert.issuer)
    } else {
        cert.issuer.clone()
    };
    let names = if cert.names.is_empty() {
        "(none)".to_owned()
    } else {
        cert.names.join(", ")
    };
    egui::Grid::new(id_salt).num_columns(2).show(ui, |ui| {
        for (label, value) in [
            ("Subject", cert.subject.clone()),
            ("Issuer", issuer),
            ("Serial number", cert.serial.clone()),
            ("Public key", cert.public_key.clone()),
            ("Signature", cert.signature_algorithm.clone()),
            ("Valid from", cert.not_before.clone()),
            ("Valid until", cert.not_after.clone()),
            ("Names", names),
        ] {
            ui.label(label);
            ui.label(value);
            ui.end_row();
        }
    });
}

/// A fingerprint in groups of four hex digits, so it can be compared by eye.
fn fingerprint_groups(hex: &str) -> String {
    hex.as_bytes()
        .chunks(4)
        .filter_map(|group| std::str::from_utf8(group).ok())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn secondary_windows_run_in_process_and_promote_on_root_close() {
        let mut app = Bastion3270GuiApp::new().expect("gui app");
        assert_eq!(app.window_count(), 1);

        // Open a second native window inside the same process.
        assert!(app.open_new_window());
        assert_eq!(app.window_count(), 2);

        // Customize window 2, then promote it as if the user closed window 1.
        app.oia.assigned_lu = Some("LU_WIN1".to_owned());
        app.secondary_windows
            .first_mut()
            .expect("window 2")
            .app
            .oia
            .assigned_lu = Some("LU_WIN2".to_owned());
        let ctx = egui::Context::default();
        app.promote_first_secondary_window(&ctx);
        assert_eq!(app.window_count(), 1);
        assert_eq!(app.oia.assigned_lu.as_deref(), Some("LU_WIN2"));

        // Opening up to MAX_WINDOWS succeeds, one more is refused cleanly.
        while app.window_count() < MAX_WINDOWS {
            assert!(app.open_new_window());
        }
        assert_eq!(app.window_count(), MAX_WINDOWS);
        assert!(!app.open_new_window());
        assert!(app.status_message.is_some());

        // Headless render with multiple in-process windows succeeds cleanly.
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| app.render_ui(ui));
        output.textures_delta.clear();
    }

    #[test]
    fn open_request_selects_profile_in_new_window_or_tab_and_updates_title() {
        let mut app = Bastion3270GuiApp::new().expect("gui app");
        let mut second = SavedProfile::hercules_tk4_preset();
        second.name = "KB1A".to_owned();
        app.catalog.add_profile(second).expect("add KB1A");
        app.catalog.select(0);

        // Case-insensitive match works and updates window title.
        assert!(app.select_profile_by_name("kb1a"));
        assert_eq!(app.window_title(), "KB1A — bastion3270");
        app.oia.assigned_lu = Some("LU01".to_owned());
        assert_eq!(app.window_title(), "KB1A [LU01] — bastion3270");

        // Missing profile sets a warning and does not switch away.
        assert!(!app.select_profile_by_name("NO_SUCH_LPAR"));
        assert!(app.status_message.is_some());
        assert_eq!(
            app.catalog.selected().map(|p| p.name.as_str()),
            Some("KB1A")
        );

        // Open request without `in_tab` opens a new in-process window targeting that profile.
        app.handle_open_request(&OpenRequest {
            profile: Some("Hercules MVS 3.8j (TK4-)".to_owned()),
            connect: false,
            in_tab: false,
        });
        assert_eq!(app.window_count(), 2);
        assert_eq!(
            app.secondary_windows
                .last()
                .expect("new window")
                .app
                .window_title(),
            "Hercules MVS 3.8j (TK4-) — bastion3270"
        );

        // Open request with `in_tab` opens a new tab in the root window.
        app.handle_open_request(&OpenRequest {
            profile: Some("KB1A".to_owned()),
            connect: false,
            in_tab: true,
        });
        assert_eq!(app.tab_count(), 2);
        assert_eq!(app.active_tab_index(), 1);
        assert_eq!(
            app.catalog.selected().map(|p| p.name.as_str()),
            Some("KB1A")
        );
    }

    #[test]
    fn tabs_preserve_independent_state_and_enforce_bounds() {
        let mut app = Bastion3270GuiApp::new().expect("gui app");
        assert!(!app.show_keypad_bar, "keypad should be hidden by default");
        assert_eq!(app.tab_count(), 1);
        assert_eq!(app.active_tab_index(), 0);
        // Cannot close the last remaining tab.
        assert!(!app.close_tab(0));

        // Customize tab 0, open tab 1, verify tab 1 has independent state.
        app.oia.assigned_lu = Some("LU_TAB0".to_owned());
        app.theme.color_scheme = TerminalColorScheme::AmberPhosphor;
        assert!(app.new_tab());
        assert_eq!(app.tab_count(), 2);
        assert_eq!(app.active_tab_index(), 1);
        assert_eq!(app.oia.assigned_lu, None);
        app.oia.assigned_lu = Some("LU_TAB1".to_owned());
        app.theme.color_scheme = TerminalColorScheme::GreenPhosphor3278;

        // Switching back restores tab 0's exact state.
        assert!(app.switch_tab(0));
        assert_eq!(app.active_tab_index(), 0);
        assert_eq!(app.oia.assigned_lu.as_deref(), Some("LU_TAB0"));
        assert_eq!(app.theme.color_scheme, TerminalColorScheme::AmberPhosphor);

        // Next / prev wrap around cleanly.
        app.select_next_tab();
        assert_eq!(app.active_tab_index(), 1);
        assert_eq!(app.oia.assigned_lu.as_deref(), Some("LU_TAB1"));
        app.select_next_tab();
        assert_eq!(app.active_tab_index(), 0);
        app.select_prev_tab();
        assert_eq!(app.active_tab_index(), 1);

        // Closing an inactive tab before the active tab shifts active_tab_index down cleanly.
        assert!(app.close_tab(0));
        assert_eq!(app.tab_count(), 1);
        assert_eq!(app.active_tab_index(), 0);
        assert_eq!(app.oia.assigned_lu.as_deref(), Some("LU_TAB1"));

        // Opening another tab and closing the active tab switches to its neighbor cleanly.
        assert!(app.new_tab());
        assert_eq!(app.active_tab_index(), 1);
        assert!(app.close_tab(1));
        assert_eq!(app.tab_count(), 1);
        assert_eq!(app.active_tab_index(), 0);
        assert_eq!(app.oia.assigned_lu.as_deref(), Some("LU_TAB1"));

        // Opening up to MAX_TABS succeeds, one more is refused cleanly.
        while app.tab_count() < MAX_TABS {
            assert!(app.new_tab());
        }
        assert_eq!(app.tab_count(), MAX_TABS);
        assert!(!app.new_tab());
        assert!(app.status_message.is_some());

        // Headless render with multiple tabs succeeds cleanly.
        let ctx = egui::Context::default();
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| app.render_ui(ui));
        output.textures_delta.clear();
    }
}
