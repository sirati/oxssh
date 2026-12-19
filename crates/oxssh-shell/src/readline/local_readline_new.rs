use super::*;

impl Default for LocalReadline {
    fn default() -> Self {
        Self::new(LocalReadlineConfig::default())
    }
}

impl LocalReadline {
    /// Create a new local readline emulator.
    #[must_use]
    pub fn new(config: LocalReadlineConfig) -> Self {
        Self {
            config,
            server_confirmed: false,
            host_shell_active: true,
            handed_off_to_remote: false,
            screen_diff_active: false,
            alt_screen: false,
            password_mode: false,
            non_shell_mode: false,
            mouse_mode: false,
            prompt_display: "$ ".to_owned(),
            prompt_ansi: None,
            prompt_col: None,
            prompt_display_width: 2,
            prompt_preserved_on_screen: false,
            last_known_prompt_prefix: None,
            last_known_prompt_col: None,
            snapshot_prompt_ready: None,
            last_cursor_row_offset: 0,
            last_line_wrapped: false,
            pending_tab: None,
            history: Vec::new(),
            remote_history_total: 0,
            remote_history_loaded: 0,
            history_page_in_flight: false,
            session_history: Vec::new(),
            history_index: None,
            saved_draft: String::new(),
            cache: CompletionCache::new(),
            line: String::new(),
            cursor: 0,
            kill_ring: Vec::new(),
            undo_stack: Vec::new(),
            search: None,
            last_was_tab: false,
            last_arg_cycle: None,
            saw_passthrough_typing: false,
            pending_passthrough_capture: None,
        }
    }

    /// Returns the reason local readline is suspended, or `None` if active.
    #[must_use]
    pub const fn suspend_reason(&self) -> Option<ReadlineSuspendReason> {
        if !self.config.enabled {
            return Some(ReadlineSuspendReason::Disabled);
        }
        if !self.server_confirmed {
            return Some(ReadlineSuspendReason::ServerNotActive);
        }
        if self.alt_screen {
            return Some(ReadlineSuspendReason::AltScreen);
        }
        if self.password_mode {
            return Some(ReadlineSuspendReason::PasswordOrNoEcho);
        }
        if self.non_shell_mode
            || self.mouse_mode
            || !self.host_shell_active
            || self.handed_off_to_remote
            || matches!(self.snapshot_prompt_ready, Some(false))
        {
            return Some(ReadlineSuspendReason::NonShellProgram);
        }
        None
    }

    /// Returns `true` only when opted in, confirmed by server, and not suspended.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.suspend_reason().is_none()
    }

    /// Enable or disable the client opt-in flag.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.config.enabled = enabled;
        if !enabled {
            self.saw_passthrough_typing = false;
            self.pending_passthrough_capture = None;
            self.reset_edit_buffer();
        }
    }

    /// Mark whether the remote server has confirmed shell assistance is active.
    pub fn set_server_confirmed(&mut self, confirmed: bool) {
        self.server_confirmed = confirmed;
        if !confirmed {
            self.handed_off_to_remote = false;
            self.saw_passthrough_typing = false;
            self.pending_passthrough_capture = None;
            self.reset_edit_buffer();
        }
    }

    /// Update whether a trusted host shell currently owns the remote foreground PTY.
    pub fn set_host_shell_active(&mut self, active: bool) {
        self.host_shell_active = active;
        if !active {
            self.pending_passthrough_capture = None;
            self.saw_passthrough_typing = false;
            self.reset_edit_buffer();
        }
    }

    /// Record whether `--screen-diff` mode is currently active on the client.
    pub fn set_screen_diff_active(&mut self, active: bool) {
        self.screen_diff_active = active;
    }

    /// Returns `true` when a Tab completion is waiting for an in-flight server prefetch reply.
    #[must_use]
    pub const fn has_pending_tab(&self) -> bool {
        self.pending_tab.is_some()
    }

    /// Flush a timed-out or unresolved pending Tab directly to the underlying remote shell
    /// and yield the current command line to it so native shell completion always works.
    pub fn fallback_pending_tab_to_remote(&mut self, clear_local_line: bool) -> ReadlineAction {
        if !self.is_active() || self.pending_tab.is_none() {
            self.pending_tab = None;
            return ReadlineAction::default();
        }
        self.pending_tab = None;
        let mut action = ReadlineAction {
            handled: true,
            ..ReadlineAction::default()
        };
        self.handoff_line_to_remote_with_tab(&mut action, clear_local_line);
        action
    }

    /// Re-render the active local edit line after a remote `ScreenDiffFrame` repaints the
    /// screen, preventing locally typed text from disappearing when a remote frame redraws
    /// the prompt or clears an earlier completion menu.
    #[must_use]
    pub fn render_overlay_after_remote_diff(&mut self) -> Vec<u8> {
        if !self.is_active() || (self.line.is_empty() && self.search.is_none()) {
            return Vec::new();
        }
        self.last_cursor_row_offset = 0;
        self.last_line_wrapped = false;
        self.prompt_preserved_on_screen =
            self.prompt_preserved_on_screen && self.prompt_col.is_some();
        let rendered = self.render_line();
        self.record_after_render();
        rendered
    }

    /// If the user is within [`HISTORY_LOOKAHEAD_BUFFER`] items of the oldest loaded remote
    /// history entry and more entries exist on the server, return `(before_offset, limit)`
    /// to proactively fetch the next older page.
    pub(super) fn maybe_request_history_page(&mut self) -> Option<(usize, usize)> {
        if self.history_page_in_flight || self.remote_history_loaded >= self.remote_history_total {
            return None;
        }
        let remaining_older = self.history_index.unwrap_or(self.history.len());
        if remaining_older <= HISTORY_LOOKAHEAD_BUFFER {
            self.history_page_in_flight = true;
            return Some((self.remote_history_loaded, HISTORY_PAGE_SIZE));
        }
        None
    }

    /// Update terminal width used for double-Tab candidate menus.
    pub fn set_term_cols(&mut self, cols: u16) {
        self.config.term_cols = cols.max(1);
    }

    /// Set the local prompt string rendered before the edit line.
    pub fn set_prompt_display(&mut self, prompt: impl Into<String>) {
        self.prompt_display = prompt.into();
        self.prompt_ansi = None;
        self.prompt_col = None;
        self.prompt_display_width = str_display_width(&self.prompt_display);
        self.prompt_preserved_on_screen = false;
    }

    /// Explicitly toggle alt-screen suspension.
    pub fn set_alt_screen(&mut self, active: bool) {
        self.alt_screen = active;
        if active {
            self.saw_passthrough_typing = false;
            self.pending_passthrough_capture = None;
            self.reset_edit_buffer();
        }
    }

    /// Explicitly toggle password / no-echo suspension.
    pub fn set_password_mode(&mut self, active: bool) {
        self.password_mode = active;
        if active {
            self.saw_passthrough_typing = false;
            self.pending_passthrough_capture = None;
            self.reset_edit_buffer();
        }
    }

    /// Explicitly toggle non-shell foreground program suspension.
    pub fn set_non_shell_mode(&mut self, active: bool) {
        self.non_shell_mode = active;
        if active {
            self.saw_passthrough_typing = false;
            self.pending_passthrough_capture = None;
            self.reset_edit_buffer();
        }
    }

    /// Automatically update suspension flags and styled prompt geometry from the
    /// latest confirmed remote [`ScreenSnapshot`].
    pub fn sync_from_snapshot(&mut self, snap: &ScreenSnapshot) {
        let info = inspect_prompt(snap);
        self.alt_screen = info.is_alt_screen;
        self.password_mode = info.is_password_like;
        self.non_shell_mode = info.is_non_shell_repl;
        self.mouse_mode = snap.modes.any_mouse();

        // Always inspect and capture/refresh styled prompt geometry from the
        // authoritative remote snapshot BEFORE checking `self.is_active()`, so a
        // `ScreenDiffFrame` arriving ahead of `ShellAssistStatus { active: true }`
        // (or while editing) never drops the new prompt or keeps a stale shorter
        // `prompt_col` / `prompt_ansi`.
        let screen_safe = !info.is_alt_screen
            && !info.is_password_like
            && !info.is_non_shell_repl
            && !self.mouse_mode;
        if !screen_safe {
            self.saw_passthrough_typing = false;
            self.pending_passthrough_capture = None;
        }
        if screen_safe && info.safe_to_probe && !info.prompt_prefix.is_empty() {
            // Reconcile any pending passthrough Enter against the executed prompt row
            // above the new prompt BEFORE overwriting `last_known_prompt_prefix`.
            if self.config.enabled
                && self.server_confirmed
                && self.host_shell_active
                && let Some(pending) = self.pending_passthrough_capture.take()
            {
                self.reconcile_pending_passthrough_capture(snap, info.prompt_row, &pending);
            }
            self.saw_passthrough_typing = false;
            self.last_known_prompt_prefix = Some(info.prompt_prefix.clone());
            self.last_known_prompt_col = Some(info.prompt_end_col);
            self.prompt_display = info.prompt_prefix;
            let styled =
                render_snapshot_row_range_ansi(snap, info.prompt_row, 0, info.prompt_end_col);
            self.prompt_ansi = if styled.is_empty() {
                None
            } else {
                Some(styled)
            };
            self.prompt_col = Some(info.prompt_end_col);
            self.prompt_display_width = usize::from(info.prompt_end_col);
            self.prompt_preserved_on_screen = true;
            self.snapshot_prompt_ready = Some(true);
            if self.line.is_empty() && self.search.is_none() {
                self.last_cursor_row_offset = 0;
                self.last_line_wrapped = false;
            }
        } else {
            self.prompt_preserved_on_screen = false;
            if !screen_safe || (self.line.is_empty() && self.search.is_none()) {
                self.clear_captured_prompt();
                self.snapshot_prompt_ready = Some(false);
            }
        }

        if !self.is_active() {
            self.clear_edit_buffer_only();
            if self.snapshot_prompt_ready != Some(true) {
                self.clear_captured_prompt();
            }
        }
    }

    /// Extract and record the executed command line currently visible on `snap`'s
    /// shell prompt row into local session history.
    ///
    /// Ignores alt-screen, mouse mode, hidden-cursor, password, non-shell REPL, and
    /// non-host-shell states, as well as empty or leading-space secret commands.
    pub fn record_remote_command_from_snapshot(&mut self, snap: &ScreenSnapshot) -> Option<String> {
        let raw_cmd = self.extract_remote_command_from_snapshot(snap)?;
        self.record_session_command(&raw_cmd)
    }
}
