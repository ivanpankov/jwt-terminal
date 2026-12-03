use ratatui::{
    crossterm::event::{KeyCode, KeyEvent, MouseButton, MouseEvent, MouseEventKind},
    layout::{Position, Rect},
};
use serde_json::Value;
use std::{
    io::Write,
    path::{Path, PathBuf},
};

use crate::{
    claims::{self, CLAIMS},
    clipboard::Clipboard,
    editor::Editor,
    jwt::{self, Verification},
    keys,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Focus {
    Token,
    Claims,
    Header,
    Payload,
    Secret,
}

impl Focus {
    const ORDER: [Focus; 5] = [
        Focus::Token,
        Focus::Claims,
        Focus::Secret,
        Focus::Header,
        Focus::Payload,
    ];

    fn step(self, delta: isize) -> Focus {
        let i = Self::ORDER.iter().position(|f| *f == self).unwrap() as isize;
        Self::ORDER[(i + delta).rem_euclid(Self::ORDER.len() as isize) as usize]
    }
}

/// Screen positions of one Time Claims row from the last draw.
#[derive(Clone, Copy, Default)]
pub struct ClaimRow {
    pub row: Rect,
    pub now: Rect,
}

pub struct App {
    pub token: Editor,
    pub header: Editor,
    pub payload: Editor,
    pub secret: Editor,
    /// Date text of the selected time claim while the Time Claims pane has
    /// focus; it is reloaded from the payload whenever the pane is entered.
    pub claim_editor: Editor,
    /// Index into [`CLAIMS`] of the selected row.
    pub claim_selected: usize,
    /// Why the typed date could not be applied.
    pub claim_error: Option<String>,
    pub claim_rows: Vec<ClaimRow>,
    pub focus: Focus,
    pub should_quit: bool,
    pub token_error: Option<String>,
    pub header_error: Option<String>,
    pub payload_error: Option<String>,
    /// Why the token could not be regenerated from the decoded side.
    pub notice: Option<String>,
    pub verification: Option<Verification>,
    /// Feedback for the last action (e.g. copy), cleared on the next input.
    pub message: Option<String>,
    /// Pane and button positions from the last draw, for mouse hit-testing.
    pub pane_areas: Vec<(Focus, Rect)>,
    pub copy_button: Rect,
    pub save_button: Rect,
    pub base64_button: Rect,
    /// Pane whose scrollbar is being dragged with the mouse.
    scroll_drag: Option<Focus>,
    /// The HMAC secret is base64-encoded and is decoded before use.
    pub secret_base64: bool,
    clipboard: Clipboard,
    /// Where Ctrl+S saves the token.
    pub token_file: PathBuf,
    /// True once the decoded side was edited after the token was last
    /// entered. A secret change then re-signs the token instead of
    /// verifying it, so a pasted token is never overwritten by accident.
    dirty: bool,
}

/// Token file used when neither `--token-file` nor `JWT_TOKEN_FILE` is given.
pub const DEFAULT_TOKEN_FILE: &str = "token.jwt";

pub const SAMPLE_SECRET: &str = "a-string-secret-at-least-256-bits-long";

impl App {
    pub fn new(token: Option<String>, secret: Option<String>, secret_base64: bool) -> Self {
        let mut app = App {
            token: Editor::new(false),
            header: Editor::new(true),
            payload: Editor::new(true),
            secret: Editor::new(false),
            claim_editor: Editor::new(false),
            claim_selected: 0,
            claim_error: None,
            claim_rows: Vec::new(),
            focus: Focus::Token,
            should_quit: false,
            token_error: None,
            header_error: None,
            payload_error: None,
            notice: None,
            verification: None,
            message: None,
            pane_areas: Vec::new(),
            copy_button: Rect::default(),
            save_button: Rect::default(),
            base64_button: Rect::default(),
            scroll_drag: None,
            secret_base64,
            clipboard: Clipboard::default(),
            token_file: PathBuf::from(DEFAULT_TOKEN_FILE),
            dirty: false,
        };
        // The secret pane is a single line: drop the trailing newline of a
        // file and join the lines of a PEM key.
        let secret = secret.map(|s| s.trim_end_matches(['\r', '\n']).lines().collect::<String>());
        match token {
            Some(token) => {
                app.secret.set_text_and_go_end(&secret.unwrap_or_default());
                app.token.set_text_and_go_end(&token);
                app.on_token_changed();
            }
            None => {
                app.secret
                    .set_text_and_go_end(&secret.unwrap_or_else(|| SAMPLE_SECRET.to_string()));
                app.header.set_text(r#"{"alg": "HS256", "typ": "JWT"}"#);
                app.payload.set_text(
                    r#"{"sub": "1234567890", "name": "John Doe", "admin": true, "iat": 1516239022}"#,
                );
                app.on_json_changed();
                app.prettify();
                app.dirty = false;
            }
        }
        for editor in [
            &mut app.token,
            &mut app.header,
            &mut app.payload,
            &mut app.secret,
        ] {
            editor.clear_history();
        }
        app
    }

    fn prettify(&mut self) {
        for editor in [&mut self.header, &mut self.payload] {
            if let Ok(v) = serde_json::from_str::<Value>(&editor.text()) {
                editor.set_text(&serde_json::to_string_pretty(&v).unwrap());
            }
        }
    }

    fn token_text(&self) -> String {
        self.token
            .text()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect()
    }

    fn on_token_changed(&mut self) {
        self.dirty = false;
        self.notice = None;
        let token = self.token_text();
        if token.is_empty() {
            self.token_error = None;
            self.verification = None;
            return;
        }
        match jwt::decode(&token) {
            Ok(decoded) => {
                self.token_error = None;
                self.header_error = None;
                self.payload_error = None;
                self.header
                    .set_text(&serde_json::to_string_pretty(&decoded.header).unwrap());
                self.payload
                    .set_text(&serde_json::to_string_pretty(&decoded.payload).unwrap());
                self.verification = Some(self.verify(&decoded));
            }
            Err(e) => {
                self.token_error = Some(e);
                self.verification = None;
            }
        }
    }

    fn on_json_changed(&mut self) {
        self.dirty = true;
        let header = serde_json::from_str::<Value>(&self.header.text());
        let payload = serde_json::from_str::<Value>(&self.payload.text());
        self.header_error = header.as_ref().err().map(|e| e.to_string());
        self.payload_error = payload.as_ref().err().map(|e| e.to_string());
        let (Ok(header), Ok(payload)) = (header, payload) else {
            return;
        };
        match jwt::encode(&header, &payload, &self.secret.text(), self.secret_base64) {
            Ok(token) => {
                self.token.set_text(&token);
                self.token_error = None;
                self.notice = None;
                self.verification = Some(match jwt::Alg::from_header(&header) {
                    Ok(jwt::Alg::None) => Verification::NoneAlg,
                    _ => Verification::Verified,
                });
            }
            Err(e) => {
                self.notice = Some(format!("Token not updated: {e}"));
                self.verification = None;
            }
        }
    }

    fn on_secret_changed(&mut self) {
        if self.dirty {
            self.on_json_changed();
        } else if let Ok(decoded) = jwt::decode(&self.token_text()) {
            self.verification = Some(self.verify(&decoded));
        }
    }

    fn verify(&self, decoded: &jwt::Decoded) -> Verification {
        jwt::verify(decoded, &self.secret.text(), self.secret_base64)
    }

    fn set_focus(&mut self, focus: Focus) {
        if focus == Focus::Claims && self.focus != Focus::Claims {
            self.load_claim_editor();
        }
        if focus != Focus::Claims {
            self.claim_error = None;
        }
        self.focus = focus;
    }

    fn select_claim(&mut self, index: usize) {
        if index != self.claim_selected {
            self.claim_selected = index;
            self.load_claim_editor();
        }
    }

    /// Puts the selected claim's current date into the claim editor.
    fn load_claim_editor(&mut self) {
        let name = CLAIMS[self.claim_selected].0;
        let text = serde_json::from_str::<Value>(&self.payload.text())
            .ok()
            .and_then(|p| p.get(name).cloned())
            .map(|v| claims::seconds(&v).map_or_else(|| v.to_string(), claims::format_date))
            .unwrap_or_default();
        self.claim_editor.set_text_and_go_end(&text);
        self.claim_editor.clear_history();
        self.claim_error = None;
    }

    fn on_claim_edited(&mut self) {
        match claims::parse_time(&self.claim_editor.text(), claims::now()) {
            Ok(secs) => self.set_claim(self.claim_selected, secs),
            Err(e) => self.claim_error = Some(e),
        }
    }

    /// Sets (or with `None` removes) a time claim in the payload, which
    /// regenerates the token like any other payload edit.
    fn set_claim(&mut self, index: usize, secs: Option<i64>) {
        let name = CLAIMS[index].0;
        let Ok(mut payload) = serde_json::from_str::<Value>(&self.payload.text()) else {
            self.claim_error = Some("the payload is not valid JSON".to_string());
            return;
        };
        let Some(object) = payload.as_object_mut() else {
            self.claim_error = Some("the payload is not a JSON object".to_string());
            return;
        };
        match secs {
            Some(secs) => {
                object.insert(name.to_string(), secs.into());
            }
            None => {
                object.shift_remove(name);
            }
        }
        self.payload
            .set_text(&serde_json::to_string_pretty(&payload).unwrap());
        self.claim_error = None;
        self.on_json_changed();
    }

    fn set_claim_now(&mut self, index: usize) {
        self.set_focus(Focus::Claims);
        self.select_claim(index);
        self.set_claim(index, Some(claims::now()));
        if self.claim_error.is_none() {
            self.load_claim_editor();
        }
    }

    fn toggle_base64(&mut self) {
        self.secret_base64 = !self.secret_base64;
        self.on_secret_changed();
    }

    pub fn on_paste(&mut self, text: &str) {
        self.message = None;
        let before = self.text_of_focus();
        let pasted_token: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        // A complete token or public key replaces the old one instead of
        // being spliced into it at the cursor.
        if self.focus == Focus::Token && jwt::decode(&pasted_token).is_ok() {
            self.token.set_text_and_go_end(&pasted_token);
        } else if self.focus == Focus::Secret && keys::parse(text).is_ok() {
            let single_line: String = text.trim().lines().collect();
            self.secret.set_text_and_go_end(&single_line);
        } else {
            self.focused_editor().insert_str(text);
        }
        if before != self.text_of_focus() {
            self.after_edit();
        }
    }

    fn text_of_focus(&self) -> String {
        match self.focus {
            Focus::Token => self.token.text(),
            Focus::Claims => self.claim_editor.text(),
            Focus::Header => self.header.text(),
            Focus::Payload => self.payload.text(),
            Focus::Secret => self.secret.text(),
        }
    }

    pub fn focused_editor(&mut self) -> &mut Editor {
        self.editor_mut(self.focus)
    }

    fn editor_mut(&mut self, focus: Focus) -> &mut Editor {
        match focus {
            Focus::Token => &mut self.token,
            Focus::Claims => &mut self.claim_editor,
            Focus::Header => &mut self.header,
            Focus::Payload => &mut self.payload,
            Focus::Secret => &mut self.secret,
        }
    }

    fn after_edit(&mut self) {
        match self.focus {
            Focus::Token => self.on_token_changed(),
            Focus::Claims => self.on_claim_edited(),
            Focus::Header | Focus::Payload => self.on_json_changed(),
            Focus::Secret => self.on_secret_changed(),
        }
    }

    fn copy_token(&mut self) {
        let token = self.token_text();
        if token.is_empty() {
            return;
        }
        self.message = Some(match self.clipboard.copy(&token) {
            Ok(target) => format!("✓ Token copied to {target}"),
            Err(e) => format!("✗ Copy failed: {e}"),
        });
    }

    fn save_token(&mut self) {
        let token = self.token_text();
        let path = self.token_file.display();
        self.message = Some(if token.is_empty() {
            "✗ Nothing to save: the token is empty".to_string()
        } else {
            match write_private(&self.token_file, &format!("{token}\n")) {
                Ok(()) => format!("✓ Token saved to {path}"),
                Err(e) => format!("✗ Cannot save to {path}: {e}"),
            }
        });
    }

    /// The pane whose visible scrollbar (on its right border, between the
    /// corners) is at `pos`.
    fn scrollbar_at(&self, pos: Position) -> Option<Focus> {
        let (focus, area) = *self.pane_areas.iter().find(|(_, a)| a.contains(pos))?;
        let on_bar = pos.x + 1 == area.right() && pos.y > area.top() && pos.y + 1 < area.bottom();
        let editor = match focus {
            Focus::Token => &self.token,
            Focus::Header => &self.header,
            Focus::Payload => &self.payload,
            Focus::Secret => &self.secret,
            Focus::Claims => return None,
        };
        (on_bar && editor.scrollbar().is_some()).then_some(focus)
    }

    pub fn on_mouse(&mut self, mouse: MouseEvent) {
        let pos = Position::new(mouse.column, mouse.row);
        match mouse.kind {
            MouseEventKind::Drag(MouseButton::Left) => {
                if let Some(focus) = self.scroll_drag {
                    self.editor_mut(focus).scroll_to(pos.y);
                }
                return;
            }
            MouseEventKind::Up(MouseButton::Left) => {
                self.scroll_drag = None;
                return;
            }
            MouseEventKind::Down(MouseButton::Left)
            | MouseEventKind::ScrollUp
            | MouseEventKind::ScrollDown => {}
            _ => return,
        }
        self.message = None;
        let pane = self
            .pane_areas
            .iter()
            .find(|(_, area)| area.contains(pos))
            .map(|(focus, _)| *focus);
        match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                if let Some(focus) = self.scrollbar_at(pos) {
                    self.scroll_drag = Some(focus);
                    self.editor_mut(focus).scroll_to(pos.y);
                } else if self.copy_button.contains(pos) {
                    self.copy_token();
                } else if self.save_button.contains(pos) {
                    self.save_token();
                } else if self.base64_button.contains(pos) {
                    self.toggle_base64();
                } else if let Some(i) = self.claim_rows.iter().position(|r| r.row.contains(pos)) {
                    let row = self.claim_rows[i];
                    if row.now.contains(pos) {
                        self.set_claim_now(i);
                    } else {
                        let was_shown = self.focus == Focus::Claims && self.claim_selected == i;
                        self.set_focus(Focus::Claims);
                        self.select_claim(i);
                        if was_shown && self.claim_editor.contains(pos.x, pos.y) {
                            self.claim_editor.click(pos.x, pos.y);
                        }
                    }
                } else if let Some(focus) = pane {
                    self.set_focus(focus);
                    let editor = self.editor_mut(focus);
                    if editor.contains(pos.x, pos.y) {
                        editor.click(pos.x, pos.y);
                    }
                }
            }
            MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
                if let Some(focus) = pane {
                    let delta = if mouse.kind == MouseEventKind::ScrollUp {
                        -3
                    } else {
                        3
                    };
                    self.editor_mut(focus).scroll_by(delta);
                }
            }
            _ => {}
        }
    }

    pub fn on_key(&mut self, key: KeyEvent) {
        self.message = None;
        let ctrl = crate::editor::is_ctrl(key);
        match key.code {
            KeyCode::Char('y') if ctrl => self.copy_token(),
            KeyCode::Char('s') if ctrl => self.save_token(),
            KeyCode::Char('b') if ctrl => self.toggle_base64(),
            KeyCode::Char('q' | 'c') if ctrl => self.should_quit = true,
            KeyCode::Tab => self.set_focus(self.focus.step(1)),
            KeyCode::BackTab => self.set_focus(self.focus.step(-1)),
            KeyCode::Up if self.focus == Focus::Claims => {
                self.select_claim(self.claim_selected.saturating_sub(1));
            }
            KeyCode::Down if self.focus == Focus::Claims => {
                self.select_claim((self.claim_selected + 1).min(CLAIMS.len() - 1));
            }
            KeyCode::Char('n') if ctrl && self.focus == Focus::Claims => {
                self.set_claim_now(self.claim_selected);
            }
            _ => {
                if self.focused_editor().handle_key(key) {
                    self.after_edit();
                }
            }
        }
    }
}

/// Writes `text` to `path`, creating the file readable only by the owner
/// (tokens are credentials).
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::crossterm::event::KeyModifiers;

    fn drawn_app() -> App {
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(100, 30)).unwrap();
        let mut app = App::new(None, None, false);
        terminal.draw(|f| crate::ui::draw(f, &mut app)).unwrap();
        app
    }

    #[test]
    fn columns_are_aligned() {
        // drawn_app() uses a 100x30 screen; the last two rows are the footer.
        let app = drawn_app();
        let area = |focus| app.pane_areas.iter().find(|(f, _)| *f == focus).unwrap().1;
        assert_eq!(area(Focus::Token).top(), area(Focus::Header).top());
        assert_eq!(area(Focus::Payload).bottom(), 28);
        // Below the secret, the Verify Signature pane fits its text: two rows
        // of formula at this width, a gap and the status, plus borders.
        assert_eq!(area(Focus::Secret).bottom() + 6, 28);
    }

    fn long_payload_app() -> App {
        let payload: serde_json::Map<String, Value> =
            (0..40).map(|i| (format!("k{i}"), Value::from(i))).collect();
        let header = serde_json::json!({"alg": "HS256", "typ": "JWT"});
        let token = jwt::encode(&header, &Value::Object(payload), SAMPLE_SECRET, false).unwrap();
        App::new(Some(token), None, false)
    }

    fn pane(app: &App, focus: Focus) -> Rect {
        app.pane_areas.iter().find(|(f, _)| *f == focus).unwrap().1
    }

    fn mouse(app: &mut App, kind: MouseEventKind, x: u16, y: u16) {
        app.on_mouse(MouseEvent {
            kind,
            column: x,
            row: y,
            modifiers: KeyModifiers::NONE,
        });
    }

    #[test]
    fn scrollbar_shows_only_when_text_overflows() {
        let mut app = App::new(None, None, false);
        assert!(!screen(&mut app).contains('█'));
        assert!(app.payload.scrollbar().is_none());

        let mut app = long_payload_app();
        let shown = screen(&mut app);
        assert!(app.payload.scrollbar().is_some());
        assert!(app.header.scrollbar().is_none());
        // The thumb sits on the payload's right border.
        let p = pane(&app, Focus::Payload);
        let column: String = shown
            .lines()
            .map(|l| l.chars().nth(usize::from(p.right() - 1)).unwrap())
            .collect();
        assert!(column.contains('█'));
    }

    #[test]
    fn clicking_and_dragging_the_scrollbar_scrolls() {
        let mut app = long_payload_app();
        screen(&mut app);
        let p = pane(&app, Focus::Payload);
        let x = p.right() - 1;

        mouse(
            &mut app,
            MouseEventKind::Down(MouseButton::Left),
            x,
            p.bottom() - 2,
        );
        assert_eq!(app.scroll_drag, Some(Focus::Payload));
        assert!(
            screen(&mut app).contains("\"k39\": 39"),
            "scrolled to the end"
        );

        mouse(
            &mut app,
            MouseEventKind::Drag(MouseButton::Left),
            x,
            p.y + 1,
        );
        assert_eq!(app.payload.scrollbar().unwrap().get_position(), 0);
        mouse(&mut app, MouseEventKind::Up(MouseButton::Left), x, p.y + 1);
        assert_eq!(app.scroll_drag, None);
        // Further drags without a press on the bar do nothing.
        mouse(
            &mut app,
            MouseEventKind::Drag(MouseButton::Left),
            x,
            p.bottom() - 2,
        );
        assert_eq!(app.payload.scrollbar().unwrap().get_position(), 0);
    }

    fn click(app: &mut App, x: u16, y: u16) {
        app.on_mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: x,
            row: y,
            modifiers: KeyModifiers::NONE,
        });
    }

    #[test]
    fn clicking_selects_pane_and_places_cursor() {
        let mut app = drawn_app();
        let (_, payload) = *app
            .pane_areas
            .iter()
            .find(|(f, _)| *f == Focus::Payload)
            .unwrap();
        click(&mut app, payload.x + 8, payload.y + 2);
        assert!(app.focus == Focus::Payload);
        app.on_key(KeyEvent::from(KeyCode::Char('X')));
        assert!(
            app.payload
                .text()
                .lines()
                .nth(1)
                .unwrap()
                .contains("\"sub\"X")
        );

        let (_, secret) = *app
            .pane_areas
            .iter()
            .find(|(f, _)| *f == Focus::Secret)
            .unwrap();
        click(&mut app, secret.x + 1, secret.y + 1);
        assert!(app.focus == Focus::Secret);
        click(&mut app, 0, 0);
        assert!(app.focus == Focus::Token);
    }

    #[test]
    fn copy_button_is_inside_token_pane() {
        let app = drawn_app();
        let (_, token) = app.pane_areas[0];
        assert!(app.copy_button.width > 0);
        assert!(token.contains(Position::new(app.copy_button.x, app.copy_button.y)));
    }

    fn key(c: char, modifiers: KeyModifiers) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), modifiers)
    }

    #[test]
    fn undo_redo_in_payload_resyncs_token() {
        let mut app = App::new(None, None, false);
        let original = app.token_text();
        app.focus = Focus::Payload;
        for code in [KeyCode::Down, KeyCode::Right, KeyCode::Right] {
            app.on_key(KeyEvent::from(code));
        }
        for c in "\"xyz\":1,".chars() {
            app.on_key(key(c, KeyModifiers::NONE));
        }
        let edited = app.token_text();
        assert_ne!(edited, original);

        app.on_key(key('z', KeyModifiers::CONTROL));
        assert_eq!(app.token_text(), original);
        assert!(!app.payload.text().contains("xyz"));

        app.on_key(key('r', KeyModifiers::CONTROL));
        assert_eq!(app.token_text(), edited);
        assert!(app.payload.text().contains("xyz"));
    }

    #[test]
    fn undo_in_secret_and_typing_is_coalesced() {
        let mut app = App::new(None, None, false);
        app.focus = Focus::Secret;
        app.on_key(key('Z', KeyModifiers::SHIFT));
        app.on_key(key('Q', KeyModifiers::SHIFT));
        assert!(app.secret.text().ends_with("ZQ"));
        app.on_key(key('z', KeyModifiers::CONTROL));
        assert_eq!(app.secret.text(), SAMPLE_SECRET);
        app.on_key(key('z', KeyModifiers::CONTROL));
        assert_eq!(app.secret.text(), SAMPLE_SECRET);
        app.on_key(key('Z', KeyModifiers::CONTROL | KeyModifiers::SHIFT));
        assert!(app.secret.text().ends_with("ZQ"));
    }

    #[test]
    fn starts_with_verified_sample_token() {
        let app = App::new(None, None, false);
        assert_eq!(app.verification, Some(Verification::Verified));
        assert!(app.token_text().starts_with("eyJ"));
        assert!(app.header.text().contains("\n"));
    }

    #[test]
    fn editing_payload_regenerates_token() {
        let mut app = App::new(None, None, false);
        let old = app.token_text();
        app.focus = Focus::Payload;
        app.payload.set_text_and_go_end(r#"{"sub": "42"}"#);
        app.after_edit();
        assert_ne!(app.token_text(), old);
        assert_eq!(app.verification, Some(Verification::Verified));
        let decoded = jwt::decode(&app.token_text()).unwrap();
        assert_eq!(decoded.payload["sub"], "42");
    }

    #[test]
    fn invalid_json_keeps_token() {
        let mut app = App::new(None, None, false);
        let old = app.token_text();
        app.focus = Focus::Header;
        app.header.set_text_and_go_end("{");
        app.after_edit();
        assert_eq!(app.token_text(), old);
        assert!(app.header_error.is_some());
    }

    #[test]
    fn pasted_token_is_verified_not_overwritten_by_secret() {
        let mut app = App::new(None, None, false);
        let token = app.token_text();
        app.focus = Focus::Token;
        app.secret.set_text_and_go_end("");
        app.token.set_text_and_go_end("");
        app.on_paste(&token);
        assert_eq!(app.verification, Some(Verification::NoSecret));

        app.focus = Focus::Secret;
        app.on_paste(SAMPLE_SECRET);
        assert_eq!(app.verification, Some(Verification::Verified));
        assert_eq!(app.token_text(), token);

        app.secret.set_text_and_go_end("other");
        app.after_edit();
        assert_eq!(app.verification, Some(Verification::Invalid));
        assert_eq!(app.token_text(), token);
    }

    #[test]
    fn pasting_a_token_replaces_the_old_one() {
        let mut app = App::new(None, None, false);
        let old = app.token_text();
        let new = jwt::encode(
            &serde_json::json!({"alg": "HS256"}),
            &serde_json::json!({"sub": "new"}),
            SAMPLE_SECRET,
            false,
        )
        .unwrap();
        app.focus = Focus::Token;
        app.on_paste(&format!("{new}\n"));
        assert_eq!(app.token_text(), new);
        assert!(app.payload.text().contains("\"new\""));
        app.on_key(key('z', KeyModifiers::CONTROL));
        assert_eq!(app.token_text(), old);

        // Partial text is still inserted at the cursor.
        app.on_key(KeyEvent::from(KeyCode::End));
        app.on_paste("xyz");
        assert!(app.token_text().ends_with("xyz"));
    }

    #[test]
    fn empty_token_is_not_an_error() {
        let mut app = App::new(None, None, false);
        app.focus = Focus::Token;
        app.on_key(KeyEvent::from(KeyCode::End));
        app.on_key(key('u', KeyModifiers::CONTROL));
        assert_eq!(app.token_text(), "");
        assert!(app.token_error.is_none());
        assert!(app.verification.is_none());
    }

    #[test]
    fn altgr_characters_are_not_shortcuts() {
        let mut app = App::new(None, None, false);
        app.focus = Focus::Secret;
        app.on_key(key('q', KeyModifiers::CONTROL | KeyModifiers::ALT));
        assert!(!app.should_quit);
        assert!(app.secret.text().ends_with('q'));
    }

    #[test]
    fn no_secret_means_token_is_not_regenerated() {
        let mut app = App::new(None, None, false);
        app.focus = Focus::Secret;
        app.secret.set_text_and_go_end("");
        app.after_edit();
        assert_eq!(app.verification, Some(Verification::NoSecret));
        let old = app.token_text();
        app.focus = Focus::Payload;
        app.payload.set_text_and_go_end(r#"{"a": 1}"#);
        app.after_edit();
        assert_eq!(app.token_text(), old);
        assert!(app.notice.is_some());
    }

    fn screen(app: &mut App) -> String {
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 30)).unwrap();
        terminal.draw(|f| crate::ui::draw(f, app)).unwrap();
        let buffer = terminal.backend().buffer();
        (0..buffer.area.height)
            .map(|y| {
                (0..buffer.area.width)
                    .map(|x| buffer[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn footer_shows_every_hint_on_a_narrow_screen() {
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(80, 30)).unwrap();
        let mut app = App::new(None, None, false);
        terminal.draw(|f| crate::ui::draw(f, &mut app)).unwrap();
        let buffer = terminal.backend().buffer();
        let footer: String = (28..30)
            .flat_map(|y| (0..80).map(move |x| buffer[(x, y)].symbol()))
            .collect();
        assert!(footer.contains("Click/Tab: pane"));
        assert!(footer.contains("Ctrl+Q: quit"));
    }

    #[test]
    fn shows_time_claims() {
        let mut app = App::new(None, None, false);
        let text = screen(&mut app);
        assert!(text.contains("Time Claims"));
        assert!(text.contains("2018-01-18 01:30:22"));
    }

    #[test]
    fn base64_toggle_reverifies_and_resigns() {
        // "c2VjcmV0" is base64("secret").
        let token = jwt::encode(
            &serde_json::json!({"alg": "HS256"}),
            &serde_json::json!({"a": 1}),
            "secret",
            false,
        )
        .unwrap();
        let mut app = App::new(Some(token.clone()), Some("c2VjcmV0".into()), false);
        assert_eq!(app.verification, Some(Verification::Invalid));
        app.on_key(key('b', KeyModifiers::CONTROL));
        assert_eq!(app.verification, Some(Verification::Verified));
        assert_eq!(app.token_text(), token);

        // The checkbox is clickable.
        screen(&mut app);
        let b = app.base64_button;
        assert!(b.width > 0);
        click(&mut app, b.x + 1, b.y);
        assert!(!app.secret_base64);
        assert_eq!(app.verification, Some(Verification::Invalid));
    }

    #[test]
    fn pasting_a_public_key_replaces_the_secret() {
        let dir = env!("CARGO_MANIFEST_DIR");
        let read = |f: &str| std::fs::read_to_string(format!("{dir}/testdata/{f}")).unwrap();
        let mut app = App::new(None, None, false);
        app.focus = Focus::Token;
        app.on_paste(&read("rs256.jwt"));
        assert!(matches!(app.verification, Some(Verification::BadKey(_))));
        assert!(screen(&mut app).contains("Public Key (PEM, JWK or JWKS)"));
        assert_eq!(app.base64_button, Rect::default());

        app.focus = Focus::Secret;
        app.on_paste(&read("rsa_public.pem"));
        assert!(!app.secret.text().contains(SAMPLE_SECRET));
        assert_eq!(app.verification, Some(Verification::Verified));
    }

    #[test]
    fn ctrl_s_saves_token_to_file() {
        let dir = std::env::temp_dir().join(format!("jwt-terminal-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut app = App::new(None, None, false);
        app.token_file = dir.join("saved.jwt");
        app.on_key(key('s', KeyModifiers::CONTROL));
        let saved = std::fs::read_to_string(&app.token_file).unwrap();
        assert_eq!(saved, format!("{}\n", app.token_text()));
        assert!(app.message.as_deref().unwrap().starts_with('✓'));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&app.token_file)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        app.token_file = dir.join("missing-dir").join("saved.jwt");
        app.on_key(key('s', KeyModifiers::CONTROL));
        assert!(app.message.as_deref().unwrap().starts_with('✗'));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn save_button_is_on_token_pane_border() {
        let app = drawn_app();
        let token = pane(&app, Focus::Token);
        assert!(app.save_button.width > 0);
        assert_eq!(app.save_button.y, token.bottom() - 1);
        assert!(!app.save_button.intersects(app.copy_button));
    }

    #[test]
    fn secret_from_file_is_one_line() {
        let app = App::new(None, Some("s3cret\n".into()), false);
        assert_eq!(app.secret.text(), "s3cret");
        let pem = "-----BEGIN PUBLIC KEY-----\nAAA\nBBB\n-----END PUBLIC KEY-----\n";
        let app = App::new(None, Some(pem.into()), false);
        assert!(!app.secret.text().contains('\n'));
    }

    fn payload_claim(app: &App, name: &str) -> Value {
        serde_json::from_str::<Value>(&app.payload.text()).unwrap()[name].clone()
    }

    fn type_text(app: &mut App, text: &str) {
        for c in text.chars() {
            app.on_key(key(c, KeyModifiers::NONE));
        }
    }

    #[test]
    fn editing_iat_by_date_resigns_token() {
        let mut app = App::new(None, None, false);
        app.on_key(KeyEvent::from(KeyCode::Tab));
        assert!(app.focus == Focus::Claims);
        assert_eq!(app.claim_editor.text(), "2018-01-18 01:30:22");

        app.on_key(key('u', KeyModifiers::CONTROL));
        assert_eq!(payload_claim(&app, "iat"), Value::Null, "empty removes");
        type_text(&mut app, "2020-01-01 00:00:00");
        assert_eq!(payload_claim(&app, "iat"), 1_577_836_800);
        assert_eq!(app.verification, Some(Verification::Verified));
        let decoded = jwt::decode(&app.token_text()).unwrap();
        assert_eq!(decoded.payload["iat"], 1_577_836_800);
        // Other claims and their order are kept.
        assert!(app.payload.text().find("\"sub\"") < app.payload.text().find("\"iat\""));

        // Undo in the date field goes back through the edits.
        app.on_key(key('z', KeyModifiers::CONTROL));
        assert_eq!(payload_claim(&app, "iat"), Value::Null);
    }

    #[test]
    fn invalid_date_keeps_payload_and_reports() {
        let mut app = App::new(None, None, false);
        let token = app.token_text();
        app.on_key(KeyEvent::from(KeyCode::Tab));
        type_text(&mut app, "x");
        assert!(app.claim_error.is_some());
        assert_eq!(app.token_text(), token);
        assert!(screen(&mut app).contains("Invalid date"));
        // Leaving the pane drops the unfinished text.
        app.on_key(KeyEvent::from(KeyCode::Tab));
        assert!(app.claim_error.is_none());
    }

    #[test]
    fn relative_exp_and_now() {
        let mut app = App::new(None, None, false);
        app.on_key(KeyEvent::from(KeyCode::Tab));
        app.on_key(KeyEvent::from(KeyCode::Down));
        app.on_key(KeyEvent::from(KeyCode::Down));
        assert_eq!(app.claim_selected, 2);
        assert_eq!(app.claim_editor.text(), "", "exp is not set");
        type_text(&mut app, "+1h");
        let exp = payload_claim(&app, "exp").as_i64().unwrap();
        assert!((exp - claims::now() - 3600).abs() <= 2);

        app.on_key(KeyEvent::from(KeyCode::Up));
        app.on_key(key('n', KeyModifiers::CONTROL));
        let nbf = payload_claim(&app, "nbf").as_i64().unwrap();
        assert!((nbf - claims::now()).abs() <= 2);
        assert_eq!(app.claim_editor.text(), claims::format_date(nbf));
    }

    #[test]
    fn now_button_is_clickable() {
        let mut app = App::new(None, None, false);
        screen(&mut app);
        let row = app.claim_rows[2];
        assert!(row.now.width > 0);
        click(&mut app, row.now.x + 1, row.now.y);
        assert!(app.focus == Focus::Claims);
        assert_eq!(app.claim_selected, 2);
        let exp = payload_claim(&app, "exp").as_i64().unwrap();
        assert!((exp - claims::now()).abs() <= 2);

        // Clicking a row selects it.
        let first = app.claim_rows[0].row;
        click(&mut app, first.x, first.y);
        assert_eq!(app.claim_selected, 0);
        assert_eq!(app.claim_editor.text(), "2018-01-18 01:30:22");
    }
}
