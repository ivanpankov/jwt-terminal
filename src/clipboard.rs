use std::io::{self, Write};

use base64::{Engine, engine::general_purpose::STANDARD};

/// Copies text to the system clipboard, falling back to the terminal's
/// OSC 52 sequence (works over SSH and inside tmux when enabled).
#[derive(Default)]
pub struct Clipboard {
    // On X11 the contents are served by this handle, so it must stay alive.
    system: Option<arboard::Clipboard>,
}

impl Clipboard {
    pub fn copy(&mut self, text: &str) -> Result<&'static str, String> {
        if self.system.is_none() {
            self.system = arboard::Clipboard::new().ok();
        }
        if let Some(cb) = &mut self.system
            && cb.set_text(text).is_ok()
        {
            return Ok("system clipboard");
        }
        self.system = None;

        let mut out = io::stdout();
        write!(out, "\x1b]52;c;{}\x07", STANDARD.encode(text))
            .and_then(|()| out.flush())
            .map_err(|e| e.to_string())?;
        Ok("terminal clipboard (OSC 52)")
    }
}
