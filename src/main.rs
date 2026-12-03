mod app;
mod claims;
mod clipboard;
mod dotenv;
mod editor;
mod jwt;
mod keys;
mod ui;

use std::{
    io,
    path::{Path, PathBuf},
    time::Duration,
};

use ratatui::crossterm::{
    event::{
        self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
        Event, KeyEventKind,
    },
    execute,
};

use app::{App, DEFAULT_TOKEN_FILE};

const USAGE: &str = "\
Usage: jwt-terminal [TOKEN] [OPTIONS]

Decode, verify and edit JSON Web Tokens.

Options:
  -s, --secret SECRET     HMAC secret, or public key (PEM/JWK) for RS/PS/ES/EdDSA
  -f, --secret-file FILE  Read the secret or public key from a file
  -b, --base64-secret     The HMAC secret is base64-encoded
  -t, --token-file FILE   Open the token from FILE; Ctrl+S saves it back there
                          (default: token.jwt, created on first save)
  -h, --help              Show this help

Without -s or -f the secret is taken from the JWT_SECRET environment variable,
or from a .env file in the current directory. JWT_SECRET_BASE64=true does the
same as -b. JWT_TOKEN_FILE does the same as -t. Without TOKEN, the token file
is opened if it exists, otherwise JWT_DEFAULT_TOKEN if set.";

struct Args {
    token: Option<String>,
    token_file: Option<PathBuf>,
    secret: Option<String>,
    secret_base64: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut parsed = Args {
        token: None,
        token_file: None,
        secret: None,
        secret_base64: false,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            "-s" | "--secret" | "-f" | "--secret-file" if parsed.secret.is_some() => {
                return Err("give only one of --secret and --secret-file".to_string());
            }
            "-s" | "--secret" => {
                parsed.secret = Some(args.next().ok_or("--secret needs a value")?);
            }
            "-f" | "--secret-file" => {
                let path = args.next().ok_or("--secret-file needs a path")?;
                let text = std::fs::read_to_string(&path)
                    .map_err(|e| format!("cannot read {path}: {e}"))?;
                parsed.secret = Some(text);
            }
            "-b" | "--base64-secret" => parsed.secret_base64 = true,
            "-t" | "--token-file" => {
                parsed.token_file = Some(args.next().ok_or("--token-file needs a path")?.into());
            }
            _ if parsed.token.is_none() && !arg.starts_with('-') => parsed.token = Some(arg),
            _ => return Err(format!("unexpected argument '{arg}'\n\n{USAGE}")),
        }
    }
    if parsed.token_file.is_none() {
        parsed.token_file = setting("JWT_TOKEN_FILE").map(PathBuf::from);
    }
    if parsed.token.is_none() {
        let path = parsed
            .token_file
            .as_deref()
            .unwrap_or(Path::new(DEFAULT_TOKEN_FILE));
        parsed.token = match std::fs::read_to_string(path) {
            Ok(text) => Some(text.trim().to_string()).filter(|t| !t.is_empty()),
            // A missing file is fine: the first save creates it.
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        };
    }
    if parsed.token.is_none() {
        parsed.token = setting("JWT_DEFAULT_TOKEN");
    }
    if parsed.secret.is_none() {
        parsed.secret = setting("JWT_SECRET");
        if !parsed.secret_base64 {
            parsed.secret_base64 = setting("JWT_SECRET_BASE64")
                .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
        }
    }
    Ok(parsed)
}

/// Reads a setting from the environment, falling back to `./.env`. Empty
/// values count as unset.
fn setting(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| dotenv::lookup(key).filter(|v| !v.is_empty()))
}

fn main() -> io::Result<()> {
    let args = match parse_args() {
        Ok(args) => args,
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(2);
        }
    };
    let mut app = App::new(args.token, args.secret, args.secret_base64);
    if let Some(path) = args.token_file {
        app.token_file = path;
    }

    let mut terminal = ratatui::init();
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = execute!(io::stdout(), DisableBracketedPaste, DisableMouseCapture);
        hook(info);
    }));
    let result = execute!(io::stdout(), EnableBracketedPaste, EnableMouseCapture)
        .and_then(|()| run(&mut terminal, &mut app));
    let _ = execute!(io::stdout(), DisableBracketedPaste, DisableMouseCapture);
    ratatui::restore();
    result
}

fn run(terminal: &mut ratatui::DefaultTerminal, app: &mut App) -> io::Result<()> {
    while !app.should_quit {
        terminal.draw(|frame| ui::draw(frame, app))?;
        // Redraw at least once a second so relative times ("expires in 4m")
        // stay current.
        if !event::poll(Duration::from_secs(1))? {
            continue;
        }
        match event::read()? {
            Event::Key(key) if key.kind != KeyEventKind::Release => app.on_key(key),
            Event::Mouse(mouse) => app.on_mouse(mouse),
            Event::Paste(text) => app.on_paste(&text),
            _ => {}
        }
    }
    Ok(())
}
