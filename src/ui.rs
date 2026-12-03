use ratatui::{
    Frame,
    layout::{Constraint, Layout, Margin, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Paragraph, Scrollbar, ScrollbarOrientation, Wrap},
};

use crate::{
    app::{App, ClaimRow, Focus},
    claims::{self, State},
    editor::Editor,
    jwt::{Alg, Verification},
};

const HEADER_COLOR: Color = Color::Rgb(0xfb, 0x01, 0x5b);
const PAYLOAD_COLOR: Color = Color::Rgb(0xd6, 0x3a, 0xff);
const SIGNATURE_COLOR: Color = Color::Rgb(0x00, 0xb9, 0xf1);

/// Draws a scrollbar over the right border of `pane` when the editor's text
/// does not fit (scroll: auto). The border itself serves as the track.
fn draw_scrollbar(frame: &mut Frame, pane: Rect, editor: &Editor, color: Color) {
    let Some(mut state) = editor.scrollbar() else {
        return;
    };
    let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
        .begin_symbol(None)
        .end_symbol(None)
        .track_symbol(None)
        .thumb_symbol("█")
        .thumb_style(Style::new().fg(color));
    frame.render_stateful_widget(bar, pane.inner(Margin::new(0, 1)), &mut state);
}

fn block(title: &str, color: Color, focused: bool, error: Option<&str>) -> Block<'static> {
    let mut title_spans = vec![Span::styled(
        format!(" {title} "),
        Style::new().fg(color).add_modifier(Modifier::BOLD),
    )];
    let mut border = Style::new().fg(if focused { color } else { Color::DarkGray });
    if let Some(e) = error {
        title_spans.push(Span::styled(format!("✗ {e} "), Style::new().fg(Color::Red)));
        border = Style::new().fg(Color::Red);
    }
    Block::new()
        .borders(Borders::ALL)
        .border_type(if focused {
            BorderType::Thick
        } else {
            BorderType::Rounded
        })
        .border_style(border)
        .title(Line::from(title_spans))
}

/// One style per character: header, payload and signature get their own colors.
fn token_styles(token: &str) -> Vec<Style> {
    let mut part = 0;
    token
        .chars()
        .map(|c| {
            if c == '.' {
                part += 1;
                return Style::new().fg(Color::White);
            }
            Style::new().fg(match part {
                0 => HEADER_COLOR,
                1 => PAYLOAD_COLOR,
                _ => SIGNATURE_COLOR,
            })
        })
        .collect()
}

/// Per-line, per-character styles for lightweight JSON highlighting.
fn json_styles(text: &str) -> Vec<Vec<Style>> {
    text.split('\n')
        .map(|line| {
            let chars: Vec<char> = line.chars().collect();
            let mut styles = vec![Style::new(); chars.len()];
            let mut i = 0;
            while i < chars.len() {
                let c = chars[i];
                if c == '"' {
                    let start = i;
                    i += 1;
                    while i < chars.len() && chars[i] != '"' {
                        i += if chars[i] == '\\' { 2 } else { 1 };
                    }
                    let end = (i + 1).min(chars.len());
                    let is_key = chars[end..].iter().find(|c| !c.is_whitespace()) == Some(&':');
                    let color = if is_key { Color::Cyan } else { Color::Green };
                    styles[start..end].fill(Style::new().fg(color));
                    i = end;
                } else if c.is_ascii_alphanumeric() || c == '-' {
                    let start = i;
                    while i < chars.len()
                        && (chars[i].is_ascii_alphanumeric() || "-+.".contains(chars[i]))
                    {
                        i += 1;
                    }
                    styles[start..i].fill(Style::new().fg(Color::Yellow));
                } else {
                    i += 1;
                }
            }
            styles
        })
        .collect()
}

fn status_line(app: &App, alg: Option<&Alg>) -> Line<'static> {
    let (text, color) = if let Some(e) = &app.token_error {
        (format!("✗ Invalid token: {e}"), Color::Red)
    } else if let Some(e) = app.header_error.as_ref().or(app.payload_error.as_ref()) {
        (format!("✗ Invalid JSON: {e}"), Color::Red)
    } else if let Some(e) = &app.claim_error {
        (format!("✗ Invalid date: {e}"), Color::Red)
    } else if let Some(n) = &app.notice {
        (format!("! {n}"), Color::Yellow)
    } else {
        match &app.verification {
            Some(Verification::Verified) => ("✓ Signature verified".to_string(), Color::Green),
            Some(Verification::Invalid) => ("✗ Invalid signature".to_string(), Color::Red),
            Some(Verification::NoSecret) if alg.is_some_and(|a| !a.is_hmac()) => (
                "! Paste the public key (PEM or JWK) to verify the signature".to_string(),
                Color::Yellow,
            ),
            Some(Verification::NoSecret) => (
                "! Enter a secret to verify the signature".to_string(),
                Color::Yellow,
            ),
            Some(Verification::BadKey(e)) => (format!("✗ Cannot verify: {e}"), Color::Red),
            Some(Verification::NoneAlg) => (
                "! Unsecured token (alg \"none\")".to_string(),
                Color::Yellow,
            ),
            Some(Verification::MissingAlg) => (
                "✗ Cannot verify: header has no \"alg\" field".to_string(),
                Color::Red,
            ),
            Some(Verification::Unsupported(a)) => (
                format!("! Cannot verify: algorithm {a} is not supported"),
                Color::Yellow,
            ),
            None => ("Paste a token on the left".to_string(), Color::DarkGray),
        }
    };
    Line::styled(text, Style::new().fg(color).add_modifier(Modifier::BOLD))
}

/// Width of the editable date column ("YYYY-MM-DD HH:MM:SS" plus room).
const DATE_WIDTH: u16 = 20;

/// The Time Claims pane: one row per claim with an editable date and a
/// "Now" button. Records row positions in `app.claim_rows` for the mouse.
fn draw_claims(frame: &mut Frame, app: &mut App, area: Rect, now: i64) {
    let focused = app.focus == Focus::Claims;
    let title = if focused {
        "Time Claims (UTC) · ↑↓ select · Ctrl+N now"
    } else {
        "Time Claims (UTC)"
    };
    let b = block(title, Color::Gray, focused, None);
    let inner = b.inner(area);
    frame.render_widget(b, area);
    app.claim_rows.clear();

    let dim = Style::new().fg(Color::DarkGray);
    let Ok(payload) = serde_json::from_str(&app.payload.text()) else {
        frame.render_widget(
            Paragraph::new("Payload is not valid JSON").style(dim),
            inner,
        );
        return;
    };
    let show_label = inner.width >= 64;
    for (i, c) in claims::time_claims(&payload, now).into_iter().enumerate() {
        let y = inner.y + u16::try_from(i).unwrap_or(u16::MAX);
        if y >= inner.bottom() {
            break;
        }
        let row = Rect::new(inner.x, y, inner.width, 1);
        let [name_a, label_a, field_a, note_a, now_a] = Layout::horizontal([
            Constraint::Length(4),
            Constraint::Length(if show_label { 11 } else { 0 }),
            Constraint::Length(DATE_WIDTH),
            Constraint::Min(0),
            Constraint::Length(5),
        ])
        .areas(row);
        let editing = focused && i == app.claim_selected;

        let mut name_style = Style::new().fg(Color::Cyan);
        if editing {
            name_style = name_style.add_modifier(Modifier::REVERSED | Modifier::BOLD);
        }
        frame.render_widget(Paragraph::new(c.name).style(name_style), name_a);
        frame.render_widget(Paragraph::new(c.label).style(dim), label_a);

        let (note, color) = if editing && app.claim_error.is_some() {
            ("✗ invalid date".to_string(), Color::Red)
        } else {
            let color = match c.state {
                State::Ok => Color::Gray,
                State::NotSet => Color::DarkGray,
                State::Warning => Color::Yellow,
                State::Error => Color::Red,
            };
            (c.note, color)
        };
        if editing {
            let field = Style::new().fg(Color::White).bg(Color::DarkGray);
            frame.render_widget(Paragraph::new("").style(field), field_a);
            app.claim_editor.render(frame, field_a, true, &|_, _| field);
        } else if c.state == State::NotSet {
            frame.render_widget(Paragraph::new("—").style(dim), field_a);
        } else {
            frame.render_widget(Paragraph::new(c.date), field_a);
        }
        let bold = if matches!(color, Color::Gray | Color::DarkGray) {
            Modifier::empty()
        } else {
            Modifier::BOLD
        };
        frame.render_widget(
            Paragraph::new(note).style(Style::new().fg(color).add_modifier(bold)),
            note_a,
        );
        frame.render_widget(
            Paragraph::new("Now")
                .alignment(ratatui::layout::Alignment::Center)
                .style(Style::new().fg(Color::Black).bg(SIGNATURE_COLOR)),
            now_a,
        );
        app.claim_rows.push(ClaimRow { row, now: now_a });
    }
}

/// A clickable label drawn over the right end of a block's top border.
fn border_button(frame: &mut Frame, area: Rect, label: &str, style: Style) -> Rect {
    button_at(frame, area, area.y, label, style)
}

/// Like [`border_button`], but on the bottom border.
fn bottom_border_button(frame: &mut Frame, area: Rect, label: &str, style: Style) -> Rect {
    button_at(frame, area, area.bottom().saturating_sub(1), label, style)
}

fn button_at(frame: &mut Frame, area: Rect, y: u16, label: &str, style: Style) -> Rect {
    let width = u16::try_from(label.chars().count()).unwrap_or(u16::MAX);
    let rect = Rect::new(area.right().saturating_sub(width + 1), y, width, 1).intersection(area);
    frame.render_widget(Paragraph::new(label.to_string()).style(style), rect);
    rect
}

const HINTS: [&str; 7] = [
    "Click/Tab: pane",
    "Ctrl+Y: copy",
    "Ctrl+S: save",
    "Ctrl+B: base64 secret",
    "Ctrl+Z/R: undo/redo",
    "Ctrl+U: clear to line start",
    "Ctrl+Q: quit",
];

/// The key hints packed into as few lines of `width` columns as possible,
/// breaking only between hints.
fn hint_lines(width: u16) -> Vec<Line<'static>> {
    let mut lines: Vec<String> = Vec::new();
    for hint in HINTS {
        match lines.last_mut() {
            Some(line) if line.chars().count() + 3 + hint.len() <= usize::from(width) => {
                line.push_str(" │ ");
                line.push_str(hint);
            }
            _ => lines.push(format!(" {hint}")),
        }
    }
    lines.into_iter().map(Line::from).collect()
}

pub fn draw(frame: &mut Frame, app: &mut App) {
    let alg = serde_json::from_str(&app.header.text())
        .ok()
        .and_then(|h| Alg::from_header(&h).ok());

    // The footer grows to a second line when the hints do not fit in one.
    let hints = hint_lines(frame.area().width);
    let footer_height = u16::try_from(hints.len()).unwrap_or(u16::MAX);
    let [body, footer] = Layout::vertical([Constraint::Min(0), Constraint::Length(footer_height)])
        .areas(frame.area());
    let [left, right] = Layout::horizontal([Constraint::Percentage(50); 2]).areas(body);
    let claims_height = u16::try_from(claims::CLAIMS.len()).unwrap_or(u16::MAX) + 2;
    let formula = alg
        .as_ref()
        .map_or_else(|| "Unknown algorithm".to_string(), Alg::formula);
    let verify = Paragraph::new(vec![
        Line::styled(formula, Style::new().fg(Color::Gray)),
        Line::default(),
        status_line(app, alg.as_ref()),
    ])
    .wrap(Wrap { trim: false });
    // The verify pane grows to fit its wrapped text (plus borders).
    let verify_height =
        u16::try_from(verify.line_count(left.width.saturating_sub(2))).unwrap_or(u16::MAX) + 2;
    let [token_area, claims_area, secret_area, verify_area] = Layout::vertical([
        Constraint::Min(5),
        Constraint::Length(claims_height),
        Constraint::Length(3),
        Constraint::Length(verify_height),
    ])
    .areas(left);
    let [header_area, payload_area] =
        Layout::vertical([Constraint::Percentage(30), Constraint::Min(5)]).areas(right);

    let focus = app.focus;

    let b = block(
        "JSON Web Token (JWT)",
        Color::White,
        focus == Focus::Token,
        None,
    );
    let inner = b.inner(token_area);
    frame.render_widget(b, token_area);
    app.pane_areas = vec![
        (Focus::Token, token_area),
        (Focus::Claims, claims_area),
        (Focus::Secret, secret_area),
        (Focus::Header, header_area),
        (Focus::Payload, payload_area),
    ];
    app.copy_button = border_button(
        frame,
        token_area,
        " Copy (Ctrl+Y) ",
        Style::new()
            .fg(Color::Black)
            .bg(Color::White)
            .add_modifier(Modifier::BOLD),
    );
    app.save_button = bottom_border_button(
        frame,
        token_area,
        " Save (Ctrl+S) ",
        Style::new()
            .fg(Color::Black)
            .bg(Color::White)
            .add_modifier(Modifier::BOLD),
    );

    let styles = token_styles(&app.token.text());
    app.token
        .render(frame, inner, focus == Focus::Token, &|_, c| {
            styles.get(c).copied().unwrap_or_default()
        });
    draw_scrollbar(frame, token_area, &app.token, Color::White);

    draw_claims(frame, app, claims_area, claims::now());

    let hmac = alg.as_ref().is_none_or(Alg::is_hmac);
    let title = if hmac {
        "Secret"
    } else {
        "Public Key (PEM, JWK or JWKS)"
    };
    let b = block(title, SIGNATURE_COLOR, focus == Focus::Secret, None);
    let inner = b.inner(secret_area);
    frame.render_widget(b, secret_area);
    app.base64_button = if hmac {
        let label = if app.secret_base64 {
            " [x] base64 "
        } else {
            " [ ] base64 "
        };
        border_button(frame, secret_area, label, Style::new().fg(SIGNATURE_COLOR))
    } else {
        Rect::default()
    };
    app.secret
        .render(frame, inner, focus == Focus::Secret, &|_, _| Style::new());
    draw_scrollbar(frame, secret_area, &app.secret, SIGNATURE_COLOR);

    for (editor_focus, area, title, color) in [
        (
            Focus::Header,
            header_area,
            "Header: Algorithm & Token Type",
            HEADER_COLOR,
        ),
        (Focus::Payload, payload_area, "Payload: Data", PAYLOAD_COLOR),
    ] {
        let (editor, error) = if editor_focus == Focus::Header {
            (&mut app.header, app.header_error.as_deref())
        } else {
            (&mut app.payload, app.payload_error.as_deref())
        };
        let b = block(title, color, focus == editor_focus, error);
        let inner = b.inner(area);
        frame.render_widget(b, area);
        let styles = json_styles(&editor.text());
        editor.render(frame, inner, focus == editor_focus, &|r, c| {
            styles
                .get(r)
                .and_then(|l| l.get(c))
                .copied()
                .unwrap_or_default()
        });
        draw_scrollbar(frame, area, editor, color);
    }

    // Formula, then the verification result, both without inner borders.
    let b = block("Verify Signature", SIGNATURE_COLOR, false, None);
    let inner = b.inner(verify_area);
    frame.render_widget(b, verify_area);
    frame.render_widget(verify, inner);

    let footer_text = match &app.message {
        Some(m) => Paragraph::new(format!(" {m}")).style(Style::new().fg(if m.starts_with('✓') {
            Color::Green
        } else {
            Color::Red
        })),
        None => Paragraph::new(hints).style(Style::new().fg(Color::DarkGray)),
    };
    frame.render_widget(footer_text, footer);
}
