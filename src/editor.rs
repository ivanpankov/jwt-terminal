use ratatui::{
    Frame,
    crossterm::event::{KeyCode, KeyEvent, KeyModifiers},
    layout::{Position, Rect},
    style::Style,
    text::{Line, Span},
    widgets::{Paragraph, ScrollbarState},
};
use unicode_width::UnicodeWidthChar;

const MAX_HISTORY: usize = 200;

#[derive(Clone)]
struct Snapshot {
    lines: Vec<String>,
    row: usize,
    col: usize,
}

/// Consecutive edits of the same coalescing kind form one undo step.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Edit {
    Typing,
    Deleting,
    Other,
}

/// Minimal text editor with soft wrapping (characters are wrapped at the
/// widget width, which suits long unbroken JWT strings).
pub struct Editor {
    lines: Vec<String>,
    row: usize,
    col: usize,
    scroll: usize,
    multiline: bool,
    wrap_width: usize,
    /// Inner area from the last render, used for mouse hit-testing.
    area: Rect,
    /// Number of wrapped (visual) lines at the last render.
    visual_len: usize,
    /// Scroll to keep the cursor visible on the next render.
    follow: bool,
    undo: Vec<Snapshot>,
    redo: Vec<Snapshot>,
    last_edit: Option<Edit>,
}

/// Terminals on Windows (and some on Linux) report AltGr as Ctrl+Alt, so a
/// character typed that way, such as `{` or `@` on many European layouts,
/// is text, not a shortcut.
pub fn is_altgr(key: KeyEvent) -> bool {
    key.modifiers
        .contains(KeyModifiers::CONTROL | KeyModifiers::ALT)
}

/// True for a Ctrl shortcut (not an AltGr character).
pub fn is_ctrl(key: KeyEvent) -> bool {
    key.modifiers.contains(KeyModifiers::CONTROL) && !is_altgr(key)
}

/// True when a character key should be inserted as text.
fn is_text(key: KeyEvent) -> bool {
    is_altgr(key)
        || !key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
}

fn byte_idx(s: &str, col: usize) -> usize {
    s.char_indices().nth(col).map_or(s.len(), |(i, _)| i)
}

/// Terminal columns a character occupies (2 for CJK and most emoji).
fn char_width(c: char) -> usize {
    c.width().unwrap_or(0)
}

/// Character index at which each visual row of `chars` starts when wrapped
/// at `w` columns. A wide character that does not fit moves to the next
/// row. A line that exactly fills its last row gets an extra empty row, so
/// the cursor has somewhere to sit at the end.
fn row_starts(chars: &[char], w: usize) -> Vec<usize> {
    let mut starts = vec![0];
    let mut used = 0;
    for (i, &c) in chars.iter().enumerate() {
        let cw = char_width(c);
        if used + cw > w && used > 0 {
            starts.push(i);
            used = 0;
        }
        used += cw;
    }
    if used >= w {
        starts.push(chars.len());
    }
    starts
}

/// Visual row of `col` and its screen column within that row.
fn locate(chars: &[char], starts: &[usize], col: usize) -> (usize, usize) {
    let k = starts.iter().rposition(|&s| s <= col).unwrap_or(0);
    let x = chars[starts[k]..col].iter().map(|&c| char_width(c)).sum();
    (k, x)
}

/// Character index on visual row `k` that is closest to screen column `x`.
fn col_at(chars: &[char], starts: &[usize], k: usize, x: usize) -> usize {
    let (start, last) = (starts[k], k + 1 == starts.len());
    let end = starts.get(k + 1).copied().unwrap_or(chars.len());
    let (mut i, mut used) = (start, 0);
    while i < end && used + char_width(chars[i]) <= x {
        used += char_width(chars[i]);
        i += 1;
    }
    // Only the last row can hold the cursor after its final character;
    // elsewhere that position is the start of the next row.
    if i == end && !last && end > start {
        end - 1
    } else {
        i
    }
}

impl Editor {
    pub fn new(multiline: bool) -> Self {
        Editor {
            lines: vec![String::new()],
            row: 0,
            col: 0,
            scroll: 0,
            multiline,
            wrap_width: 80,
            area: Rect::default(),
            visual_len: 0,
            follow: true,
            undo: Vec::new(),
            redo: Vec::new(),
            last_edit: None,
        }
    }

    pub fn text(&self) -> String {
        self.lines.join("\n")
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot {
            lines: self.lines.clone(),
            row: self.row,
            col: self.col,
        }
    }

    fn restore(&mut self, s: Snapshot) {
        self.lines = s.lines;
        self.row = s.row;
        self.col = s.col;
        self.follow = true;
        self.last_edit = None;
    }

    fn push_undo(&mut self, snapshot: Snapshot) {
        if self.undo.len() == MAX_HISTORY {
            self.undo.remove(0);
        }
        self.undo.push(snapshot);
        self.redo.clear();
    }

    pub fn clear_history(&mut self) {
        self.undo.clear();
        self.redo.clear();
        self.last_edit = None;
    }

    /// Returns true if the text changed.
    fn undo(&mut self) -> bool {
        let Some(prev) = self.undo.pop() else {
            return false;
        };
        self.redo.push(self.snapshot());
        self.restore(prev);
        true
    }

    fn redo(&mut self) -> bool {
        let Some(next) = self.redo.pop() else {
            return false;
        };
        self.undo.push(self.snapshot());
        self.restore(next);
        true
    }

    pub fn set_text(&mut self, text: &str) {
        if self.text() != text {
            self.push_undo(self.snapshot());
            self.last_edit = None;
        }
        self.follow = true;
        self.lines = text.split('\n').map(str::to_string).collect();
        self.row = self.row.min(self.lines.len() - 1);
        self.col = self.col.min(self.line_len());
    }

    /// Replaces the text and moves the cursor to the end.
    pub fn set_text_and_go_end(&mut self, text: &str) {
        self.set_text(text);
        self.row = self.lines.len() - 1;
        self.col = self.line_len();
    }

    fn line_len(&self) -> usize {
        self.lines[self.row].chars().count()
    }

    pub fn insert_str(&mut self, s: &str) {
        let before = self.snapshot();
        self.insert_str_raw(s);
        if self.lines != before.lines {
            self.push_undo(before);
            self.last_edit = None;
        }
    }

    fn insert_str_raw(&mut self, s: &str) {
        self.follow = true;
        // Pasted text carries its own indentation, so line breaks are
        // inserted without auto-indent. CRLF counts as a single break.
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\r' if chars.peek() == Some(&'\n') => {}
                '\n' | '\r' if self.multiline => self.split_line(false),
                '\n' | '\r' => {}
                '\t' => (0..2).for_each(|_| self.insert_char(' ')),
                c if !c.is_control() => self.insert_char(c),
                _ => {}
            }
        }
    }

    fn insert_char(&mut self, c: char) {
        let at = byte_idx(&self.lines[self.row], self.col);
        self.lines[self.row].insert(at, c);
        self.col += 1;
    }

    /// Breaks the line at the cursor, optionally keeping the current
    /// line's indentation (for Enter, not for pasted text).
    fn split_line(&mut self, keep_indent: bool) {
        let at = byte_idx(&self.lines[self.row], self.col);
        let rest = self.lines[self.row].split_off(at);
        let indent: String = if keep_indent {
            self.lines[self.row]
                .chars()
                .take_while(|c| *c == ' ')
                .collect()
        } else {
            String::new()
        };
        self.col = indent.chars().count();
        self.lines.insert(self.row + 1, format!("{indent}{rest}"));
        self.row += 1;
    }

    fn backspace(&mut self) {
        if self.col > 0 {
            let at = byte_idx(&self.lines[self.row], self.col - 1);
            self.lines[self.row].remove(at);
            self.col -= 1;
        } else if self.row > 0 {
            let line = self.lines.remove(self.row);
            self.row -= 1;
            self.col = self.line_len();
            self.lines[self.row].push_str(&line);
        }
    }

    fn delete(&mut self) {
        if self.col < self.line_len() {
            let at = byte_idx(&self.lines[self.row], self.col);
            self.lines[self.row].remove(at);
        } else if self.row + 1 < self.lines.len() {
            let next = self.lines.remove(self.row + 1);
            self.lines[self.row].push_str(&next);
        }
    }

    fn left(&mut self) {
        if self.col > 0 {
            self.col -= 1;
        } else if self.row > 0 {
            self.row -= 1;
            self.col = self.line_len();
        }
    }

    fn right(&mut self) {
        if self.col < self.line_len() {
            self.col += 1;
        } else if self.row + 1 < self.lines.len() {
            self.row += 1;
            self.col = 0;
        }
    }

    /// The current line as characters, with its visual row starts.
    fn layout(&self, row: usize) -> (Vec<char>, Vec<usize>) {
        let chars: Vec<char> = self.lines[row].chars().collect();
        let starts = row_starts(&chars, self.wrap_width);
        (chars, starts)
    }

    fn up(&mut self) {
        let (chars, starts) = self.layout(self.row);
        let (k, x) = locate(&chars, &starts, self.col);
        if k > 0 {
            self.col = col_at(&chars, &starts, k - 1, x);
        } else if self.row > 0 {
            self.row -= 1;
            let (chars, starts) = self.layout(self.row);
            self.col = col_at(&chars, &starts, starts.len() - 1, x);
        } else {
            self.col = 0;
        }
    }

    fn down(&mut self) {
        let (chars, starts) = self.layout(self.row);
        let (k, x) = locate(&chars, &starts, self.col);
        if k + 1 < starts.len() {
            self.col = col_at(&chars, &starts, k + 1, x);
        } else if self.row + 1 < self.lines.len() {
            self.row += 1;
            let (chars, starts) = self.layout(self.row);
            self.col = col_at(&chars, &starts, 0, x);
        } else {
            self.col = chars.len();
        }
    }

    /// Applies a key press; returns true if the text changed.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        let ctrl = is_ctrl(key);
        let shift = key.modifiers.contains(KeyModifiers::SHIFT);
        if let KeyCode::Char(c) = key.code
            && ctrl
        {
            match c.to_ascii_lowercase() {
                'z' if shift => return self.redo(),
                'z' => return self.undo(),
                'r' => return self.redo(),
                _ => {}
            }
        }

        let before = self.snapshot();
        let kind = match key.code {
            KeyCode::Char(_) if is_text(key) => Edit::Typing,
            KeyCode::Backspace | KeyCode::Delete => Edit::Deleting,
            _ => Edit::Other,
        };
        let changed = self.apply_key(key);
        if !changed {
            self.last_edit = None;
        } else {
            if kind == Edit::Other || self.last_edit != Some(kind) {
                self.push_undo(before);
            }
            self.last_edit = Some(kind);
        }
        changed
    }

    fn apply_key(&mut self, key: KeyEvent) -> bool {
        self.follow = true;
        let ctrl = is_ctrl(key);
        match key.code {
            KeyCode::Char('u') if ctrl => {
                let at = byte_idx(&self.lines[self.row], self.col);
                self.lines[self.row].drain(..at);
                let changed = self.col > 0;
                self.col = 0;
                return changed;
            }
            KeyCode::Char('a') if ctrl => self.col = 0,
            KeyCode::Char('e') if ctrl => self.col = self.line_len(),
            KeyCode::Char(c) if is_text(key) => {
                self.insert_char(c);
                return true;
            }
            KeyCode::Enter if self.multiline => {
                self.split_line(true);
                return true;
            }
            KeyCode::Backspace => {
                let before = (self.row, self.col);
                self.backspace();
                return before != (self.row, self.col);
            }
            KeyCode::Delete => {
                let before = self.lines.iter().map(String::len).sum::<usize>() + self.lines.len();
                self.delete();
                return before
                    != self.lines.iter().map(String::len).sum::<usize>() + self.lines.len();
            }
            KeyCode::Left => self.left(),
            KeyCode::Right => self.right(),
            KeyCode::Up => self.up(),
            KeyCode::Down => self.down(),
            KeyCode::PageUp => {
                for _ in 1..self.area.height.max(2) {
                    self.up();
                }
            }
            KeyCode::PageDown => {
                for _ in 1..self.area.height.max(2) {
                    self.down();
                }
            }
            KeyCode::Home => self.col = 0,
            KeyCode::End => self.col = self.line_len(),
            _ => {}
        }
        false
    }

    pub fn contains(&self, x: u16, y: u16) -> bool {
        self.area.contains(Position::new(x, y))
    }

    /// Moves the cursor to the character under a screen position.
    pub fn click(&mut self, x: u16, y: u16) {
        let vrow = self.scroll + y.saturating_sub(self.area.y) as usize;
        let vcol = x.saturating_sub(self.area.x) as usize;
        self.follow = true;
        self.last_edit = None;
        let mut first = 0;
        for r in 0..self.lines.len() {
            let (chars, starts) = self.layout(r);
            if vrow < first + starts.len() {
                self.row = r;
                self.col = col_at(&chars, &starts, vrow - first, vcol);
                return;
            }
            first += starts.len();
        }
        self.row = self.lines.len() - 1;
        self.col = self.line_len();
    }

    pub fn scroll_by(&mut self, delta: isize) {
        self.scroll = self.scroll.saturating_add_signed(delta);
    }

    fn max_scroll(&self) -> usize {
        self.visual_len.saturating_sub(self.area.height as usize)
    }

    /// Scrollbar state when the text is taller than the view, else `None`.
    pub fn scrollbar(&self) -> Option<ScrollbarState> {
        let max = self.max_scroll();
        (max > 0).then(|| {
            ScrollbarState::new(max + 1)
                .position(self.scroll)
                .viewport_content_length(self.area.height as usize)
        })
    }

    /// Scrolls so that screen row `y` on a scrollbar beside the view maps
    /// proportionally to a position in the text (top row = start, bottom
    /// row = end).
    pub fn scroll_to(&mut self, y: u16) {
        let track = self.area.height.saturating_sub(1) as usize;
        let offset = (y.saturating_sub(self.area.y) as usize).min(track);
        self.scroll = (offset * self.max_scroll() + track / 2)
            .checked_div(track)
            .unwrap_or(0);
    }

    /// Draws the text (no border). `style_at(row, col)` gives the style of
    /// a character, addressed by logical line and column.
    pub fn render(
        &mut self,
        frame: &mut Frame,
        area: Rect,
        focused: bool,
        style_at: &dyn Fn(usize, usize) -> Style,
    ) {
        if area.width == 0 || area.height == 0 {
            return;
        }
        let w = area.width as usize;
        self.wrap_width = w;
        self.area = area;

        let mut visual: Vec<Line> = Vec::new();
        let (mut cursor_visual, mut cursor_x) = (0, 0);
        for r in 0..self.lines.len() {
            let (chars, starts) = self.layout(r);
            if r == self.row {
                let (k, x) = locate(&chars, &starts, self.col);
                cursor_visual = visual.len() + k;
                cursor_x = x;
            }
            for (k, &start) in starts.iter().enumerate() {
                let end = starts.get(k + 1).copied().unwrap_or(chars.len());
                let spans: Vec<Span> = (start..end)
                    .map(|i| Span::styled(chars[i].to_string(), style_at(r, i)))
                    .collect();
                visual.push(Line::from(spans));
            }
        }

        let height = area.height as usize;
        self.visual_len = visual.len();
        if self.follow {
            self.follow = false;
            if cursor_visual < self.scroll {
                self.scroll = cursor_visual;
            } else if cursor_visual >= self.scroll + height {
                self.scroll = cursor_visual + 1 - height;
            }
        }
        self.scroll = self.scroll.min(visual.len().saturating_sub(height));

        frame.render_widget(Paragraph::new(visual).scroll((self.scroll as u16, 0)), area);
        if focused && (self.scroll..self.scroll + height).contains(&cursor_visual) {
            frame.set_cursor_position(Position::new(
                area.x + cursor_x.min(w - 1) as u16,
                area.y + (cursor_visual - self.scroll) as u16,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_keys_move_by_a_page() {
        let mut e = Editor::new(true);
        e.set_text(
            &(0..50)
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join("\n"),
        );
        e.row = 0;
        e.area = Rect::new(0, 0, 10, 10);
        e.handle_key(KeyEvent::from(KeyCode::PageDown));
        assert_eq!(e.row, 9);
        e.handle_key(KeyEvent::from(KeyCode::PageUp));
        assert_eq!(e.row, 0);
    }

    #[test]
    fn pasted_json_keeps_its_own_indentation() {
        let mut e = Editor::new(true);
        let json = "{\n  \"a\": {\n    \"b\": 1\n  }\n}";
        e.insert_str(json);
        assert_eq!(e.text(), json);
    }

    #[test]
    fn crlf_paste_is_one_line_break() {
        let mut e = Editor::new(true);
        e.insert_str("{\r\n  \"a\": 1\r\n}");
        assert_eq!(e.text(), "{\n  \"a\": 1\n}");
        let mut single = Editor::new(false);
        single.insert_str("abc\r\ndef");
        assert_eq!(single.text(), "abcdef");
    }

    #[test]
    fn enter_keeps_indentation() {
        let mut e = Editor::new(true);
        e.set_text_and_go_end("  \"a\": 1,");
        assert!(e.handle_key(KeyEvent::from(KeyCode::Enter)));
        assert_eq!(e.text(), "  \"a\": 1,\n  ");
    }

    #[test]
    fn altgr_characters_are_typed() {
        let mut e = Editor::new(true);
        let altgr = KeyModifiers::CONTROL | KeyModifiers::ALT;
        assert!(e.handle_key(KeyEvent::new(KeyCode::Char('{'), altgr)));
        assert!(!e.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::ALT)));
        assert!(!e.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::CONTROL)));
        assert_eq!(e.text(), "{");
    }

    #[test]
    fn ctrl_u_at_line_start_is_not_an_edit() {
        let mut e = Editor::new(false);
        e.set_text("abc");
        e.clear_history();
        let ctrl_u = KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL);
        assert!(!e.handle_key(ctrl_u));
        e.handle_key(KeyEvent::from(KeyCode::End));
        assert!(e.handle_key(ctrl_u));
        assert_eq!(e.text(), "");
    }

    fn chars(s: &str) -> Vec<char> {
        s.chars().collect()
    }

    #[test]
    fn wide_characters_wrap_by_display_width() {
        // Widths 2,2,2,1,1,1 in 4 columns: "日本" | "語ab" | "c".
        let line = chars("日本語abc");
        let starts = row_starts(&line, 4);
        assert_eq!(starts, [0, 2, 5]);
        assert_eq!(locate(&line, &starts, 3), (1, 2));
        assert_eq!(col_at(&line, &starts, 1, 3), 4);
        // A wide character that would straddle the edge moves down.
        assert_eq!(row_starts(&chars("ab日"), 3), [0, 2]);
        // Past the end of a non-last row, the cursor stays on that row.
        let line = chars("ab日");
        assert_eq!(col_at(&line, &row_starts(&line, 3), 0, 9), 1);
        // Exactly full rows get an extra row for the cursor.
        assert_eq!(row_starts(&chars("abcd"), 4), [0, 4]);
        assert_eq!(row_starts(&chars(""), 4), [0]);
    }

    fn render(e: &mut Editor, width: u16, height: u16) -> Position {
        let backend = ratatui::backend::TestBackend::new(width, height);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        terminal
            .draw(|f| e.render(f, f.area(), true, &|_, _| Style::new()))
            .unwrap();
        terminal.get_cursor_position().unwrap()
    }

    #[test]
    fn cursor_and_navigation_with_wide_characters() {
        let mut e = Editor::new(true);
        e.set_text_and_go_end("日本語abc");
        assert_eq!(render(&mut e, 4, 5), Position::new(1, 2));
        e.handle_key(KeyEvent::from(KeyCode::Home));
        e.handle_key(KeyEvent::from(KeyCode::Right));
        assert_eq!(render(&mut e, 4, 5), Position::new(2, 0));
        e.handle_key(KeyEvent::from(KeyCode::Down));
        assert_eq!((e.row, e.col), (0, 3)); // after "語"
        assert_eq!(render(&mut e, 4, 5), Position::new(2, 1));
        e.handle_key(KeyEvent::from(KeyCode::Up));
        assert_eq!(e.col, 1);
        e.click(1, 1); // second half of "語" -> before it
        assert_eq!(e.col, 2);
        e.click(3, 0); // second half of "本" -> before it
        assert_eq!(e.col, 1);
        e.click(3, 2); // past the end of the last row
        assert_eq!(e.col, 6);
    }
}
