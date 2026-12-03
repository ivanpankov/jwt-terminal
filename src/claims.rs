//! The registered time claims (`iat`, `nbf`, `exp`): human-readable view
//! and parsing of dates typed by the user. All dates are UTC.

use serde_json::Value;

/// The editable time claims, in display order: (name, label).
pub const CLAIMS: [(&str, &str); 3] = [
    ("iat", "Issued at"),
    ("nbf", "Not before"),
    ("exp", "Expires"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Ok,
    NotSet,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeClaim {
    pub name: &'static str,
    pub label: &'static str,
    /// "YYYY-MM-DD HH:MM:SS", the raw value if it is not a number, or
    /// empty when the claim is absent.
    pub date: String,
    /// Relative time and verdict, e.g. "in 4m 10s" or "expired 3d 2h ago".
    pub note: String,
    pub state: State,
}

/// NumericDates above this are almost certainly milliseconds (year 5138+).
const MILLIS_THRESHOLD: i64 = 100_000_000_000;

/// Allowed clock skew before an `iat` counts as being in the future.
const LEEWAY: i64 = 60;

pub const INPUT_HELP: &str = "use YYYY-MM-DD HH:MM:SS, a timestamp, now, or +1h / -2d";

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// The value of a claim as whole Unix seconds, if it is a number.
pub fn seconds(value: &Value) -> Option<i64> {
    // NumericDate may be fractional; whole seconds are enough here.
    #[allow(clippy::cast_possible_truncation)]
    value.as_i64().or_else(|| {
        value
            .as_f64()
            .filter(|f| f.is_finite())
            .map(|f| f.floor() as i64)
    })
}

/// All of [`CLAIMS`], evaluated against `payload` at `now` (Unix seconds).
pub fn time_claims(payload: &Value, now: i64) -> Vec<TimeClaim> {
    CLAIMS
        .into_iter()
        .map(|(name, label)| evaluate(name, label, payload.get(name), now))
        .collect()
}

fn evaluate(name: &'static str, label: &'static str, value: Option<&Value>, now: i64) -> TimeClaim {
    let claim = |date: String, note: &str, state| TimeClaim {
        name,
        label,
        date,
        note: note.to_string(),
        state,
    };
    let Some(value) = value else {
        return claim(String::new(), "not set", State::NotSet);
    };
    let Some(secs) = seconds(value) else {
        return claim(
            value.to_string(),
            "✗ not a NumericDate (seconds since 1970)",
            State::Error,
        );
    };
    let date = format_date(secs);
    if secs.abs() >= MILLIS_THRESHOLD {
        return claim(
            date,
            "! looks like milliseconds; JWT times are in seconds",
            State::Warning,
        );
    }
    let delta = secs.saturating_sub(now);
    let rel = relative(delta);
    match name {
        "exp" if delta <= 0 => claim(date, &format!("✗ expired {rel}"), State::Error),
        "nbf" if delta > 0 => claim(date, &format!("! not valid yet, {rel}"), State::Warning),
        "iat" if delta > LEEWAY => claim(date, &format!("! in the future, {rel}"), State::Warning),
        _ => claim(date, &rel, State::Ok),
    }
}

/// "in 4m 10s", "3d 2h ago", or "now": the two largest units of `delta`.
pub fn relative(delta: i64) -> String {
    let mut rest = delta.unsigned_abs();
    if rest == 0 {
        return "now".to_string();
    }
    let parts: Vec<String> = UNITS
        .into_iter()
        .filter_map(|(unit, size)| {
            let n = rest / size;
            rest %= size;
            (n > 0).then(|| format!("{n}{unit}"))
        })
        .take(2)
        .collect();
    let text = parts.join(" ");
    if delta > 0 {
        format!("in {text}")
    } else {
        format!("{text} ago")
    }
}

const UNITS: [(char, u64); 5] = [
    ('y', 365 * 86_400),
    ('d', 86_400),
    ('h', 3600),
    ('m', 60),
    ('s', 1),
];

/// Formats Unix seconds as "YYYY-MM-DD HH:MM:SS" (UTC).
pub fn format_date(secs: i64) -> String {
    let (days, time) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        time / 3600,
        time / 60 % 60,
        time % 60
    )
}

/// Parses user input into Unix seconds; `None` (empty input) removes the
/// claim. Accepts "YYYY-MM-DD[ HH:MM[:SS]]" (also with `T`, `Z` or `UTC`),
/// a Unix timestamp, `now`, or a relative offset such as `+1h30m` / `-2d`.
pub fn parse_time(text: &str, now: i64) -> Result<Option<i64>, String> {
    let t = text.trim();
    if t.is_empty() {
        return Ok(None);
    }
    if t.eq_ignore_ascii_case("now") {
        return Ok(Some(now));
    }
    // "+…" is always an offset; "-…" is one only with a unit (else a
    // negative timestamp).
    let relative =
        t.starts_with('+') || (t.starts_with('-') && t.contains(|c: char| c.is_ascii_alphabetic()));
    let secs = if relative {
        parse_offset(t).and_then(|d| now.checked_add(d))
    } else if let Ok(n) = t.parse::<i64>() {
        Some(n)
    } else {
        parse_date(t)
    };
    secs.map(Some).ok_or_else(|| INPUT_HELP.to_string())
}

/// "+1h30m" or "-2d" as signed seconds.
fn parse_offset(t: &str) -> Option<i64> {
    let (sign, mut rest) = match t.split_at(1) {
        ("+", r) => (1, r),
        ("-", r) => (-1, r),
        _ => return None,
    };
    let mut total: i64 = 0;
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit())?;
        let n: i64 = rest[..digits].parse().ok()?;
        let unit = rest[digits..].chars().next()?.to_ascii_lowercase();
        let size = match unit {
            'w' => 7 * 86_400,
            u => UNITS.iter().find(|(c, _)| *c == u)?.1.try_into().ok()?,
        };
        total = total.checked_add(n.checked_mul(size)?)?;
        rest = rest[digits + 1..].trim_start();
    }
    Some(sign * total)
}

/// "YYYY-MM-DD", optionally followed by " HH:MM" or " HH:MM:SS".
fn parse_date(t: &str) -> Option<i64> {
    let t = t
        .strip_suffix("UTC")
        .or_else(|| t.strip_suffix(['Z', 'z']))
        .unwrap_or(t)
        .trim();
    let (date, time) = match t.split_once(['T', 't', ' ']) {
        Some((d, tm)) => (d, Some(tm.trim())),
        None => (t, None),
    };
    let num = |s: &str| -> Option<i64> {
        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse().ok())
            .flatten()
    };
    let mut ymd = date.split('-');
    let (y, m, d) = (num(ymd.next()?)?, num(ymd.next()?)?, num(ymd.next()?)?);
    if ymd.next().is_some() || !(1..=12).contains(&m) || !(1..=days_in_month(y, m)).contains(&d) {
        return None;
    }
    let (h, min, s) = match time {
        None => (0, 0, 0),
        Some(tm) => {
            let mut hms = tm.split(':');
            let h = num(hms.next()?)?;
            let min = num(hms.next()?)?;
            let s = hms.next().map_or(Some(0), num)?;
            if hms.next().is_some() || h > 23 || min > 59 || s > 59 {
                return None;
            }
            (h, min, s)
        }
    };
    Some(days_from_civil(y, m, d) * 86_400 + h * 3600 + min * 60 + s)
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Day count since 1970-01-01 of a Gregorian date (Howard Hinnant's
/// `days_from_civil`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Gregorian date of a day count since 1970-01-01 (Howard Hinnant's
/// `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn formats_dates() {
        assert_eq!(format_date(0), "1970-01-01 00:00:00");
        assert_eq!(format_date(1_516_239_022), "2018-01-18 01:30:22");
        assert_eq!(format_date(951_782_400), "2000-02-29 00:00:00");
        assert_eq!(format_date(-1), "1969-12-31 23:59:59");
    }

    #[test]
    fn relative_times() {
        assert_eq!(relative(0), "now");
        assert_eq!(relative(250), "in 4m 10s");
        assert_eq!(relative(-(3 * 86_400 + 2 * 3600 + 5)), "3d 2h ago");
        assert_eq!(relative(3600), "in 1h");
    }

    #[test]
    fn evaluates_claims() {
        let now = 1_000_000;
        let claims = time_claims(
            &json!({"exp": now - 10, "nbf": now + 3600, "iat": 999_994.5, "sub": "x"}),
            now,
        );
        let names: Vec<_> = claims.iter().map(|c| c.name).collect();
        assert_eq!(names, ["iat", "nbf", "exp"]);
        assert_eq!(claims[0].state, State::Ok);
        assert_eq!(claims[0].note, "6s ago");
        assert_eq!(claims[1].state, State::Warning);
        assert_eq!(claims[2].state, State::Error);
        assert_eq!(claims[2].note, "✗ expired 10s ago");

        let only_exp = time_claims(&json!({"exp": now + 60}), now);
        assert_eq!(only_exp[0].state, State::NotSet);
        assert_eq!(only_exp[0].date, "");
        assert_eq!(
            (only_exp[2].state, only_exp[2].note.as_str()),
            (State::Ok, "in 1m")
        );
    }

    #[test]
    fn flags_bad_values() {
        let claims = time_claims(&json!({"exp": "tomorrow", "iat": 1_700_000_000_000_i64}), 0);
        assert_eq!(claims[0].state, State::Warning);
        assert!(claims[0].note.contains("milliseconds"));
        assert_eq!(claims[2].state, State::Error);
        assert_eq!(claims[2].date, "\"tomorrow\"");
        assert!(
            time_claims(&json!([1, 2]), 0)
                .iter()
                .all(|c| c.state == State::NotSet)
        );
    }

    #[test]
    fn parses_dates_round_trip() {
        for secs in [0, 1_516_239_022, 951_782_400, -1, 4_102_444_799] {
            assert_eq!(parse_time(&format_date(secs), 0), Ok(Some(secs)), "{secs}");
        }
        let iat = Some(1_516_239_022);
        for text in [
            "2018-01-18 01:30:22",
            "2018-01-18T01:30:22Z",
            "2018-01-18 01:30:22 UTC",
            " 2018-1-18 1:30:22 ",
            "1516239022",
        ] {
            assert_eq!(parse_time(text, 0), Ok(iat), "{text}");
        }
        assert_eq!(parse_time("2018-01-18", 0), Ok(Some(1_516_233_600)));
        assert_eq!(parse_time("2018-01-18 01:30", 0), Ok(Some(1_516_239_000)));
    }

    #[test]
    fn parses_now_offsets_and_empty() {
        let now = 1_000_000;
        assert_eq!(parse_time("now", now), Ok(Some(now)));
        assert_eq!(parse_time("NOW", now), Ok(Some(now)));
        assert_eq!(parse_time("+1h", now), Ok(Some(now + 3600)));
        assert_eq!(parse_time("+1h30m", now), Ok(Some(now + 5400)));
        assert_eq!(parse_time("-2d", now), Ok(Some(now - 172_800)));
        assert_eq!(parse_time("+1w", now), Ok(Some(now + 604_800)));
        assert_eq!(parse_time("-5", now), Ok(Some(-5)));
        assert_eq!(parse_time("  ", now), Ok(None));
    }

    #[test]
    fn rejects_bad_input() {
        for text in [
            "2018-02-30",
            "2018-13-01",
            "2018-01-18 24:00",
            "2018-01-18 01:60",
            "2018-01-18 1",
            "2018-01",
            "+1",
            "+1x",
            "+h",
            "tomorrow",
            "+99999999999999999y",
        ] {
            assert_eq!(parse_time(text, 0), Err(INPUT_HELP.to_string()), "{text}");
        }
    }
}
