//! Personal-data scrubbing for free text.
//!
//! A hand-written byte scan rather than regular expressions: what decides a
//! match is mostly what may sit *next to* it (a UUID's hyphen, a timestamp's
//! colon), which is plainer as code than as look-around. Every character a rule
//! matches is ASCII, so every slice boundary is a `char` boundary and text
//! around a match, in any script, is copied through untouched.

use std::borrow::Cow;

type Finder = fn(&[u8], usize) -> Option<(usize, usize)>;

/// Applied in order. Tokens go first so `Bearer <jwt>` becomes one `[token]`;
/// no placeholder contains `@` or a digit, so later rules never re-match one.
const RULES: [(Finder, &str); 3] = [
    (find_token, "[token]"),
    (find_email, "[email]"),
    (find_phone, "[phone]"),
];

/// Replace personal data in free text with a placeholder:
///
/// - an e-mail address with `[email]`;
/// - `Bearer <credential>` (any case), or a JWT — three or more base64url
///   segments joined by dots whose header opens with `ey`/`ew`, as base64url
///   JSON always does — with `[token]`;
/// - a run of 10 to 15 digits, optionally led by `+` and grouped by single
///   spaces or hyphens, with `[phone]`.
///
/// A digit run glued to a word, or continued by `:`/`,`/`/` and a digit, is not
/// a phone number: UUIDs, ISO timestamps, decimals and version strings survive,
/// as does any number under ten digits. A bare 10-to-15-digit number (a Unix
/// timestamp, a large id) is redacted: the rule errs towards hiding.
///
/// It cannot recognise a bare personal name. Returns [`Cow::Borrowed`] when
/// nothing matched, so scrubbing clean text costs no allocation.
pub fn scrub(input: &str) -> Cow<'_, str> {
    let mut out = Cow::Borrowed(input);
    for (find, placeholder) in RULES {
        if let Some(replaced) = replace_all(&out, find, placeholder) {
            out = Cow::Owned(replaced);
        }
    }
    out
}

/// `None` when `find` matched nothing.
fn replace_all(input: &str, find: Finder, placeholder: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut copied = 0;
    while let Some((start, end)) = find(bytes, copied) {
        let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
        buf.push_str(&input[copied..start]);
        buf.push_str(placeholder);
        copied = end;
    }
    let mut buf = out?;
    buf.push_str(&input[copied..]);
    Some(buf)
}

fn count_while(b: &[u8], from: usize, pred: impl Fn(u8) -> bool) -> usize {
    b.get(from..)
        .map_or(0, |rest| rest.iter().take_while(|&&c| pred(c)).count())
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn is_b64url(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
}

/// RFC 6750 `b64token` characters.
fn is_b64token(c: u8) -> bool {
    is_b64url(c) || matches!(c, b'.' | b'~' | b'+' | b'/')
}

fn find_token(b: &[u8], from: usize) -> Option<(usize, usize)> {
    (from..b.len()).find_map(|i| bearer_at(b, i).or_else(|| jwt_at(b, i)).map(|end| (i, end)))
}

fn bearer_at(b: &[u8], i: usize) -> Option<usize> {
    const WORD: &[u8] = b"bearer";
    let word = b.get(i..i + WORD.len())?;
    if !word.eq_ignore_ascii_case(WORD) || (i > 0 && is_word(b[i - 1])) {
        return None;
    }
    let mut end = i + WORD.len();
    let spaces = count_while(b, end, |c| c == b' ' || c == b'\t');
    end += spaces;
    let credential = count_while(b, end, is_b64token);
    if spaces == 0 || credential == 0 {
        return None;
    }
    end += credential;
    Some(end + count_while(b, end, |c| c == b'='))
}

fn jwt_at(b: &[u8], i: usize) -> Option<usize> {
    // Base64url of `{"` is `ey`; of `{` and a newline, `ew`.
    if b.get(i) != Some(&b'e') || !matches!(b.get(i + 1), Some(b'y' | b'w')) {
        return None;
    }
    if i > 0 && is_b64url(b[i - 1]) {
        return None;
    }
    let header = count_while(b, i, is_b64url);
    if header < 10 {
        return None;
    }
    let mut end = i + header;
    let mut dots = 0;
    while b.get(end) == Some(&b'.') {
        let segment = count_while(b, end + 1, is_b64url);
        if segment == 0 && dots == 0 {
            break; // the payload may not be empty
        }
        dots += 1;
        end += 1 + segment;
        if segment == 0 {
            break; // an empty signature (`alg: none`) ends the token
        }
    }
    (dots >= 2).then_some(end)
}

fn is_local_part(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_domain(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'.' || c == b'-'
}

fn find_email(b: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut at = from;
    while let Some(offset) = b.get(at..)?.iter().position(|&c| c == b'@') {
        let i = at + offset;
        let local = b[from..i]
            .iter()
            .rev()
            .take_while(|&&c| is_local_part(c))
            .count();
        let mut end = i + 1 + count_while(b, i + 1, is_domain);
        // A sentence may end straight after the address.
        while end > i + 1 && matches!(b[end - 1], b'.' | b'-') {
            end -= 1;
        }
        if local > 0 && is_domain_name(&b[i + 1..end]) {
            return Some((i - local, end));
        }
        at = i + 1;
    }
    None
}

/// At least two labels, none empty or hyphen-edged, and an alphabetic TLD.
fn is_domain_name(d: &[u8]) -> bool {
    let labels: Vec<&[u8]> = d.split(|&c| c == b'.').collect();
    let tld = labels[labels.len() - 1];
    labels.len() >= 2
        && labels
            .iter()
            .all(|l| !l.is_empty() && l[0] != b'-' && l[l.len() - 1] != b'-')
        && tld.len() >= 2
        && tld.iter().all(u8::is_ascii_alphabetic)
}

fn find_phone(b: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut i = from;
    while i < b.len() {
        let first = if b[i] == b'+' { i + 1 } else { i };
        if !b.get(first).is_some_and(u8::is_ascii_digit) {
            i += 1;
            continue;
        }
        let mut end = first;
        let mut digits = 0;
        loop {
            let n = count_while(b, end, |c| c.is_ascii_digit());
            digits += n;
            end += n;
            match (b.get(end), b.get(end + 1)) {
                (Some(b' ' | b'-'), Some(d)) if d.is_ascii_digit() => end += 1,
                _ => break,
            }
        }
        if (10..=15).contains(&digits) && !joined_before(b, i) && !joined_after(b, end) {
            return Some((i, end));
        }
        // The whole run is decided at once: a UUID's tail is not retried alone.
        i = end;
    }
    None
}

/// Is the digit run starting at `start` part of a larger token: glued to a
/// word, hyphen- or dot-joined to one (a UUID group, a version), or continuing
/// a number written with `:`, `/` or `,` (a time, a date, a thousands group)?
fn joined_before(b: &[u8], start: usize) -> bool {
    let Some(&prev) = start.checked_sub(1).and_then(|p| b.get(p)) else {
        return false;
    };
    let before = start.checked_sub(2).and_then(|p| b.get(p)).copied();
    is_word(prev)
        || (matches!(prev, b'-' | b'.') && before.is_some_and(is_word))
        || (matches!(prev, b':' | b'/' | b',') && before.is_some_and(|c| c.is_ascii_digit()))
}

/// The mirror of [`joined_before`] for the byte after the run.
fn joined_after(b: &[u8], end: usize) -> bool {
    let Some(&next) = b.get(end) else {
        return false;
    };
    let after = b.get(end + 1).copied();
    is_word(next)
        || (matches!(next, b'-' | b'.') && after.is_some_and(is_word))
        || (matches!(next, b':' | b'/' | b',') && after.is_some_and(|c| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";

    #[test]
    fn replaces_personal_data() {
        let jwt_in_query = format!("token={JWT}&x=1");
        let bearer_jwt = format!("Bearer {JWT}");
        let cases = [
            ("mail ada@example.com now", "mail [email] now"),
            ("ada.l+tag@mail.school.example.ng.", "[email]."),
            ("<first_last-1@sub.domain.co.uk>", "<[email]>"),
            (
                "Authorization: Bearer abc.DEF-123_~+/= x",
                "Authorization: [token] x",
            ),
            ("bearer\tsk_live_123", "[token]"),
            (jwt_in_query.as_str(), "token=[token]&x=1"),
            (bearer_jwt.as_str(), "[token]"),
            ("call +2348012345678 today", "call [phone] today"),
            ("call 0801 234 5678", "call [phone]"),
            ("call 080-1234-5678.", "call [phone]."),
            ("+234 801 234 5678", "[phone]"),
            ("tel:+2348012345678", "tel:[phone]"),
            ("ts=1733740800", "ts=[phone]"),
            (
                "Élève ada@example.com — tél 0801 234 5678 ✓ 学生",
                "Élève [email] — tél [phone] ✓ 学生",
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(scrub(input), expected, "input: {input:?}");
        }
    }

    #[test]
    fn leaves_ordinary_text_borrowed() {
        let cases = [
            "550e8400-e29b-41d4-a716-446655440000",
            "123e4567-e89b-12d3-a45b-426614174000",
            "12345678-1234-1234-1234-123456789012",
            "2026-12-09T10:15:30.123Z",
            "2026-12-09 10:15:30+01:00",
            "took 1234 ms",
            "amount=1500000",
            "order 123456789",
            "1,500,000,000 naira",
            "version 1.2.3, file archive.tar.gz, host api.example.com",
            "ip 192.168.100.200",
            "user@localhost",
            "an eye.on.it, a bearer: Bearer",
            "durations 1234567890ns",
            "décimal 3.1415926535897",
            "日本語のテキスト",
            "",
        ];
        for input in cases {
            let out = scrub(input);
            assert!(
                matches!(out, Cow::Borrowed(_)),
                "changed {input:?} into {out:?}"
            );
        }
    }
}
