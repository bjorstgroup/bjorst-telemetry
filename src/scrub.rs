//! Personal-data scrubbing for free text.
//!
//! A hand-written scan rather than regular expressions: what decides a match is
//! mostly what sits *next to* it (a UUID's hyphen, a timestamp's colon), which
//! is plainer as code than as look-around. Every rule finds a span and every
//! span starts and ends on a `char` boundary, so text around a match, in any
//! script, is copied through untouched. Every backward or forward look is
//! bounded, so the whole scrub stays linear in the input.

use std::borrow::Cow;

/// `(start, end, replacement)` of the next match at or after `from`.
type Finder = fn(&str, usize) -> Option<(usize, usize, &'static str)>;

/// Applied in order, each over the previous one's output. URLs go first so
/// their credentials and queries never reach the narrower rules; key/value
/// secrets before credentials so `Authorization: Bearer …` loses its whole
/// value. No placeholder contains `@`, `=`, `:` or a digit, so a later rule
/// never re-matches one.
const RULES: [Finder; 14] = [
    find_home,
    find_userinfo,
    find_query,
    find_url_path,
    find_pg_key,
    find_pg_row,
    find_secret_value,
    find_credential,
    find_email,
    find_opaque,
    find_hex,
    find_ipv6,
    find_ipv4,
    find_phone,
];

/// [`RULES`] less the opaque-token and hex rules, for [`scrub_id`].
const ID_RULES: [Finder; 12] = [
    find_home,
    find_userinfo,
    find_query,
    find_url_path,
    find_pg_key,
    find_pg_row,
    find_secret_value,
    find_credential,
    find_email,
    find_ipv6,
    find_ipv4,
    find_phone,
];

/// Replace personal data and secrets in free text with a placeholder:
///
/// - a home directory (`/Users/<name>/`, `/home/<name>/`, `C:\Users\<name>\`)
///   becomes `~/`;
/// - URL userinfo (`scheme://user:pass@`, up to the URL's last `@`, so a
///   password may hold `/ ? # @ :`) is removed; a query or fragment that
///   carries `key=` (`/reset?token=…`, `#access_token=…`) becomes `?[query]`
///   or `#[fragment]`;
/// - in a URL's path, the first segment holding a run of 20 or more letters
///   and digits that mixes upper case, lower case and digits (a capability
///   URL such as a push endpoint, `/fcm/send/<id>:<token>`), and the rest of
///   the path after it, become `[token]`;
/// - the values in a Postgres detail, `Key (cols)=(values)` and `Failing row
///   contains (values)`, become `[filtered]`, keeping the columns;
/// - the value after a sensitive key (`password`, `passwd`, `secret`, `token`,
///   `sid`, `session`, `api_key`, `apikey`, `authorization`, `cookie`)
///   becomes `[filtered]`: always as `key=value` or `"key": "value"`, and as
///   `key: value` when the value is token-shaped (eight or more characters,
///   no blank) or the key is an `Authorization` or `Cookie` header;
/// - `Bearer <16+ token characters>`, `Basic <base64>`, a JWT (`eyJ…`, three or
///   more dot-joined base64url segments), `sk_`/`pk_`/`rk_` + `live`/`test`
///   keys, 32+ hex digits, and 40+ base64url characters mixing upper case,
///   lower case and digits become `[token]`;
/// - an e-mail address — `%40` and `%2540` count as `@`; quoted, non-ASCII and
///   apostrophe local parts and unicode domains included — becomes `[email]`;
/// - an IPv4 or IPv6 address becomes `[ip]`;
/// - 10 to 15 digits (ASCII or Arabic-Indic), optionally led by `+`, grouped by
///   spaces, hyphens, dots or brackets (`+234 (0) 801 234 5678`), become
///   `[phone]`.
///
/// UUIDs, ISO timestamps, decimals, semantic versions, Rust paths, file paths,
/// hex colours and numbers under ten digits are left alone. A bare
/// 10-to-15-digit number (a Unix timestamp, a large id) is redacted, and four
/// dotted numbers (`1.2.3.4`) read as an address: the rules err towards hiding.
///
/// It cannot recognise a bare personal name. Returns [`Cow::Borrowed`] when
/// nothing matched, so scrubbing clean text costs no allocation.
pub fn scrub(input: &str) -> Cow<'_, str> {
    scrub_with(input, &RULES)
}

/// [`scrub`] for a value that is an id (`request_id`, `trace_id`, …): a long
/// hex or base64url run is the id itself, so it is not turned into `[token]`.
/// Every other rule applies.
#[cfg_attr(not(feature = "errors"), allow(dead_code))]
pub(crate) fn scrub_id(input: &str) -> Cow<'_, str> {
    scrub_with(input, &ID_RULES)
}

fn scrub_with<'a>(input: &'a str, rules: &[Finder]) -> Cow<'a, str> {
    let mut out = Cow::Borrowed(input);
    for &find in rules {
        if let Some(replaced) = replace_all(&out, find) {
            out = Cow::Owned(replaced);
        }
    }
    out
}

/// `None` when `find` matched nothing.
fn replace_all(input: &str, find: Finder) -> Option<String> {
    let mut out: Option<String> = None;
    let mut copied = 0;
    while let Some((start, end, with)) = find(input, copied) {
        debug_assert!(copied <= start && start < end, "a rule must advance");
        let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
        buf.push_str(&input[copied..start]);
        buf.push_str(with);
        copied = end;
    }
    let mut buf = out?;
    buf.push_str(&input[copied..]);
    Some(buf)
}

/// Longest e-mail local part (RFC 5321) and the cap on every other look-back.
const MAX_LOCAL: usize = 64;
/// Longest domain name.
const MAX_DOMAIN: usize = 255;

fn count_while(b: &[u8], from: usize, pred: impl Fn(u8) -> bool) -> usize {
    b.get(from..)
        .map_or(0, |rest| rest.iter().take_while(|&&c| pred(c)).count())
}

/// Like [`count_while`], backwards from `end`, never below `floor` nor more
/// than `cap` bytes.
fn count_back(b: &[u8], floor: usize, end: usize, cap: usize, pred: impl Fn(u8) -> bool) -> usize {
    let floor = floor.max(end.saturating_sub(cap));
    b[floor..end].iter().rev().take_while(|&&c| pred(c)).count()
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

/// Ends a URL or a bare token in prose.
fn ends_token(c: u8) -> bool {
    c.is_ascii_whitespace() || matches!(c, b'"' | b'\'' | b'<' | b'>' | b'`')
}

fn find_home(s: &str, from: usize) -> Option<(usize, usize, &'static str)> {
    let b = s.as_bytes();
    let mut at = from;
    while let Some(offset) = b.get(at..)?.iter().position(|&c| c == b'/' || c == b'\\') {
        let i = at + offset;
        at = i + 1;
        let (start, sep) = if b[i..].starts_with(b"/Users/") || b[i..].starts_with(b"/home/") {
            (i, b'/')
        } else if i >= 2
            && b[i - 1] == b':'
            && b[i - 2].is_ascii_alphabetic()
            && b.get(i..i + 7)
                .is_some_and(|w| w.eq_ignore_ascii_case(b"\\users\\"))
        {
            (i - 2, b'\\')
        } else {
            continue;
        };
        // `/srv/home/…` is not a home directory.
        if start > 0 && (is_word(b[start - 1]) || matches!(b[start - 1], b'/' | b'.' | b'-')) {
            continue;
        }
        let name_start = i + if b[i + 1] == b'h' { 6 } else { 7 };
        let name = count_while(b, name_start, |c| {
            !matches!(c, b'/' | b'\\') && !ends_token(c)
        });
        if (1..=MAX_LOCAL).contains(&name) && b.get(name_start + name) == Some(&sep) {
            return Some((start, name_start + name + 1, "~/"));
        }
    }
    None
}

/// `scheme://user:password@host`: the userinfo ends at the last `@` of the
/// URL, since a password may hold `/`, `?`, `#`, `:` and `@`. An `@` past the
/// host (`https://h.example:8443/a?e=x@y`, `https://h.example/@ada`) is not
/// userinfo: before the first `/`, `?` or `#` there must be a `:` that is not
/// a host's port.
fn find_userinfo(s: &str, from: usize) -> Option<(usize, usize, &'static str)> {
    let b = s.as_bytes();
    let mut at = from;
    while let Some(offset) = s.get(at..)?.find("://") {
        let host = at + offset + 3;
        let len = count_while(b, host, |c| !ends_token(c));
        // Every later `://` in this token is looked at by this pass already.
        at = host + len;
        let url = &b[host..host + len];
        let Some(last_at) = url.iter().rposition(|&c| c == b'@') else {
            continue;
        };
        let before = &url[..last_at];
        let first_sep = before.iter().position(|&c| matches!(c, b'/' | b'?' | b'#'));
        let Some(sep) = first_sep else {
            return Some((host, host + last_at + 1, ""));
        };
        let Some(colon) = before[..sep].iter().position(|&c| c == b':') else {
            continue;
        };
        let user = &before[..colon];
        let port = before[colon + 1..sep].iter().all(u8::is_ascii_digit);
        let hostname = user.contains(&b'.') || user == b"localhost" || user.starts_with(b"[");
        if port && hostname {
            continue;
        }
        return Some((host, host + last_at + 1, ""));
    }
    None
}

/// A capability URL's secret path segment: `https://fcm.googleapis.com/fcm/send/<id>:<token>`,
/// `…/wpush/v2/<token>`. A segment is opaque when it holds a run of 20 or more
/// ASCII letters and digits mixing all three classes; a UUID, a slug or a
/// route name never does. From that segment to the end of the path becomes
/// `[token]`: one match per URL keeps the rule a single forward pass.
fn find_url_path(s: &str, from: usize) -> Option<(usize, usize, &'static str)> {
    let b = s.as_bytes();
    let mut at = from;
    while let Some(offset) = s.get(at..)?.find("://") {
        let host = at + offset + 3;
        let path_end = host + count_while(b, host, |c| !ends_token(c) && c != b'?' && c != b'#');
        at = host + count_while(b, host, |c| !ends_token(c));
        let Some(slash) = b[host..path_end].iter().position(|&c| c == b'/') else {
            continue;
        };
        let mut seg = host + slash + 1;
        while seg < path_end {
            let len = b[seg..path_end]
                .iter()
                .position(|&c| c == b'/')
                .unwrap_or(path_end - seg);
            if is_opaque_segment(&b[seg..seg + len]) {
                let mut end = path_end;
                while matches!(
                    b[end - 1],
                    b'.' | b',' | b';' | b':' | b'!' | b')' | b']' | b'}'
                ) {
                    end -= 1;
                }
                return Some((seg, end, "[token]"));
            }
            seg += len + 1;
        }
    }
    None
}

fn is_opaque_segment(seg: &[u8]) -> bool {
    seg.split(|c| !c.is_ascii_alphanumeric()).any(|run| {
        run.len() >= 20
            && run.iter().any(u8::is_ascii_uppercase)
            && run.iter().any(u8::is_ascii_lowercase)
            && run.iter().any(u8::is_ascii_digit)
    })
}

/// `Key (cols)=(values)`, as Postgres writes it in an error's detail: the
/// values become `[filtered]`, the column list and the brackets stay.
fn find_pg_key(s: &str, from: usize) -> Option<(usize, usize, &'static str)> {
    const KEY: &str = "Key (";
    let b = s.as_bytes();
    let mut at = from;
    while let Some(offset) = s.get(at..)?.find(KEY) {
        let open = at + offset + KEY.len();
        at = open;
        // The column list may hold expressions: `lower(email::text)`.
        let Some(close) = closing(b, open, 256) else {
            continue;
        };
        if !b[close..].starts_with(b")=(") {
            continue;
        }
        let end = values_end(b, close + 3);
        if end > close + 3 {
            return Some((close + 3, end, "[filtered]"));
        }
    }
    None
}

/// `Failing row contains (values)`: the whole row becomes `([filtered])`.
fn find_pg_row(s: &str, from: usize) -> Option<(usize, usize, &'static str)> {
    const ROW: &str = "Failing row contains (";
    let b = s.as_bytes();
    let mut at = from;
    while let Some(offset) = s.get(at..)?.find(ROW) {
        let open = at + offset + ROW.len();
        at = open;
        let end = values_end(b, open);
        if end > open {
            return Some((open, end, "[filtered]"));
        }
    }
    None
}

/// The `)` closing the bracket opened just before `from`, within `cap` bytes
/// and on the same line.
fn closing(b: &[u8], from: usize, cap: usize) -> Option<usize> {
    let mut depth = 1usize;
    for (i, &c) in b.iter().enumerate().skip(from).take(cap) {
        match c {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            b'\n' | b'\r' => return None,
            _ => {}
        }
    }
    None
}

/// Where a value list starting at `from` ends: at its matching `)` when what
/// follows reads like the rest of the detail, otherwise at the line's last
/// `)` (a value holding a stray `)`), otherwise at the line's end. The line is
/// scanned to its end only when the match then runs that far.
fn values_end(b: &[u8], from: usize) -> usize {
    let last_or_end = || {
        let line_end = from + count_while(b, from, |c| c != b'\n' && c != b'\r');
        b[from..line_end]
            .iter()
            .rposition(|&c| c == b')')
            .map_or(line_end, |i| from + i)
    };
    let Some(close) = closing(b, from, usize::MAX) else {
        return last_or_end();
    };
    let tail = &b[close + 1..];
    let known = [
        &b" already exists"[..],
        b" is not present",
        b" is still referenced",
        b" conflicts with",
    ];
    if tail.is_empty()
        || matches!(
            tail[0],
            b'.' | b'"' | b'\'' | b',' | b';' | b'}' | b'\n' | b'\r'
        )
        || known.iter().any(|k| tail.starts_with(k))
    {
        close
    } else {
        last_or_end()
    }
}

fn is_query_key(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'[' | b']' | b'%')
}

fn find_query(s: &str, from: usize) -> Option<(usize, usize, &'static str)> {
    let b = s.as_bytes();
    let mut at = from;
    while let Some(offset) = b.get(at..)?.iter().position(|&c| c == b'?' || c == b'#') {
        let i = at + offset;
        at = i + 1;
        if i == 0 || ends_token(b[i - 1]) {
            continue;
        }
        let key = count_while(b, i + 1, is_query_key).min(MAX_LOCAL);
        if key == 0 || b.get(i + 1 + key) != Some(&b'=') {
            continue;
        }
        let mut end = i + 1 + count_while(b, i + 1, |c| !ends_token(c));
        while end > i + 1
            && matches!(
                b[end - 1],
                b'.' | b',' | b';' | b':' | b'!' | b')' | b']' | b'}'
            )
        {
            end -= 1;
        }
        let with = if b[i] == b'?' {
            "?[query]"
        } else {
            "#[fragment]"
        };
        return Some((i, end, with));
    }
    None
}

fn is_key(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

/// A key whose value is a secret or a session: `client_secret`, `x-api-key`,
/// `Set-Cookie`, `sid`, `session_id`.
fn is_sensitive_key(key: &str) -> bool {
    const CONTAINS: [&str; 9] = [
        "password",
        "passwd",
        "secret",
        "token",
        "session",
        "api_key",
        "apikey",
        "authorization",
        "cookie",
    ];
    let key = key.to_ascii_lowercase().replace('-', "_");
    key == "sid" || key.ends_with("_sid") || CONTAINS.iter().any(|w| key.contains(w))
}

/// `Authorization` and `Cookie`/`Set-Cookie` header names.
fn is_header_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key.ends_with("authorization") || key.ends_with("cookie")
}

fn find_secret_value(s: &str, from: usize) -> Option<(usize, usize, &'static str)> {
    let b = s.as_bytes();
    let mut at = from;
    while let Some(offset) = b.get(at..)?.iter().position(|&c| c == b'=' || c == b':') {
        let p = at + offset;
        at = p + 1;
        let sep = b[p];
        // `a::b` paths and `==` comparisons are not assignments.
        if b.get(p + 1) == Some(&sep) || (p > 0 && b[p - 1] == sep) {
            continue;
        }
        let mut key_end = p - count_back(b, from, p, MAX_LOCAL, |c| c == b' ');
        if key_end > from && matches!(b[key_end - 1], b'"' | b'\'') {
            key_end -= 1;
        }
        let key = count_back(b, from, key_end, MAX_LOCAL, is_key);
        if key == 0 || !is_sensitive_key(&s[key_end - key..key_end]) {
            continue;
        }
        let v = p + 1 + count_while(b, p + 1, |c| c == b' ' || c == b'\t');
        let (start, mut end) = match b.get(v) {
            Some(&quote @ (b'"' | b'\'')) => (
                v + 1,
                v + 1 + count_while(b, v + 1, |c| c != quote && c != b'\n'),
            ),
            _ if sep == b'=' => (
                v,
                v + count_while(b, v, |c| {
                    !c.is_ascii_whitespace()
                        && !matches!(c, b'&' | b';' | b',' | b'"' | b'\'' | b'}' | b']' | b')')
                }),
            ),
            // A header's `key: value` runs to the end of the line: a cookie
            // header's `a=1; b=2` is one value, as is `Basic <credential>`.
            _ if is_header_key(&s[key_end - key..key_end]) => (
                v,
                v + count_while(b, v, |c| {
                    !matches!(c, b'\n' | b'\r' | b',' | b'"' | b'\'' | b'}' | b']')
                }),
            ),
            // Any other `key: value` only when the value is token-shaped, eight
            // characters or more: the whole value one blank-free run, or a
            // first word that is not plain lower-case letters (`hunter22 now`).
            // `invalid token: signature expired` is prose.
            _ => {
                let stop = |c: u8| matches!(c, b',' | b';' | b'"' | b'\'' | b'}' | b']' | b')');
                let word = count_while(b, v, |c| !c.is_ascii_whitespace() && !stop(c));
                if word < 8 {
                    continue;
                }
                // Looked at only past an eight-character word, and only across
                // the blanks after it: the scrub stays linear.
                let after = v + word + count_while(b, v + word, |c| c == b' ' || c == b'\t');
                let whole = b
                    .get(after)
                    .is_none_or(|&c| c == b'\n' || c == b'\r' || stop(c));
                let plain = b[v..v + word].iter().all(u8::is_ascii_lowercase);
                if plain && !whole {
                    continue;
                }
                (v, v + word)
            }
        };
        // Scrubbed already: the value's own `]` would end it one short, and a
        // second pass would write `[filtered]]`.
        if b[start..].starts_with(b"[filtered]") {
            continue;
        }
        while end > start && b[end - 1] == b' ' {
            end -= 1;
        }
        if end > start {
            return Some((start, end, "[filtered]"));
        }
    }
    None
}

fn find_credential(s: &str, from: usize) -> Option<(usize, usize, &'static str)> {
    let b = s.as_bytes();
    (from..b.len()).find_map(|i| {
        let end = match b[i] {
            b'b' | b'B' => bearer_at(b, i).or_else(|| basic_at(b, i)),
            b'e' => jwt_at(b, i),
            _ => None,
        };
        end.map(|end| (i, end, "[token]"))
    })
}

/// `word` (any case) at `i`, not inside a longer word, then blanks; returns
/// where the credential starts.
fn scheme_at(b: &[u8], i: usize, word: &[u8]) -> Option<usize> {
    let found = b.get(i..i + word.len())?;
    if !found.eq_ignore_ascii_case(word) || (i > 0 && is_word(b[i - 1])) {
        return None;
    }
    let blanks = count_while(b, i + word.len(), |c| c == b' ' || c == b'\t');
    (blanks > 0).then_some(i + word.len() + blanks)
}

fn bearer_at(b: &[u8], i: usize) -> Option<usize> {
    let start = scheme_at(b, i, b"bearer")?;
    let credential = count_while(b, start, is_b64token);
    // Shorter words are prose: "the bearer of bad news".
    (credential >= 16)
        .then(|| start + credential + count_while(b, start + credential, |c| c == b'='))
}

fn basic_at(b: &[u8], i: usize) -> Option<usize> {
    let start = scheme_at(b, i, b"basic")?;
    let body = count_while(b, start, |c| {
        c.is_ascii_alphanumeric() || c == b'+' || c == b'/'
    });
    let len = body + count_while(b, start + body, |c| c == b'=');
    let text = &b[start..start + body];
    let mixed = text.iter().any(u8::is_ascii_digit)
        || (text.iter().any(u8::is_ascii_uppercase) && text.iter().any(u8::is_ascii_lowercase));
    let end = start + len;
    (len >= 8 && len % 4 == 0 && mixed && !b.get(end).copied().is_some_and(is_word)).then_some(end)
}

fn jwt_at(b: &[u8], i: usize) -> Option<usize> {
    // A JWT header is base64url JSON: `{"` encodes as `eyJ`.
    if !b[i..].starts_with(b"eyJ") || (i > 0 && is_b64url(b[i - 1])) {
        return None;
    }
    let segment = |from: usize| {
        let body = count_while(b, from, is_b64url);
        (body, body + count_while(b, from + body, |c| c == b'='))
    };
    let (header, mut end) = segment(i);
    if header < 10 {
        return None;
    }
    end += i;
    let mut dots = 0;
    while b.get(end) == Some(&b'.') {
        let (body, len) = segment(end + 1);
        if body == 0 && dots == 0 {
            break; // the payload may not be empty
        }
        dots += 1;
        end += 1 + len;
        if body == 0 {
            break; // an empty signature (`alg: none`) ends the token
        }
    }
    (dots >= 2).then_some(end)
}

/// RFC 5322 `atext`, less `/`, `=` and `?`, which in logs more often join an
/// address to the text before it than belong to it.
fn is_local_char(c: char) -> bool {
    c.is_alphanumeric() || ".!#$%&'*+-^_`{|}~".contains(c)
}

fn find_email(s: &str, from: usize) -> Option<(usize, usize, &'static str)> {
    let b = s.as_bytes();
    let mut at = from;
    while let Some(offset) = b.get(at..)?.iter().position(|&c| c == b'@' || c == b'%') {
        let i = at + offset;
        at = i + 1;
        let sep = match b[i] {
            b'@' => 1,
            _ if b.get(i + 1..i + 3).is_some_and(|x| x == b"40") => 3,
            // Encoded twice: `%2540`.
            _ if b.get(i + 1..i + 5).is_some_and(|x| x == b"2540") => 5,
            _ => continue,
        };
        let (Some(start), Some(end)) = (local_start(s, from, i), domain_end(s, i + sep)) else {
            continue;
        };
        return Some((start, end, "[email]"));
    }
    None
}

fn local_start(s: &str, floor: usize, at: usize) -> Option<usize> {
    let b = s.as_bytes();
    let mut floor = floor.max(at.saturating_sub(MAX_LOCAL + 2));
    while !s.is_char_boundary(floor) {
        floor += 1;
    }
    // `"ada obi"@x.ng`
    if at > floor + 1 && b[at - 1] == b'"' {
        let open = s[floor..at - 1].rfind('"')? + floor;
        return (!s[open..at].contains('\n') && open + 1 < at - 1).then_some(open);
    }
    let mut start = at;
    for (i, c) in s[floor..at].char_indices().rev() {
        if !is_local_char(c) {
            break;
        }
        start = floor + i;
    }
    // An opening quote or stray punctuation is not part of the address.
    let lead =
        s[start..at].find(|c: char| c.is_alphanumeric() || c == '_' || c == '+' || c == '-')?;
    Some(start + lead)
}

fn domain_end(s: &str, from: usize) -> Option<usize> {
    let rest = s.get(from..)?;
    let mut end = from;
    for (i, c) in rest.char_indices() {
        if i >= MAX_DOMAIN || !(c.is_alphanumeric() || c == '.' || c == '-') {
            break;
        }
        end = from + i + c.len_utf8();
    }
    // A sentence may end straight after the address.
    let domain = s[from..end].trim_end_matches(['.', '-']);
    let labels: Vec<&str> = domain.split('.').collect();
    let tld = labels[labels.len() - 1];
    let tld_ok = (tld.chars().count() >= 2 && tld.chars().all(char::is_alphabetic))
        || (tld.starts_with("xn--") && tld.len() > 4);
    let valid = labels.len() >= 2
        && tld_ok
        && labels
            .iter()
            .all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-'));
    valid.then_some(from + domain.len())
}

/// Maximal runs of `class` at or after `from`, as `(start, end)`.
fn runs(b: &[u8], from: usize, class: fn(u8) -> bool) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut i = from;
    std::iter::from_fn(move || {
        i += count_while(b, i, |c| !class(c));
        if i >= b.len() {
            return None;
        }
        let start = i;
        i += count_while(b, i, class);
        Some((start, i))
    })
}

/// Prefixed API keys, and long random-looking base64url.
fn find_opaque(s: &str, from: usize) -> Option<(usize, usize, &'static str)> {
    const PREFIXES: [&[u8]; 6] = [
        b"sk_live_",
        b"sk_test_",
        b"pk_live_",
        b"pk_test_",
        b"rk_live_",
        b"rk_test_",
    ];
    let b = s.as_bytes();
    runs(b, from, is_b64url).find_map(|(start, end)| {
        let run = &b[start..end];
        let prefixed = PREFIXES
            .iter()
            .any(|p| run.len() > p.len() && run.starts_with(p));
        // All three classes: a UUID-bearing id (`req-550e…`) has no capital.
        let random = run.len() >= 40
            && run.iter().any(u8::is_ascii_uppercase)
            && run.iter().any(u8::is_ascii_lowercase)
            && run.iter().any(u8::is_ascii_digit);
        (prefixed || random).then(|| (start, end + count_while(b, end, |c| c == b'='), "[token]"))
    })
}

fn find_hex(s: &str, from: usize) -> Option<(usize, usize, &'static str)> {
    let b = s.as_bytes();
    runs(b, from, |c| c.is_ascii_alphanumeric()).find_map(|(start, end)| {
        (end - start >= 32 && b[start..end].iter().all(u8::is_ascii_hexdigit))
            .then_some((start, end, "[token]"))
    })
}

fn is_ipv4(r: &str) -> bool {
    let parts: Vec<&str> = r.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            (1..=3).contains(&p.len())
                && p.bytes().all(|c| c.is_ascii_digit())
                && p.parse::<u16>().is_ok_and(|n| n <= 255)
        })
}

fn is_ipv6(r: &str) -> bool {
    let compressed = r.contains("::");
    if r.matches("::").count() > 1 || r.contains(":::") {
        return false;
    }
    // A lone leading or trailing colon is never valid.
    if r.starts_with(':') != r.starts_with("::") || r.ends_with(':') != r.ends_with("::") {
        return false;
    }
    let parts: Vec<&str> = r.split(':').collect();
    let (mut groups, mut digit) = (0, false);
    for (k, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if part.contains('.') {
            if k != parts.len() - 1 || !is_ipv4(part) {
                return false;
            }
            groups += 2;
            digit = true;
        } else if part.len() <= 4 && part.bytes().all(|c| c.is_ascii_hexdigit()) {
            groups += 1;
            digit |= part.bytes().any(|c| c.is_ascii_digit());
        } else {
            return false;
        }
    }
    // A digit somewhere: `ab::cd` is a Rust path, `fe80::1` an address.
    digit && if compressed { groups <= 7 } else { groups == 8 }
}

/// A run with a word character on either side is part of something larger.
fn bounded(b: &[u8], start: usize, end: usize) -> bool {
    !(start > 0 && is_word(b[start - 1])) && !b.get(end).copied().is_some_and(is_word)
}

fn find_ipv6(s: &str, from: usize) -> Option<(usize, usize, &'static str)> {
    let b = s.as_bytes();
    runs(b, from, |c| c.is_ascii_hexdigit() || c == b':' || c == b'.').find_map(|(start, end)| {
        let mut end = end;
        // `… 2001:db8::1: refused` and a sentence's full stop.
        if s[start..end].ends_with('.')
            || (s[start..end].ends_with(':') && !s[start..end].ends_with("::"))
        {
            end -= 1;
        }
        (bounded(b, start, end)
            && s[start..end].matches(':').count() >= 2
            && is_ipv6(&s[start..end]))
        .then_some((start, end, "[ip]"))
    })
}

fn find_ipv4(s: &str, from: usize) -> Option<(usize, usize, &'static str)> {
    let b = s.as_bytes();
    runs(b, from, |c| c.is_ascii_digit() || c == b'.').find_map(|(start, end)| {
        let end = if b[end - 1] == b'.' { end - 1 } else { end };
        (bounded(b, start, end) && is_ipv4(&s[start..end])).then_some((start, end, "[ip]"))
    })
}

fn is_digit(c: char) -> bool {
    c.is_ascii_digit()
        || ('\u{0660}'..='\u{0669}').contains(&c)
        || ('\u{06F0}'..='\u{06F9}').contains(&c)
}

fn find_phone(s: &str, from: usize) -> Option<(usize, usize, &'static str)> {
    let rest = s.get(from..)?;
    let mut chars = rest.char_indices().map(|(i, c)| (from + i, c)).peekable();
    while let Some((start, c)) = chars.next() {
        let next_is_digit = s[start + c.len_utf8()..]
            .chars()
            .next()
            .is_some_and(is_digit);
        if !(is_digit(c) || (matches!(c, '+' | '(') && next_is_digit)) {
            continue;
        }
        // Consume the run: digit groups joined by separator chunks of one to
        // three of ` -.()`, each followed by a digit.
        let mut end = start;
        let (mut digits, mut groups, mut group) = (0, Vec::new(), 0);
        let (mut dotted, mut mixed) = (false, false);
        let mut pos = start;
        let mut tail = s[start..].chars().peekable();
        while let Some(&c) = tail.peek() {
            if is_digit(c) {
                digits += 1;
                group += 1;
                pos += c.len_utf8();
                end = pos;
                tail.next();
                continue;
            }
            // A separator chunk, accepted only when a digit follows it.
            let chunk: String = s[pos..]
                .chars()
                .take_while(|c| " -.()+".contains(*c))
                .take(4)
                .collect();
            let digit_after = s[pos + chunk.len()..].chars().next().is_some_and(is_digit);
            if chunk.is_empty()
                || chunk.len() > 3
                || !digit_after
                || (pos > start && chunk.contains('+'))
            {
                break;
            }
            if group > 0 {
                groups.push(group);
            }
            group = 0;
            if chunk.contains('.') {
                dotted = true;
                mixed |= chunk != ".";
            } else if pos > start {
                mixed = true;
            }
            for _ in chunk.chars() {
                tail.next();
            }
            pos += chunk.len();
        }
        groups.push(group);
        // Skip the whole run: a UUID's tail is not retried on its own.
        while chars.peek().is_some_and(|&(i, _)| i < end.max(start + 1)) {
            chars.next();
        }
        // Dots only as `0801.234.5678`: never a decimal or a date with a time.
        let dots_ok = !dotted
            || (!mixed && groups.len() >= 3 && groups.iter().skip(1).all(|g| (2..=4).contains(g)));
        if end > start
            && (10..=15).contains(&digits)
            && dots_ok
            && !joined_before(s, start)
            && !joined_after(s, end)
        {
            return Some((start, end, "[phone]"));
        }
    }
    None
}

/// Is the run starting at `start` part of a larger token: glued to a letter or
/// digit, hyphen- or dot-joined to one (a UUID group, a version), or continuing a
/// number written with `:`, `/` or `,` (a time, a date, a thousands group)?
fn joined_before(s: &str, start: usize) -> bool {
    let mut back = s[..start].chars().rev();
    let Some(prev) = back.next() else {
        return false;
    };
    let before = back.next();
    // `_` does not join: `guardian_08012345678` is a phone in a name.
    prev.is_alphanumeric()
        || (matches!(prev, '-' | '.') && before.is_some_and(char::is_alphanumeric))
        || (matches!(prev, ':' | '/' | ',') && before.is_some_and(is_digit))
}

/// The mirror of [`joined_before`] for the text after the run.
fn joined_after(s: &str, end: usize) -> bool {
    let mut ahead = s[end..].chars();
    let Some(next) = ahead.next() else {
        return false;
    };
    let after = ahead.next();
    next.is_alphanumeric()
        || (matches!(next, '-' | '.') && after.is_some_and(char::is_alphanumeric))
        || (matches!(next, ':' | '/' | ',') && after.is_some_and(is_digit))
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
                "Authorization: [filtered]",
            ),
            ("bearer\tsk_live_123", "bearer\t[token]"),
            (jwt_in_query.as_str(), "token=[filtered]&x=1"),
            (bearer_jwt.as_str(), "[token]"),
            ("call +2348012345678 today", "call [phone] today"),
            ("call 0801 234 5678", "call [phone]"),
            ("call 080-1234-5678.", "call [phone]."),
            ("+234 801 234 5678", "[phone]"),
            ("tel:+2348012345678", "tel:[phone]"),
            ("ts=1733740800", "ts=[phone]"),
            ("ip 192.168.100.200", "ip [ip]"),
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

    /// Item 2: URLs, queries and percent-encoded addresses.
    #[test]
    fn urls_lose_queries_and_userinfo_and_encoded_emails_are_found() {
        let cases = [
            (
                "GET https://user:pw@api.example.com/reset?token=8f3a9c1e2b7d4f60&email=ada%40x.ng done",
                "GET https://api.example.com/reset?[query] done",
            ),
            (
                "/reset?token=8f3a9c1e2b7d4f60&email=ada%40x.ng",
                "/reset?[query]",
            ),
            (
                "see https://x.example/cb#access_token=abc123.",
                "see https://x.example/cb#[fragment].",
            ),
            ("db postgres://app:s3cr3t@db.internal/app", "db postgres://db.internal/app"),
            ("mail ada%40x.ng now", "mail [email] now"),
            ("ada%2Btag%40x.ng", "[email]"),
        ];
        for (input, expected) in cases {
            assert_eq!(scrub(input), expected, "input: {input:?}");
        }
    }

    /// Item 5: the shapes added in the second pass.
    #[test]
    fn more_shapes_are_replaced() {
        let cases = [
            ("from 203.0.113.7 at", "from [ip] at"),
            ("peer [2001:db8::8a2e:370:7334]:443", "peer [[ip]]:443"),
            ("localhost ::1 up", "localhost [ip] up"),
            ("fe80::1ff:fe23:4567:890a", "[ip]"),
            (
                "creds Basic dXNlcjpwYXNzd29yZA== sent",
                "creds [token] sent",
            ),
            ("password=hunter2 user=bob", "password=[filtered] user=bob"),
            ("Cookie: sid=abc; theme=dark", "Cookie: [filtered]"),
            (
                r#"{"api_key": "k-123", "n": 1}"#,
                r#"{"api_key": "[filtered]", "n": 1}"#,
            ),
            ("sid=s3cr3t&x=1", "sid=[filtered]&x=1"),
            ("client_secret: abcd1234", "client_secret: [filtered]"),
            ("Authorization: Bearer abc", "Authorization: [filtered]"),
            (
                "key 3f786850e387550fdab836ed7e6dc881de23001b end",
                "key [token] end",
            ),
            (
                "sk_live_51HxAbc123 and pk_test_abc, rk_live_x",
                "[token] and [token], [token]",
            ),
            (
                "got AbCdEf0123456789AbCdEf0123456789AbCdEf0123xyz",
                "got [token]",
            ),
            (
                "eyJhbGciOiJIUzI1NiJ9=.eyJzdWIiOiIxIn0=.c2lnbmF0dXJl==",
                "[token]",
            ),
            ("Bearer abcdefghijklmnop0123", "[token]"),
            ("o'brien@x.ng", "[email]"),
            ("tom&jerry+tag@x.ng", "[email]"),
            ("zoë.ålund@exämple.ng", "[email]"),
            (r#""ada obi"@x.ng"#, "[email]"),
            ("ada@例え.テスト", "[email]"),
            ("write to 'ada@x.ng'", "write to '[email]'"),
            ("0801.234.5678", "[phone]"),
            ("(0801) 234 5678", "[phone]"),
            ("0801  234  5678", "[phone]"),
            ("+234 (0) 801 234 5678", "[phone]"),
            ("+44 (0)20 7946 0958", "[phone]"),
            ("رقم ٠٨٠١٢٣٤٥٦٧٨ هنا", "رقم [phone] هنا"),
            ("at /Users/ada.obi/src/main.rs:3", "at ~/src/main.rs:3"),
            ("/home/ada/app", "~/app"),
            (r"C:\Users\Ada\app.exe", "~/app.exe"),
        ];
        for (input, expected) in cases {
            assert_eq!(scrub(input), expected, "input: {input:?}");
        }
    }

    /// Item 5: what the new shapes must not touch.
    #[test]
    fn more_ordinary_text_survives() {
        let cases = [
            "the bearer of bad news",
            "eyeglasses-store.example.com",
            "12:30:45",
            "at 12:30:45.123",
            "1.2.3",
            "v2.10.3-beta.1",
            "core::fmt::Error",
            "std::f64::consts::PI",
            "<T as core::ops::Add>::add and Vec::<u8>::new",
            "colour #ff00aa",
            "/usr/local/bin/app --port 8080",
            "/srv/home/shared/x",
            "src/main.rs:42:7",
            "2026-12-09T10:15:30+01:00",
            "req-550e8400-e29b-41d4-a716-446655440000",
            "took 0.000123456s",
            "what? x",
            "10.0.0",
        ];
        for input in cases {
            let out = scrub(input);
            assert!(
                matches!(out, Cow::Borrowed(_)),
                "changed {input:?} into {out:?}"
            );
        }
    }

    /// Final pass, item 1: a password with `/ ? # @ :` or percent-encoding
    /// loses the whole userinfo, for every scheme.
    #[test]
    fn userinfo_goes_whole_whatever_the_password_holds() {
        let cases = [
            ("postgres://gakuin:ab/cd@db:5432/x", "postgres://db:5432/x"),
            ("postgres://gakuin:a?b@db/x ok", "postgres://db/x ok"),
            ("postgres://gakuin:a#b@db/x", "postgres://db/x"),
            ("postgres://gakuin:a@b@db/x", "postgres://db/x"),
            ("redis://:p@ss@cache:6379/0", "redis://cache:6379/0"),
            ("redis://:pw@h", "redis://h"),
            ("nats://bus:p:w/x@nats:4222", "nats://nats:4222"),
            ("amqp://mq:p%2Fw%40x%3F@rabbit/vh", "amqp://rabbit/vh"),
            (
                "url \"http://u:a/b?c#d@h.example/p\" end",
                "url \"http://h.example/p\" end",
            ),
            // An `@` after the host is not userinfo.
            ("https://medium.example/@ada", "https://medium.example/@ada"),
            (
                "https://h.example:8443/a?e=ada@x.ng",
                "https://h.example:8443/a?[query]",
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(scrub(input), expected, "input: {input:?}");
        }
    }

    /// Final pass, item 2: Postgres error details keep the columns, not the row.
    #[test]
    fn postgres_details_lose_their_values() {
        let cases = [
            (
                "Key (full_name, dob)=(Ada Obi, 2014-03-02) already exists.",
                "Key (full_name, dob)=([filtered]) already exists.",
            ),
            (
                r#"Key (phone)=(08012345678) is not present in table "guardians"."#,
                r#"Key (phone)=([filtered]) is not present in table "guardians"."#,
            ),
            (
                "Key (lower(email::text))=(ada (obi), x) already exists.",
                "Key (lower(email::text))=([filtered]) already exists.",
            ),
            (
                "Key (name)=(Ada) Obi) already exists.",
                "Key (name)=([filtered]) already exists.",
            ),
            (
                "Failing row contains (1, Ada Obi, (x, y), null).",
                "Failing row contains ([filtered]).",
            ),
            (
                r#"{"detail":"Key (email)=(ada@x.ng) already exists."}"#,
                r#"{"detail":"Key (email)=([filtered]) already exists."}"#,
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(scrub(input), expected, "input: {input:?}");
        }
    }

    /// Final pass, item 5.
    #[test]
    fn last_shapes() {
        let cases = [
            ("ada%2540x.ng", "[email]"),
            ("guardian_08012345678", "guardian_[phone]"),
            ("password: hunter22 now", "password: [filtered] now"),
            // Four dotted numbers read as an address; the rule errs to hiding.
            ("version 1.2.3.4", "version [ip]"),
        ];
        for (input, expected) in cases {
            assert_eq!(scrub(input), expected, "input: {input:?}");
        }
        for input in ["invalid token: signature expired", "session: expired"] {
            assert!(
                matches!(scrub(input), Cow::Borrowed(_)),
                "changed {input:?}"
            );
        }
    }

    /// A push endpoint is a capability URL with no query: the path segment is
    /// the secret, and nothing else in the URL marks it.
    #[test]
    fn capability_url_paths_lose_their_opaque_segment() {
        let cases = [
            (
                "push to https://fcm.googleapis.com/fcm/send/eHk3Rk9xT1E:APA91bHPRgkF3JUikC4ENAHEeMrd41Zxv3hVZjC9KtT8OvPVGJ-hQMRKRrZuJAEcl7B338qju59zJMjw2DE failed",
                "push to https://fcm.googleapis.com/fcm/send/[token] failed",
            ),
            (
                "https://updates.push.services.mozilla.com/wpush/v2/gAAAAABk3x9Qm2Lr8Vt4Zp.",
                "https://updates.push.services.mozilla.com/wpush/v2/[token].",
            ),
            (
                "https://web.push.apple.com/QGuQyavXutnMH3fKp7Rz2Wd/x?topic=a",
                "https://web.push.apple.com/[token]?[query]",
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(scrub(input), expected, "input: {input:?}");
        }
        for input in [
            "https://api.example.com/api/v1/students/550e8400-e29b-41d4-a716-446655440000",
            "https://api.example.com/API/V1/Students/550E8400-E29B-41D4-A716-446655440000/edit",
            "https://h.example/reports/term-2-2026-report-cards/Term2Report",
            "https://h.example/assets/AbcdefghijklmnopqrstUVWXYZ",
            "https://h.example/fcm/send",
            "see /fcm/send/AbCdEf0123456789AbCdEf0123",
        ] {
            assert!(
                matches!(scrub(input), Cow::Borrowed(_)),
                "changed {input:?} into {:?}",
                scrub(input)
            );
        }
    }

    /// Call sites that scrub by hand are scrubbed again by the stdout layer: a
    /// second pass must change nothing.
    #[test]
    fn scrubbing_twice_changes_nothing() {
        let inputs = [
            "mail ada@example.com, call +234 (0) 801 234 5678 from 203.0.113.7",
            "GET https://user:pw@api.example.com/reset?token=8f3a9c1e2b7d4f60&email=ada%40x.ng done",
            "see https://x.example/cb#access_token=abc123.",
            "Key (email)=(ada@x.ng) already exists.",
            "Key (lower(email::text))=(ada (obi), x) already exists.",
            "Failing row contains (1, Ada Obi, (x, y), null).",
            "password=hunter2 user=bob; client_secret: abcd1234",
            "Authorization: Bearer abcdefghijklmnop0123",
            "Cookie: sid=abc; theme=dark",
            r#"{"api_key": "k-123", "token": "zzzzzzzzzz"}"#,
            "password: hunter22 now",
            "creds Basic dXNlcjpwYXNzd29yZA== sent",
            "sk_live_51HxAbc123 and key 3f786850e387550fdab836ed7e6dc881de23001b",
            "got AbCdEf0123456789AbCdEf0123456789AbCdEf0123xyz",
            "https://fcm.googleapis.com/fcm/send/eHk3Rk9xT1E:APA91bHPRgkF3JUikC4ENAHEeMrd41Zxv3h",
            "at /Users/ada.obi/src/main.rs:3 and C:\\Users\\Ada\\app.exe",
            "peer [2001:db8::8a2e:370:7334]:443 ts=1733740800",
            "postgres://gakuin:a@b@db/x and ada%2540x.ng",
        ];
        for input in inputs {
            let once = scrub(input).into_owned();
            assert_eq!(scrub(&once), once, "input: {input:?}");
        }
    }

    /// Item 5: linear time. A megabyte of each adversarial shape.
    #[test]
    fn a_megabyte_of_adversarial_text_scrubs_quickly() {
        let unit = [
            "a",
            "a@",
            "@a",
            "a.",
            "1 ",
            "1-",
            "+1",
            "eyJa.",
            "bearer ",
            "Basic ",
            "?a=",
            "#a=",
            "a=",
            "a: ",
            "://",
            "1.",
            "a:",
            "::",
            "%40",
            "(0) ",
            "٠",
            "sk_live_",
            "ab",
            "Key (a)=(",
            "Key (",
            "Failing row contains (",
            "x://u:",
            "%2540",
            "token: ",
            "://a/",
            "/AbCdEfGhIj0123456789",
        ];
        for piece in unit {
            let input = piece.repeat((1usize << 20) / piece.len());
            let started = std::time::Instant::now();
            let _ = scrub(&input);
            let took = started.elapsed();
            assert!(took.as_secs() < 2, "{piece:?} x 1 MB took {took:?}");
        }
    }
}
