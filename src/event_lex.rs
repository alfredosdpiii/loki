//! Multi-language structural event-stream lexer (Python, TypeScript/JS, Rust).
//!
//! Emits a 56-token vocabulary with explicit `OPEN`/`CLOSE` block boundaries (including
//! Python indentation) and `mate` indices linking closers to openers. Runs at ~160 MB/s
//! and is shared by [`crate::hdc_clone`] and [`crate::scope_ssm`].

use std::collections::HashMap;

/// Source language supported by the structural lexer.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub enum Lang {
    Py,
    Ts,
    Rs,
}

impl Lang {
    /// Infers [`Lang`] from a file path suffix.
    pub fn from_path(path: &str) -> Option<Self> {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".py") {
            return Some(Self::Py);
        }
        if lower.ends_with(".rs") {
            return Some(Self::Rs);
        }
        if lower.ends_with(".ts")
            || lower.ends_with(".tsx")
            || lower.ends_with(".js")
            || lower.ends_with(".jsx")
            || lower.ends_with(".mjs")
            || lower.ends_with(".cjs")
        {
            return Some(Self::Ts);
        }
        None
    }
}

/// Number of distinct structural event types.
pub const VOCAB_SIZE: usize = 56;
/// Sentinel indicating no matching opener index.
pub const NO_MATE: u32 = u32::MAX;

/// Structural event type constants (`0..VOCAB_SIZE`).
pub mod ev {
    pub const BOS: u8 = 0;
    pub const NL: u8 = 1;
    pub const LP: u8 = 2;
    pub const RP: u8 = 3;
    pub const LB: u8 = 4;
    pub const RB: u8 = 5;
    pub const OPEN: u8 = 6;
    pub const CLOSE: u8 = 7;

    pub const NAME: u8 = 8;
    pub const CALL: u8 = 9;
    pub const ATTR: u8 = 10;
    pub const METHOD: u8 = 11;
    pub const NUM: u8 = 12;
    pub const STR: u8 = 13;
    pub const CONST: u8 = 14;

    pub const ASSIGN: u8 = 15;
    pub const AUG: u8 = 16;
    pub const CMP: u8 = 17;
    pub const ARITH: u8 = 18;
    pub const LOGIC: u8 = 19;
    pub const COMMA: u8 = 20;
    pub const COLON: u8 = 21;
    pub const SEMI: u8 = 22;

    pub const ARROW: u8 = 23;
    pub const QMARK: u8 = 24;
    pub const PUNCT: u8 = 25;
    pub const IF: u8 = 26;
    pub const ELSE: u8 = 27;
    pub const FOR: u8 = 28;
    pub const WHILE: u8 = 29;
    pub const RETURN: u8 = 30;

    pub const BREAK: u8 = 31;
    pub const TRY: u8 = 32;
    pub const CATCH: u8 = 33;
    pub const FINALLY: u8 = 34;
    pub const RAISE: u8 = 35;
    pub const WITH: u8 = 36;
    pub const AWAIT: u8 = 37;
    pub const ASYNC: u8 = 38;

    pub const MATCH: u8 = 39;
    pub const CASE: u8 = 40;
    pub const DECL: u8 = 41;
    pub const DEF: u8 = 42;
    pub const CLASS: u8 = 43;
    pub const LAMBDA: u8 = 44;
    pub const NEW: u8 = 45;
    pub const YIELD: u8 = 46;

    pub const ASSERT: u8 = 47;
    pub const IMPORT: u8 = 48;
    pub const INOP: u8 = 49;
    pub const PASS: u8 = 50;
    pub const DEL: u8 = 51;
    pub const SELF_KW: u8 = 52;
    pub const COMMENT: u8 = 53;
    pub const DOT: u8 = 54;
    pub const OTHERKW: u8 = 55;
}

/// One structural event emitted by [`lex_events`].
#[derive(Clone, Copy, Debug)]
pub struct Event {
    pub ty: u8,
    pub verb: u8,
    pub tail: u8,
    pub depth: u16,
    pub line: u32,
    pub mate: u32,
    pub slot: u16,
}

#[inline]
fn fnv_lower(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in bytes {
        hash ^= u64::from(byte.to_ascii_lowercase());
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Fast 64-bit mixing primitive shared across feature hashing.
#[inline]
pub fn mix_u64(left: u64, right: u64) -> u64 {
    let mut mixed = left ^ right.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    mixed ^= mixed >> 32;
    mixed = mixed.wrapping_mul(0xD6E8_FEB8_6659_FD93);
    mixed ^= mixed >> 32;
    mixed
}

fn identifier_subtokens(ident: &[u8]) -> (u8, u8) {
    let mut starts = [0usize; 8];
    let mut ends = [0usize; 8];
    let mut count = 0usize;
    let mut idx = 0usize;
    let len = ident.len();

    while idx < len && count < 8 {
        while idx < len && (ident[idx] == b'_' || ident[idx] == b'$') {
            idx += 1;
        }
        if idx >= len {
            break;
        }
        let start = idx;
        idx += 1;
        while idx < len && ident[idx] != b'_' && ident[idx] != b'$' {
            let prev_lower = ident[idx - 1].is_ascii_lowercase() || ident[idx - 1].is_ascii_digit();
            if ident[idx].is_ascii_uppercase() && prev_lower {
                break;
            }
            idx += 1;
        }
        starts[count] = start;
        ends[count] = idx;
        count += 1;
    }
    if count == 0 {
        return (1, 1);
    }
    let first = (fnv_lower(&ident[starts[0]..ends[0]]) % 255) as u8 + 1;
    let last = (fnv_lower(&ident[starts[count - 1]..ends[count - 1]]) % 255) as u8 + 1;
    (first, last)
}

fn py_keyword(word: &str) -> u8 {
    use ev::*;
    match word {
        "elif" => ELSE,
        "except" => CATCH,
        "raise" => RAISE,
        "with" => WITH,
        "def" => DEF,
        "lambda" => LAMBDA,

        "assert" => ASSERT,
        "import" | "from" => IMPORT,
        "is" => INOP,
        "not" | "and" | "or" => LOGIC,

        "pass" => PASS,
        "del" => DEL,
        "self" | "cls" => SELF_KW,
        "None" | "True" | "False" => CONST,
        "match" => MATCH,
        "case" => CASE,
        "global" | "nonlocal" => OTHERKW,
        _ => 0,
    }
}

fn ts_keyword(word: &str) -> u8 {
    use ev::*;
    match word {
        "catch" => CATCH,
        "throw" => RAISE,
        "function" => DEF,
        "new" => NEW,
        "let" | "const" | "var" => DECL,
        "switch" => MATCH,
        "case" | "default" => CASE,
        "import" | "export" | "from" => IMPORT,
        "of" | "instanceof" | "typeof" | "keyof" | "satisfies" => INOP,
        "delete" => DEL,
        "this" | "super" => SELF_KW,
        "null" | "undefined" | "true" | "false" => CONST,
        "interface" | "type" | "enum" | "extends" | "implements" => CLASS,
        "do" => WHILE,
        "void" | "static" | "public" | "private" | "protected" | "readonly" | "declare"
        | "abstract" | "get" | "set" => OTHERKW,
        _ => 0,
    }
}

fn rs_keyword(word: &str) -> u8 {
    use ev::*;
    match word {
        "loop" => WHILE,
        "fn" => DEF,
        "let" | "mut" | "const" | "static" | "ref" => DECL,
        "match" => MATCH,
        "use" | "mod" | "crate" | "extern" => IMPORT,
        "self" | "Self" | "super" => SELF_KW,
        "true" | "false" | "None" => CONST,
        "struct" | "enum" | "impl" | "trait" | "type" | "where" | "dyn" => CLASS,
        "pub" | "unsafe" | "move" => OTHERKW,
        _ => 0,
    }
}

fn match_keyword(lang: Lang, ident: &[u8]) -> Option<u8> {
    use ev::*;
    let word = std::str::from_utf8(ident).ok()?;
    let common = match word {
        "if" => IF,
        "else" => ELSE,
        "for" => FOR,
        "while" => WHILE,
        "return" => RETURN,

        "break" | "continue" => BREAK,
        "try" => TRY,
        "finally" => FINALLY,
        "await" => AWAIT,

        "async" => ASYNC,
        "class" => CLASS,
        "in" | "as" => INOP,
        "yield" => YIELD,
        _ => 0,
    };

    if common != 0 {
        return Some(common);
    }
    let specific = match lang {
        Lang::Py => py_keyword(word),
        Lang::Ts => ts_keyword(word),
        Lang::Rs => rs_keyword(word),
    };
    (specific != 0).then_some(specific)
}

struct Emitter {
    out: Vec<Event>,
    stack: Vec<u32>,
    names: HashMap<u64, u16>,
    line: u32,
}

impl Emitter {
    #[inline]
    fn push(&mut self, ty: u8) {
        self.out.push(Event {
            ty,
            verb: 0,
            tail: 0,
            depth: self.stack.len() as u16,
            line: self.line,
            mate: NO_MATE,
            slot: u16::MAX,
        });
    }

    fn open(&mut self, ty: u8) {
        self.stack.push(self.out.len() as u32);
        self.push(ty);
    }

    fn close(&mut self, ty: u8) {
        let want = ty - 1;
        let mut mate = NO_MATE;
        if let Some(pos) = self
            .stack
            .iter()
            .rposition(|&idx| self.out[idx as usize].ty == want)
        {
            mate = self.stack[pos];
            self.stack.truncate(pos + 1);
        }
        let depth = self.stack.len() as u16;
        if mate != NO_MATE {
            self.stack.pop();
        }
        self.out.push(Event {
            ty,
            verb: 0,
            tail: 0,
            depth,
            line: self.line,
            mate,
            slot: u16::MAX,
        });
    }

    fn ident(&mut self, ty: u8, ident: &[u8], track_slot: bool) {
        let (verb, tail) = identifier_subtokens(ident);
        let slot = if track_slot {
            self.intern_slot(ident)
        } else {
            u16::MAX
        };
        self.out.push(Event {
            ty,
            verb,
            tail,
            depth: self.stack.len() as u16,
            line: self.line,
            mate: NO_MATE,
            slot,
        });
    }

    fn intern_slot(&mut self, ident: &[u8]) -> u16 {
        let mut key = 0xcbf2_9ce4_8422_2325u64;
        for &byte in ident {
            key ^= u64::from(byte);
            key = key.wrapping_mul(0x0100_0000_01b3);
        }
        if let Some(&slot) = self.names.get(&key) {
            return slot;
        }
        if self.names.len() >= u16::MAX as usize {
            return u16::MAX;
        }
        let next = self.names.len() as u16;
        self.names.insert(key, next);
        next
    }
}

#[inline]
fn is_ident_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_' || byte == b'$' || byte >= 0x80
}

#[inline]
fn is_ident_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$' || byte >= 0x80
}

fn skip_triple_string(bytes: &[u8], mut idx: usize, quote: u8, line: &mut u32) -> usize {
    let len = bytes.len();
    while idx < len {
        if bytes[idx] == b'\\' {
            idx += 2;
            continue;
        }
        if bytes[idx] == b'\n' {
            *line += 1;
        }
        if bytes[idx] == quote
            && idx + 2 < len
            && bytes[idx + 1] == quote
            && bytes[idx + 2] == quote
        {
            return idx + 3;
        }
        idx += 1;
    }
    len
}

fn skip_string(bytes: &[u8], start: usize, quote: u8, line: &mut u32) -> usize {
    let len = bytes.len();
    if start + 2 < len && bytes[start + 1] == quote && bytes[start + 2] == quote {
        return skip_triple_string(bytes, start + 3, quote, line);
    }
    let mut idx = start + 1;
    while idx < len {
        match bytes[idx] {
            b'\\' => idx += 2,
            b'\n' if quote == b'`' => {
                *line += 1;
                idx += 1;
            }
            b'\n' => return idx,
            ch if ch == quote => return idx + 1,
            _ => idx += 1,
        }
    }
    len
}

fn skip_rust_raw_string(bytes: &[u8], start: usize, line: &mut u32) -> Option<usize> {
    let len = bytes.len();
    let mut hashes = 0usize;
    let mut pos = start;
    while pos < len && bytes[pos] == b'#' {
        hashes += 1;
        pos += 1;
    }
    if pos >= len || bytes[pos] != b'"' {
        return None;
    }
    pos += 1;
    while pos < len {
        if bytes[pos] == b'\n' {
            *line += 1;
        }
        if bytes[pos] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && pos + 1 + matched < len && bytes[pos + 1 + matched] == b'#' {
                matched += 1;
            }
            if matched == hashes {
                return Some((pos + 1 + hashes).min(len));
            }
        }
        pos += 1;
    }
    Some(len)
}

fn skip_rust_quote(bytes: &[u8], start: usize, em: &mut Emitter) -> usize {
    let len = bytes.len();
    if start + 1 < len && bytes[start + 1] == b'\\' {
        let mut pos = start + 2;
        while pos < len && bytes[pos] != b'\'' && pos < start + 12 {
            pos += 1;
        }
        em.push(ev::STR);
        return (pos + 1).min(len);
    }
    if start + 2 < len && bytes[start + 2] == b'\'' {
        em.push(ev::STR);
        return start + 3;
    }
    if start + 1 < len && bytes[start + 1] >= 0x80 {
        let mut pos = start + 1;
        while pos < len && bytes[pos] != b'\'' && pos < start + 8 {
            pos += 1;
        }
        em.push(ev::STR);
        return (pos + 1).min(len);
    }
    let mut pos = start + 1;
    while pos < len && is_ident_char(bytes[pos]) {
        pos += 1;
    }
    pos
}

fn consume_python_indent(
    bytes: &[u8],
    idx: usize,
    indents: &mut Vec<usize>,
    em: &mut Emitter,
) -> Option<usize> {
    let len = bytes.len();
    let mut pos = idx;
    let mut width = 0usize;
    while pos < len && (bytes[pos] == b' ' || bytes[pos] == b'\t') {
        width += if bytes[pos] == b'\t' { 4 } else { 1 };
        pos += 1;
    }
    if pos >= len {
        return Some(len);
    }
    if bytes[pos] == b'\n' || bytes[pos] == b'\r' {
        let mut next = pos + 1;
        if bytes[pos] == b'\r' && next < len && bytes[next] == b'\n' {
            next += 1;
        }
        em.line += 1;
        return Some(next);
    }
    if bytes[pos] != b'#' {
        match indents.last().copied() {
            None => indents.push(width),
            Some(top) if width > top => {
                indents.push(width);
                em.open(ev::OPEN);
            }
            Some(_) => {
                while indents.len() > 1 && indents.last().is_some_and(|&top| width < top) {
                    indents.pop();
                    em.close(ev::CLOSE);
                }
            }
        }
    }
    let _ = pos;
    None
}

fn is_py_soft_keyword_stmt(bytes: &[u8], pos: usize, prev: Option<&Event>) -> bool {
    let at_stmt_start =
        prev.is_none_or(|e| matches!(e.ty, ev::BOS | ev::NL | ev::OPEN | ev::CLOSE | ev::SEMI));
    if !at_stmt_start {
        return false;
    }
    let mut look = pos;
    while look < bytes.len() && (bytes[look] == b' ' || bytes[look] == b'\t') {
        look += 1;
    }
    look < bytes.len()
        && !matches!(
            bytes[look],
            b'=' | b'.' | b',' | b')' | b']' | b':' | b'+' | b'-' | b'*' | b'/' | b'\n' | b'\r'
        )
}

fn lex_identifier(bytes: &[u8], start: usize, lang: Lang, em: &mut Emitter) -> usize {
    let len = bytes.len();
    let mut pos = start + 1;
    while pos < len && is_ident_char(bytes[pos]) {
        pos += 1;
    }
    let ident = &bytes[start..pos];

    if pos < len
        && (bytes[pos] == b'"' || (bytes[pos] == b'\'' && lang == Lang::Py))
        && ident.len() <= 2
    {
        let is_prefix = ident
            .iter()
            .all(|ch| matches!(ch.to_ascii_lowercase(), b'r' | b'b' | b'f' | b'u'));
        if is_prefix {
            let next = skip_string(bytes, pos, bytes[pos], &mut em.line);
            em.push(ev::STR);
            return next;
        }
    }
    if lang == Lang::Rs
        && pos < len
        && bytes[pos] == b'#'
        && (ident == b"r" || ident == b"br")
        && let Some(next) = skip_rust_raw_string(bytes, pos, &mut em.line)
    {
        em.push(ev::STR);
        return next;
    }

    let after_dot = em.out.last().is_some_and(|e| e.ty == ev::DOT);
    if !after_dot && let Some(kw) = match_keyword(lang, ident) {
        let is_soft_py = lang == Lang::Py && matches!(kw, ev::MATCH | ev::CASE);
        if !is_soft_py || is_py_soft_keyword_stmt(bytes, pos, em.out.last()) {
            em.push(kw);
            return pos;
        }
    }

    let mut look = pos;
    if lang == Lang::Rs
        && look < len
        && bytes[look] == b'!'
        && look + 1 < len
        && bytes[look + 1] != b'='
    {
        look += 1;
    }
    while look < len && (bytes[look] == b' ' || bytes[look] == b'\t') {
        look += 1;
    }
    let is_call = look < len && bytes[look] == b'(';
    let ty = match (after_dot, is_call) {
        (true, true) => ev::METHOD,
        (true, false) => ev::ATTR,
        (false, true) => ev::CALL,
        (false, false) => ev::NAME,
    };
    if lang == Lang::Rs && pos < len && bytes[pos] == b'!' && is_call {
        pos += 1;
    }
    em.ident(ty, ident, ty == ev::NAME);
    pos
}

fn lex_operator(bytes: &[u8], idx: usize, lang: Lang, flow: &mut usize, em: &mut Emitter) -> usize {
    use ev::*;
    let len = bytes.len();
    let ch = bytes[idx];
    let c2 = if idx + 1 < len { bytes[idx + 1] } else { 0 };
    let c3 = if idx + 2 < len { bytes[idx + 2] } else { 0 };

    match ch {
        b'(' => {
            em.open(LP);
            *flow += 1;
            idx + 1
        }
        b')' => {
            em.close(RP);
            *flow = flow.saturating_sub(1);
            idx + 1
        }
        b'[' => {
            em.open(LB);
            *flow += 1;
            idx + 1
        }
        b']' => {
            em.close(RB);
            *flow = flow.saturating_sub(1);
            idx + 1
        }
        b'{' => {
            em.open(if lang == Lang::Py { LB } else { OPEN });
            *flow += 1;
            idx + 1
        }
        b'}' => {
            em.close(if lang == Lang::Py { RB } else { CLOSE });
            *flow = flow.saturating_sub(1);
            idx + 1
        }
        b',' => {
            em.push(COMMA);
            idx + 1
        }
        b';' => {
            em.push(SEMI);
            idx + 1
        }
        b':' if c2 == b':' => {
            em.push(DOT);
            idx + 2
        }
        b':' if c2 == b'=' => {
            em.push(ASSIGN);
            idx + 2
        }
        b':' => {
            em.push(COLON);
            idx + 1
        }
        b'.' if c2 == b'.' => {
            em.push(PUNCT);
            idx + if c3 == b'.' || c3 == b'=' { 3 } else { 2 }
        }
        b'.' => {
            em.push(DOT);
            idx + 1
        }
        b'?' if c2 == b'.' => {
            em.push(DOT);
            idx + 2
        }
        b'?' if c2 == b'?' => {
            em.push(LOGIC);
            idx + 2
        }
        b'?' => {
            em.push(QMARK);
            idx + 1
        }
        b'=' if c2 == b'=' => {
            em.push(CMP);
            idx + if c3 == b'=' { 3 } else { 2 }
        }
        b'=' if c2 == b'>' => {
            em.push(ARROW);
            idx + 2
        }
        b'=' => {
            em.push(ASSIGN);
            idx + 1
        }
        b'!' if c2 == b'=' => {
            em.push(CMP);
            idx + if c3 == b'=' { 3 } else { 2 }
        }
        b'!' => {
            em.push(LOGIC);
            idx + 1
        }
        b'<' | b'>' if c2 == b'=' => {
            em.push(CMP);
            idx + 2
        }
        b'<' | b'>' if c2 == ch => {
            let is_aug = c3 == b'=';
            em.push(if is_aug { AUG } else { ARITH });
            idx + if is_aug { 3 } else { 2 }
        }
        b'<' | b'>' => {
            em.push(CMP);
            idx + 1
        }
        b'-' if c2 == b'>' => {
            em.push(ARROW);
            idx + 2
        }
        b'&' if c2 == b'&' => {
            em.push(LOGIC);
            idx + 2
        }
        b'|' if c2 == b'|' => {
            em.push(LOGIC);
            idx + 2
        }
        b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^' | b'~' | b'@' => {
            let width = if c2 == ch && matches!(ch, b'*' | b'/' | b'+' | b'-') {
                2
            } else {
                1
            };
            let next = if idx + width < len {
                bytes[idx + width]
            } else {
                0
            };
            if next == b'=' {
                em.push(AUG);
                idx + width + 1
            } else {
                em.push(ARITH);
                idx + width
            }
        }
        _ => {
            em.push(PUNCT);
            idx + 1
        }
    }
}

fn skip_comment(bytes: &[u8], idx: usize, lang: Lang, em: &mut Emitter) -> usize {
    let len = bytes.len();
    if lang != Lang::Py && bytes[idx + 1] == b'*' {
        let mut pos = idx + 2;
        while pos + 1 < len && !(bytes[pos] == b'*' && bytes[pos + 1] == b'/') {
            if bytes[pos] == b'\n' {
                em.line += 1;
            }
            pos += 1;
        }
        em.push(ev::COMMENT);
        return (pos + 2).min(len);
    }
    let mut pos = idx;
    while pos < len && bytes[pos] != b'\n' {
        pos += 1;
    }
    em.push(ev::COMMENT);
    pos
}

const MAX_LEX_BYTES: usize = 256 * 1024;

/// Lexes `src` into a structural event stream for `lang` (capped at 256 KiB).
pub fn lex_events(src: &str, lang: Lang) -> Vec<Event> {
    if src.len() > MAX_LEX_BYTES {
        return Vec::new();
    }
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut em = Emitter {
        out: Vec::with_capacity(len / 3 + 8),
        stack: Vec::with_capacity(16),
        names: HashMap::with_capacity(32),
        line: 0,
    };
    let mut indents: Vec<usize> = Vec::new();
    let mut flow = 0usize;
    let mut at_line_start = true;
    let mut line_has_tokens = false;
    let mut idx = 0usize;

    while idx < len {
        if at_line_start && lang == Lang::Py && flow == 0 {
            if let Some(next_idx) = consume_python_indent(bytes, idx, &mut indents, &mut em) {
                idx = next_idx;
                continue;
            }
            while idx < len && (bytes[idx] == b' ' || bytes[idx] == b'\t') {
                idx += 1;
            }
            at_line_start = false;
            line_has_tokens = false;
            continue;
        }

        let byte = bytes[idx];
        at_line_start = false;

        if byte == b'\n' {
            if lang == Lang::Py && flow == 0 && line_has_tokens {
                em.push(ev::NL);
            }
            em.line += 1;
            idx += 1;
            at_line_start = true;
            line_has_tokens = false;
            continue;
        }
        if matches!(byte, b' ' | b'\t' | b'\r') {
            idx += 1;
            continue;
        }
        if byte == b'\\' {
            idx += 1;
            if idx < len && bytes[idx] == b'\n' {
                em.line += 1;
                idx += 1;
            }
            continue;
        }

        let is_comment = match lang {
            Lang::Py => byte == b'#',
            Lang::Ts | Lang::Rs => {
                byte == b'/' && idx + 1 < len && (bytes[idx + 1] == b'/' || bytes[idx + 1] == b'*')
            }
        };
        if is_comment {
            idx = skip_comment(bytes, idx, lang, &mut em);
            continue;
        }

        line_has_tokens = true;
        if byte == b'"' || (byte == b'\'' && lang != Lang::Rs) || (byte == b'`' && lang == Lang::Ts)
        {
            idx = skip_string(bytes, idx, byte, &mut em.line);
            em.push(ev::STR);
            continue;
        }
        if byte == b'\'' && lang == Lang::Rs {
            idx = skip_rust_quote(bytes, idx, &mut em);
            continue;
        }
        if byte.is_ascii_digit() {
            idx += 1;
            while idx < len
                && (bytes[idx].is_ascii_alphanumeric()
                    || bytes[idx] == b'_'
                    || (bytes[idx] == b'.' && idx + 1 < len && bytes[idx + 1].is_ascii_digit()))
            {
                idx += 1;
            }
            em.push(ev::NUM);
            continue;
        }
        if is_ident_start(byte) {
            idx = lex_identifier(bytes, idx, lang, &mut em);
            continue;
        }
        idx = lex_operator(bytes, idx, lang, &mut flow, &mut em);
    }

    if lang == Lang::Py {
        if line_has_tokens {
            em.push(ev::NL);
        }
        while indents.len() > 1 {
            indents.pop();
            em.close(ev::CLOSE);
        }
    }
    em.out
}

/// Tracks the parser-supplied scope stack and rolling event history.
#[derive(Clone)]
pub struct ScopeState {
    pub prev: [u8; 4],
    pub hdr: Vec<u8>,
    pub last_closed: Vec<u8>,
    pub since: Vec<u32>,
    pub line_first: u8,
    pub prev_line_first: u8,
    pub last_kw: u8,
    pub after_close: bool,
    pub lang: Lang,
}

fn is_structural_kw(ty: u8) -> bool {
    matches!(
        ty,
        ev::IF
            | ev::ELSE
            | ev::FOR
            | ev::WHILE
            | ev::TRY
            | ev::CATCH
            | ev::FINALLY
            | ev::MATCH
            | ev::DEF
            | ev::CLASS
            | ev::CASE
            | ev::WITH
    )
}

impl ScopeState {
    /// Creates an empty scope state for `lang`.
    pub fn new(lang: Lang) -> Self {
        Self {
            prev: [ev::BOS; 4],
            hdr: vec![0],
            last_closed: vec![0],
            since: vec![0],
            line_first: 0,
            prev_line_first: 0,
            last_kw: 0,
            after_close: false,
            lang,
        }
    }

    /// Advances the scope stack and recent-event ring by one event.
    #[inline]
    pub fn step(&mut self, event: &Event) {
        match event.ty {
            ev::OPEN => {
                let header = if self.lang == Lang::Py {
                    self.prev_line_first
                } else {
                    self.last_kw
                };
                self.hdr.push(header);
                self.last_closed.push(0);
                self.since.push(0);
                self.after_close = false;
                self.line_first = 0;
                self.last_kw = 0;
            }
            ev::CLOSE => self.step_close(),
            ty => self.step_non_block(ty),
        }
        self.prev = [event.ty, self.prev[0], self.prev[1], self.prev[2]];
    }

    fn step_close(&mut self) {
        let popped = if self.hdr.len() > 1 {
            self.since.pop();
            self.last_closed.pop();
            self.hdr.pop().unwrap_or(0)
        } else {
            0
        };
        if let Some(top) = self.last_closed.last_mut() {
            *top = popped;
        }
        self.after_close = true;
        self.line_first = 0;
        self.last_kw = 0;
    }

    fn step_non_block(&mut self, ty: u8) {
        self.after_close = false;
        if ty == ev::NL || ty == ev::SEMI {
            self.prev_line_first = self.line_first;
            self.line_first = 0;
            if ty == ev::SEMI {
                self.last_kw = 0;
            }
        } else {
            if self.line_first == 0 {
                self.line_first = ty;
            }
            let fallback_kw = matches!(ty, ev::ARROW | ev::ASSIGN | ev::RETURN)
                && !is_structural_kw(self.last_kw);
            if is_structural_kw(ty) || fallback_kw {
                self.last_kw = ty;
            }
        }
        if let Some(top) = self.since.last_mut() {
            *top += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_scopes_balance() {
        let src = concat!(
            "def f(a, b):\n",
            "    with open(a) as fh:\n",
            "        x = fh.read()\n",
            "        if x:\n",
            "            return x\n",
            "    return None\n",
        );
        let events = lex_events(src, Lang::Py);
        let opens = events.iter().filter(|e| e.ty == ev::OPEN).count();
        let closes = events.iter().filter(|e| e.ty == ev::CLOSE).count();
        assert_eq!(opens, 3);
        assert_eq!(opens, closes);
        assert!(events.iter().any(|e| e.ty == ev::WITH));
        assert!(events.iter().any(|e| e.ty == ev::METHOD));
    }

    #[test]
    fn ts_and_rust_lex() {
        let ts = concat!(
            "function f(a: string): number {\n",
            "  const x = a?.length ?? 0;\n",
            "  if (x === 1) { return `t${x}`; }\n",
            "  return x;\n",
            "}\n",
        );
        let ts_ev = lex_events(ts, Lang::Ts);
        assert_eq!(
            ts_ev.iter().filter(|e| e.ty == ev::OPEN).count(),
            ts_ev.iter().filter(|e| e.ty == ev::CLOSE).count()
        );

        let rs = concat!(
            "fn g<'a>(x: &'a str) -> Result<u8, E> {\n",
            "  let c = 'x';\n",
            "  let r = r#\"a\"b\"#;\n",
            "  println!(\"{}\", x);\n",
            "  Ok(x.len() as u8)\n",
            "}\n",
        );
        let rs_ev = lex_events(rs, Lang::Rs);
        assert_eq!(rs_ev.iter().filter(|e| e.ty == ev::STR).count(), 3);
        assert!(rs_ev.iter().any(|e| e.ty == ev::CALL));
    }
}
