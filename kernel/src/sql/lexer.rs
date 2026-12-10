//! SQL lexer — the foundation for structural (not string-replace) payload work.
//!
//! Handles the quoting rules the real DBMSs use, because every obfuscation
//! feature below depends on never touching the inside of a literal:
//!
//!   'single'        -- doubled '' is an escaped quote
//!   "double"        -- identifier (standard) / string (MySQL in ANSI_QUOTES off)
//!   `backtick`      -- MySQL identifier, `` doubling
//!   [bracket]       -- MSSQL identifier, ]] doubling
//!   -- line         -- comment to end of line
//!   # line          -- MySQL comment
//!   /* block */     -- block comment, /*!50000 ... */ is versioned (executable)
//!   N'national'     -- N-prefixed literal
//!   E'escape\'d'    -- PostgreSQL escape string
//!   $tag$ ... $tag$ -- PostgreSQL dollar quoting
//!   ?  :name  %s    -- parameter markers

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Whitespace,
    Comment,
    Str,
    QuotedIdent,
    Number,
    Keyword,
    Ident,
    Operator,
    Punct,
    Param,
    Eof,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub kind: Kind,
    pub text: String,
    pub start: usize,
    pub end: usize,
}

impl Token {
    pub fn is_ws(&self) -> bool {
        self.kind == Kind::Whitespace
    }
    pub fn upper(&self) -> String {
        self.text.to_ascii_uppercase()
    }
}

/// Reserved words we treat structurally. Not exhaustive — anything unknown is
/// an Ident, which is the safe default for a rewriter.
pub const KEYWORDS: &[&str] = &[
    "SELECT",
    "FROM",
    "WHERE",
    "AND",
    "OR",
    "NOT",
    "UNION",
    "ALL",
    "DISTINCT",
    "INSERT",
    "INTO",
    "VALUES",
    "UPDATE",
    "SET",
    "DELETE",
    "DROP",
    "CREATE",
    "ALTER",
    "TABLE",
    "DATABASE",
    "ORDER",
    "BY",
    "GROUP",
    "HAVING",
    "LIMIT",
    "OFFSET",
    "JOIN",
    "LEFT",
    "RIGHT",
    "INNER",
    "OUTER",
    "ON",
    "AS",
    "NULL",
    "IS",
    "IN",
    "LIKE",
    "BETWEEN",
    "EXISTS",
    "CASE",
    "WHEN",
    "THEN",
    "ELSE",
    "END",
    "ASC",
    "DESC",
    "EXEC",
    "EXECUTE",
    "DECLARE",
    "WAITFOR",
    "DELAY",
    "SLEEP",
    "IF",
    "PRAGMA",
    "CAST",
    "CONVERT",
    "CONCAT",
    "SUBSTRING",
    "SUBSTR",
    "ASCII",
    "CHAR",
    "COUNT",
    "VERSION",
    "XP_CMDSHELL",
    "TRUE",
    "FALSE",
    "WITH",
    "RECURSIVE",
    "INFORMATION_SCHEMA",
    "PROCEDURE",
    "INTO",
    "OUTFILE",
    "DUMPFILE",
    "LOAD_FILE",
    "BENCHMARK",
    "PG_SLEEP",
];

pub fn lex(sql: &str) -> Vec<Token> {
    let b = sql.as_bytes();
    let mut i = 0usize;
    let mut out: Vec<Token> = Vec::with_capacity(sql.len() / 4 + 8);
    let n = b.len();
    while i < n {
        let start = i;
        let c = b[i] as char;
        // whitespace
        if c.is_ascii_whitespace() {
            while i < n && (b[i] as char).is_ascii_whitespace() {
                i += 1;
            }
            push(&mut out, Kind::Whitespace, sql, start, i);
            continue;
        }
        // line comment  --  or  #
        if (c == '-' && i + 1 < n && b[i + 1] == b'-') || c == '#' {
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            push(&mut out, Kind::Comment, sql, start, i);
            continue;
        }
        // block comment, possibly versioned
        if c == '/' && i + 1 < n && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            push(&mut out, Kind::Comment, sql, start, i);
            continue;
        }
        // PostgreSQL dollar quoting: $tag$ ... $tag$
        if c == '$' {
            if let Some(tag_end) = dollar_tag(sql, i) {
                let tag = &sql[i..tag_end];
                if let Some(close) = sql[tag_end..].find(tag) {
                    i = tag_end + close + tag.len();
                    push(&mut out, Kind::Str, sql, start, i);
                    continue;
                }
            }
        }
        // prefixed literals: N'..' E'..' X'..' B'..'
        if (c == 'N'
            || c == 'E'
            || c == 'n'
            || c == 'e'
            || c == 'X'
            || c == 'x'
            || c == 'B'
            || c == 'b')
            && i + 1 < n
            && b[i + 1] == b'\''
        {
            i += 1;
            let (tok, next) = lex_quoted(b, i, b'\'');
            let _ = tok;
            i = next;
            push(&mut out, Kind::Str, sql, start, i);
            continue;
        }
        // quoted literals/identifiers
        if c == '\'' || c == '"' || c == '`' {
            let (_, next) = lex_quoted(b, i, b[i]);
            i = next;
            let kind = if c == '\'' {
                Kind::Str
            } else {
                Kind::QuotedIdent
            };
            push(&mut out, kind, sql, start, i);
            continue;
        }
        if c == '[' {
            i += 1;
            while i < n {
                if b[i] == b']' {
                    if i + 1 < n && b[i + 1] == b']' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            push(&mut out, Kind::QuotedIdent, sql, start, i);
            continue;
        }
        // numbers
        if c.is_ascii_digit() || (c == '.' && i + 1 < n && (b[i + 1] as char).is_ascii_digit()) {
            while i < n && (b[i] as char).is_ascii_digit() {
                i += 1;
            }
            if i < n && b[i] == b'.' {
                i += 1;
                while i < n && (b[i] as char).is_ascii_digit() {
                    i += 1;
                }
            }
            if i < n && (b[i] == b'e' || b[i] == b'E') {
                i += 1;
                if i < n && (b[i] == b'+' || b[i] == b'-') {
                    i += 1;
                }
                while i < n && (b[i] as char).is_ascii_digit() {
                    i += 1;
                }
            }
            if i + 1 < n && (b[i] == b'x' || b[i] == b'X') && (b[i + 1] as char).is_ascii_hexdigit()
            {
                i += 1;
                while i < n && (b[i] as char).is_ascii_hexdigit() {
                    i += 1;
                }
            }
            push(&mut out, Kind::Number, sql, start, i);
            continue;
        }
        // identifiers / keywords
        if c.is_ascii_alphabetic() || c == '_' || c == '@' || c == '$' {
            i += 1;
            while i < n {
                let ch = b[i] as char;
                if ch.is_ascii_alphanumeric() || ch == '_' || ch == '@' || ch == '$' || ch == '#' {
                    i += 1;
                } else {
                    break;
                }
            }
            let word = &sql[start..i];
            let kind = if KEYWORDS.iter().any(|k| word.eq_ignore_ascii_case(k)) {
                Kind::Keyword
            } else {
                Kind::Ident
            };
            push(&mut out, kind, sql, start, i);
            continue;
        }
        // operators / punctuation
        // NOTE: never slice by bytes here — `sql[i..i+2]` panics when i lands
        // inside a multi-byte character (a hostile target can reflect one).
        let two = sql.get(i..i + 2).unwrap_or("");
        if matches!(
            two,
            "<>" | "!=" | "<=" | ">=" | "||" | "::" | "->" | ":=" | "&&"
        ) {
            i += 2;
            push(&mut out, Kind::Operator, sql, start, i);
            continue;
        }
        if matches!(
            c,
            '=' | '<' | '>' | '+' | '-' | '*' | '/' | '%' | '&' | '|' | '^' | '~' | '!'
        ) {
            i += 1;
            push(&mut out, Kind::Operator, sql, start, i);
            continue;
        }
        if matches!(c, '(' | ')' | ',' | ';' | '.') {
            i += 1;
            push(&mut out, Kind::Punct, sql, start, i);
            continue;
        }
        if c == '?' || c == ':' || c == '%' {
            i += 1;
            while i < n && ((b[i] as char).is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            push(&mut out, Kind::Param, sql, start, i);
            continue;
        }
        // anything else (including non-ASCII): consume the whole character so
        // the next slice always starts on a char boundary.
        let step = sql[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        i += step;
        push(&mut out, Kind::Operator, sql, start, i);
    }
    out.push(Token {
        kind: Kind::Eof,
        text: String::new(),
        start: n,
        end: n,
    });
    out
}

fn push(out: &mut Vec<Token>, kind: Kind, sql: &str, start: usize, end: usize) {
    out.push(Token {
        kind,
        text: sql[start..end].to_string(),
        start,
        end,
    });
}

/// Scan a quoted run starting at `at` (which must be the quote byte).
/// Returns (text, index after the closing quote) with doubling handled.
fn lex_quoted(b: &[u8], at: usize, quote: u8) -> (String, usize) {
    let n = b.len();
    let mut i = at + 1;
    while i < n {
        if b[i] == quote {
            if i + 1 < n && b[i + 1] == quote {
                i += 2;
                continue;
            }
            return (String::new(), i + 1);
        }
        if b[i] == b'\\' && quote == b'\'' && i + 1 < n {
            // MySQL/PostgreSQL-escape backslash
            i += 2;
            continue;
        }
        i += 1;
    }
    (String::new(), n)
}

/// `$tag$` detection: returns the index just past the opening tag.
fn dollar_tag(sql: &str, at: usize) -> Option<usize> {
    let b = sql.as_bytes();
    let mut i = at + 1;
    while i < b.len() {
        let c = b[i] as char;
        if c == '$' {
            return Some(i + 1);
        }
        if !(c.is_ascii_alphanumeric() || c == '_') {
            return None;
        }
        i += 1;
    }
    None
}

/// True when every non-trivial token is whitespace/comment/literal — i.e. the
/// SQL has no statement structure (used to reject garbage before parsing).
pub fn looks_like_sql(sql: &str) -> bool {
    if sql.trim().is_empty() {
        return false;
    }
    lex(sql).iter().any(|t| t.kind == Kind::Keyword)
}

/// Strip comments and normalise whitespace — the form used for comparison.
pub fn normalize(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut last_ws = false;
    for t in lex(sql) {
        match t.kind {
            Kind::Whitespace => {
                if !last_ws && !out.is_empty() {
                    out.push(' ');
                    last_ws = true;
                }
            }
            Kind::Comment => {}
            Kind::Eof => {}
            Kind::Keyword => {
                out.push_str(&t.upper());
                last_ws = false;
            }
            _ => {
                out.push_str(&t.text);
                last_ws = false;
            }
        }
    }
    out.trim().to_string()
}
