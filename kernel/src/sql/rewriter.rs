//! Structural SQL rewriter — the part that replaces string `.replace()` tamper
//! scripts with token-aware rewriting.
//!
//! Why it matters: `payload.replace(" ", "/**/")` will also rewrite *inside* a
//! string literal (`'a b'` → `'a/**/b'`), which silently corrupts payloads and
//! breaks any WAF the user was trying to bypass. Here literals are tokens and
//! are never touched unless an option explicitly targets them.

use super::lexer::{lex, Kind, Token};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RewriteOpts {
    /// "upper" | "lower" | "random" | "alternate" | "" (keep)
    pub keyword_case: String,
    /// Replace whitespace between tokens with an inline comment.
    pub comment_spaces: bool,
    /// Which comment to use: "block" (/**/) | "hash" (#\n) | "dash" (-- \n)
    pub comment_style: String,
    /// Wrap keywords in MySQL executable comments: /*!50000SELECT*/
    pub versioned_comments: bool,
    pub version_number: String,
    /// Split string literals into CONCAT('a','b') pieces (MySQL/MSSQL style).
    pub split_strings: bool,
    /// Emit string literals as hex (0x4142) — MySQL / PostgreSQL.
    pub hex_strings: bool,
    pub dbms: String,
    /// Collapse all whitespace to a single space (normalisation).
    pub collapse_ws: bool,
    /// Drop existing comments. Off by default: a rewrite must not silently
    /// destroy work an earlier pass in the chain did (chaining has to compose).
    pub strip_comments: bool,
}

impl Default for RewriteOpts {
    fn default() -> Self {
        RewriteOpts {
            keyword_case: String::new(),
            comment_spaces: false,
            comment_style: "block".into(),
            versioned_comments: false,
            version_number: String::new(),
            split_strings: false,
            hex_strings: false,
            dbms: String::new(),
            collapse_ws: false,
            strip_comments: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewriteResult {
    pub sql: String,
    pub tokens: usize,
    pub keywords_rewritten: usize,
    pub literals_untouched: usize,
    pub comments_removed: usize,
}

fn style_comment(style: &str, idx: usize) -> String {
    match style {
        "hash" => "#\n".into(),
        "dash" => "-- \n".into(),
        "" => " ".into(),
        _ => {
            // Vary block comments so a signature match cannot lock onto one
            // form. NOTE: never emit `/*!*/` or any `/*!` prefix here — in
            // MySQL that is an *executable* comment and would change semantics.
            match idx % 3 {
                0 => "/**/".into(),
                1 => "/*x*/".into(),
                _ => "/**_**/".into(),
            }
        }
    }
}

fn recase(word: &str, mode: &str, idx: usize) -> String {
    match mode {
        "upper" => word.to_ascii_uppercase(),
        "lower" => word.to_ascii_lowercase(),
        "random" => word
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if (i + word.len() * idx) & 1 == 0 {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect(),
        "alternate" => {
            if (idx & 1) == 0 {
                word.to_ascii_uppercase()
            } else {
                word.to_ascii_lowercase()
            }
        }
        _ => word.to_string(),
    }
}

fn hex_of_literal(text: &str) -> Option<String> {
    // only for plain 'single quoted' literals
    if !(text.starts_with('\'') && text.ends_with('\'') && text.len() >= 2) {
        return None;
    }
    let inner = &text[1..text.len() - 1];
    if inner.contains('\\') {
        return None;
    }
    let unescaped = inner.replace("''", "'");
    let mut s = String::with_capacity(unescaped.len() * 2 + 2);
    s.push_str("0x");
    for b in unescaped.bytes() {
        s.push_str(&format!("{:02X}", b));
    }
    Some(s)
}

fn split_literal(text: &str) -> Option<String> {
    if !(text.starts_with('\'') && text.ends_with('\'') && text.len() >= 4) {
        return None;
    }
    let inner = &text[1..text.len() - 1];
    let chars: Vec<char> = inner.chars().collect();
    if chars.len() < 4 {
        return None;
    }
    let mid = chars.len() / 2;
    let left: String = chars[..mid].iter().collect();
    let right: String = chars[mid..].iter().collect();
    Some(format!(
        "CONCAT('{}','{}')",
        left.replace('\'', "''"),
        right.replace('\'', "''")
    ))
}

/// Rewrite SQL according to `opts`. Never panics; unsupported input is returned
/// with the parts it could handle applied.
pub fn rewrite(sql: &str, opts: &RewriteOpts) -> RewriteResult {
    let toks: Vec<Token> = lex(sql);
    let mut out = String::with_capacity(sql.len() + 32);
    let mut kw_count = 0usize;
    let mut lit_count = 0usize;
    let mut cmt_removed = 0usize;
    let mut kw_idx = 0usize;
    let mut pending_ws = false;
    let mut need_sep = false; // a comment was dropped between two tokens

    for t in &toks {
        if t.kind == Kind::Eof {
            break;
        }
        if t.kind == Kind::Whitespace {
            pending_ws = true;
            if !opts.collapse_ws && !opts.comment_spaces {
                out.push_str(&t.text);
                pending_ws = false;
            }
            continue;
        }
        if t.kind == Kind::Comment {
            if !opts.strip_comments {
                // Keep it verbatim — but flush the separator first. Without
                // this, `- --1` becomes `---1`, which the *next* pass lexes as
                // a line comment and silently swallows the rest of the payload.
                if pending_ws {
                    pending_ws = false;
                    let sep = if opts.comment_spaces {
                        style_comment(&opts.comment_style, kw_idx)
                    } else {
                        " ".to_string()
                    };
                    out.push_str(&sep);
                }
                out.push_str(&t.text);
                need_sep = false;
                continue;
            }
            cmt_removed += 1;
            // A dropped comment still separated two tokens: remember that so
            // `SELECT/**/1` does not collapse into `SELECT1`.
            need_sep = true;
            continue;
        }
        if pending_ws || need_sep {
            need_sep = false;
            pending_ws = false;
            let c = if opts.comment_spaces {
                style_comment(&opts.comment_style, kw_idx)
            } else {
                " ".to_string()
            };
            out.push_str(&c);
        }
        match t.kind {
            Kind::Keyword => {
                let w = recase(&t.text, &opts.keyword_case, kw_idx);
                if opts.versioned_comments {
                    let v = if opts.version_number.is_empty() {
                        "50000"
                    } else {
                        &opts.version_number
                    };
                    out.push_str(&format!("/*!{}{}*/", v, w));
                } else {
                    out.push_str(&w);
                }
                kw_count += 1;
                kw_idx += 1;
            }
            Kind::Str => {
                lit_count += 1;
                let uses_dq = t.text.starts_with('"');
                if !uses_dq && opts.hex_strings {
                    if let Some(h) = hex_of_literal(&t.text) {
                        out.push_str(&h);
                        continue;
                    }
                }
                if !uses_dq && opts.split_strings {
                    if let Some(s) = split_literal(&t.text) {
                        out.push_str(&s);
                        continue;
                    }
                }
                out.push_str(&t.text);
            }
            _ => out.push_str(&t.text),
        }
    }
    RewriteResult {
        sql: out.trim().to_string(),
        tokens: toks.len().saturating_sub(1),
        keywords_rewritten: kw_count,
        literals_untouched: lit_count,
        comments_removed: cmt_removed,
    }
}

/// Wrap every keyword in executable comments without touching literals.
pub fn versioned(sql: &str, version: &str) -> String {
    rewrite(
        sql,
        &RewriteOpts {
            versioned_comments: true,
            version_number: version.to_string(),
            ..Default::default()
        },
    )
    .sql
}

/// Pick a comment style that cannot be mistaken for the payload's own syntax.
pub fn safe_comment(dbms: &str) -> &'static str {
    match dbms.to_ascii_lowercase().as_str() {
        "mysql" | "mariadb" => "#\n",
        "mssql" => "-- \n",
        "postgresql" | "postgres" => "--\n",
        "oracle" => "--\n",
        _ => "/**/",
    }
}
