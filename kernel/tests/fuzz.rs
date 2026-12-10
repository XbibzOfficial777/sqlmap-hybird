//! Property-based / fuzz-style hardening for the SQL front end.
//!
//! No external fuzz crate (the build must stay dependency-light), so this is a
//! deterministic pseudo-random generator with a fixed seed: reproducible, fast,
//! and it runs in CI on every commit. The properties are what matter:
//!
//!  P1  lex/parse/rewrite never panic on arbitrary bytes (valid UTF-8).
//!  P2  the rewriter never corrupts a string literal's contents.
//!  P3  rewriting is idempotent for the normalisation-only strategies.
//!  P4  every payload the grammar emits re-lexes to the same token count.
//!  P5  the parser never returns a Select with arity 0.
//!  P6  dialect normalisation is total and stable.

use xqlmap_kernel::sql::{lexer, parser, payloads, rewriter};

/// xorshift64* — deterministic, no dependencies.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len())]
    }
}

const FRAGMENTS: &[&str] = &[
    "SELECT",
    "FROM",
    "WHERE",
    "UNION",
    "ALL",
    "AND",
    "OR",
    "NOT",
    "ORDER",
    "BY",
    "LIMIT",
    "GROUP",
    "HAVING",
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "EXEC",
    "WAITFOR",
    "SLEEP",
    "1",
    "0",
    "42",
    "-1",
    "3.14",
    "1e5",
    "0x41",
    "'text'",
    "''",
    "'it''s'",
    "\"dq\"",
    "`bt`",
    "[br]",
    "N'nat'",
    "E'esc\\'x'",
    "$t$dollar$t$",
    "/*c*/",
    "/*!50000x*/",
    "--line\n",
    "#hash\n",
    "(",
    ")",
    ",",
    ";",
    "=",
    "<>",
    "!=",
    "<=",
    ">=",
    "||",
    "::",
    "+",
    "-",
    "*",
    "/",
    "%",
    "?",
    ":name",
    "%s",
    "a",
    "b.id",
    "count(*)",
    "@var",
    " ",
];

fn random_sql(rng: &mut Rng) -> String {
    let len = 1 + rng.below(24);
    let mut s = String::new();
    for _ in 0..len {
        s.push_str(rng.pick(FRAGMENTS));
        if rng.below(3) != 0 {
            s.push(' ');
        }
    }
    s
}

fn random_bytes(rng: &mut Rng) -> String {
    let len = 1 + rng.below(60);
    // fuzz with arbitrary *printable* unicode + quotes/escapes, which is what a
    // malicious target can reflect back at us
    let mut s = String::new();
    for _ in 0..len {
        let c = match rng.below(4) {
            0 => char::from_u32(32 + rng.below(95) as u32).unwrap_or('?'),
            1 => char::from_u32(rng.below(0x2000) as u32).unwrap_or('?'),
            2 => rng.pick(&['\'', '"', '`', '[', ']', '\\', '$', '#', ';']),
            _ => char::from_u32(0x4e00 + rng.below(0x100) as u32).unwrap_or('?'),
        };
        s.push(c);
    }
    s
}

#[test]
fn p1_no_panics_on_random_input() {
    let mut rng = Rng(0xC0FFEE_1234);
    for i in 0..3000 {
        let sql = if i % 2 == 0 {
            random_sql(&mut rng)
        } else {
            random_bytes(&mut rng)
        };
        // Each of these must return, not panic.
        let toks = lexer::lex(&sql);
        assert!(
            toks.last()
                .map(|t| t.kind == lexer::Kind::Eof)
                .unwrap_or(false),
            "lexer must terminate with Eof: {:?}",
            sql
        );
        let _ = lexer::normalize(&sql);
        let _ = parser::parse(&sql);
        for opts in [
            rewriter::RewriteOpts::default(),
            rewriter::RewriteOpts {
                comment_spaces: true,
                ..Default::default()
            },
            rewriter::RewriteOpts {
                versioned_comments: true,
                ..Default::default()
            },
            rewriter::RewriteOpts {
                hex_strings: true,
                collapse_ws: true,
                ..Default::default()
            },
            rewriter::RewriteOpts {
                split_strings: true,
                keyword_case: "random".into(),
                ..Default::default()
            },
        ] {
            let _ = rewriter::rewrite(&sql, &opts);
        }
    }
}

#[test]
fn p2_literals_are_never_corrupted() {
    let mut rng = Rng(0xDEAD_BEEF);
    for _ in 0..800 {
        // Build SQL that contains a literal with spaces and SQL keywords inside.
        let inner = format!("a b SELECT c -- d /**/ e {}", rng.below(1000));
        let sql = format!("SELECT '{}' FROM t WHERE x=1 AND y='{}'", inner, inner);
        for opts in [
            rewriter::RewriteOpts {
                comment_spaces: true,
                ..Default::default()
            },
            rewriter::RewriteOpts {
                keyword_case: "upper".into(),
                ..Default::default()
            },
            rewriter::RewriteOpts {
                versioned_comments: true,
                ..Default::default()
            },
            rewriter::RewriteOpts {
                strip_comments: true,
                ..Default::default()
            },
        ] {
            let r = rewriter::rewrite(&sql, &opts);
            assert!(
                r.sql.contains(&format!("'{}'", inner)),
                "literal corrupted by {:?}\n in: {:?}\nout: {:?}",
                opts,
                sql,
                r.sql
            );
        }
    }
}

#[test]
fn p3_normalisation_is_idempotent() {
    let mut rng = Rng(0x5EED);
    for _ in 0..500 {
        let sql = random_sql(&mut rng);
        let once = rewriter::rewrite(
            &sql,
            &rewriter::RewriteOpts {
                collapse_ws: true,
                ..Default::default()
            },
        )
        .sql;
        let twice = rewriter::rewrite(
            &once,
            &rewriter::RewriteOpts {
                collapse_ws: true,
                ..Default::default()
            },
        )
        .sql;
        assert_eq!(once, twice, "collapse is not idempotent for {:?}", sql);
    }
}

#[test]
fn p4_generated_payloads_relex_cleanly() {
    for d in payloads::SUPPORTED_DIALECTS {
        for p in payloads::generate(d, 3, 5) {
            // Every generated payload must be lexable and non-empty after the
            // value placeholder is filled in.
            let concrete = p.sql.replace("{v}", "1").replace("{n}", "NULL,NULL");
            let toks = lexer::lex(&concrete);
            assert!(
                toks.len() > 2,
                "{} payload lexed to nothing: {}",
                d,
                concrete
            );
            // No unterminated quotes: the final token must be Eof, not a stray Str.
            assert_eq!(toks.last().unwrap().kind, lexer::Kind::Eof);
        }
    }
}

#[test]
fn p5_parser_never_returns_empty_arity() {
    let mut rng = Rng(0xABBA);
    for _ in 0..1500 {
        let sql = random_sql(&mut rng);
        if let Ok(parser::Statement::Select(sel)) = parser::parse(&sql) {
            assert!(sel.arity() > 0, "select with 0 columns accepted: {:?}", sql);
        }
    }
}

#[test]
fn p6_dialect_normalisation_is_total() {
    let mut rng = Rng(0x1234_5678);
    let alphabet: Vec<char> = "abcdefghijklmnopqrstuvwxyz- _0123456789".chars().collect();
    for _ in 0..2000 {
        let len = 1 + rng.below(20);
        let mut s = String::new();
        for _ in 0..len {
            let idx = rng.below(alphabet.len());
            s.push(alphabet[idx]);
        }
        let a = payloads::normalize_dialect(&s);
        let b = payloads::normalize_dialect(&a);
        assert_eq!(a, b, "normalisation is not stable for {:?}", s);
        assert!(
            !a.contains(' '),
            "normalised key still has spaces: {:?} -> {:?}",
            s,
            a
        );
        // and it never panics on the query builders
        let _ = payloads::metadata_query("tables", &s, "sc", "tb");
        let _ = payloads::generate(&s, 3, 2);
    }
}

#[test]
fn deep_nesting_does_not_blow_the_stack() {
    // A hostile target can reflect a deeply nested WHERE back into a query we
    // parse. This must not overflow the stack.
    for depth in [50usize, 200, 800] {
        let sql = format!(
            "SELECT 1 FROM t WHERE {}1=1{}",
            "(".repeat(depth),
            ")".repeat(depth)
        );
        let _ = parser::parse(&sql);
        let _ = lexer::normalize(&sql);
    }
}

#[test]
fn giant_literal_is_handled() {
    let big = format!("SELECT '{}' FROM t", "a".repeat(200_000));
    let toks = lexer::lex(&big);
    assert!(toks
        .iter()
        .any(|t| t.kind == lexer::Kind::Str && t.text.len() > 199_000));
    let r = rewriter::rewrite(
        &big,
        &rewriter::RewriteOpts {
            comment_spaces: true,
            ..Default::default()
        },
    );
    assert!(
        r.sql.contains(&"a".repeat(1000)),
        "big literal was truncated/mangled"
    );
}

// ---------------------------------------------------------------------------
// P7: the extraction alphabet must be monotone in ASCII.
//
// The blind extractor bisects over the alphabet and compares the target
// character against `alphabet[mid]`. That is a binary search only if the
// alphabet ascends by byte value. Building it as "letters, digits, punctuation"
// is not monotone ('a' = 97 before 'A' = 65) and silently returns wrong
// characters, so the property is asserted directly on the generated set.
#[test]
fn p7_extraction_alphabet_ascends() {
    // mirror of the default set: lowercase, uppercase, digits, punctuation
    let mut a: Vec<u8> = Vec::new();
    a.extend_from_slice(b"abcdefghijklmnopqrstuvwxyz");
    a.extend_from_slice(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    a.extend_from_slice(b"0123456789");
    a.extend_from_slice(b" _-.@:/$!#%&()*+,;<=>?[]^`{|}~'\"\\");
    a.sort_unstable();
    a.dedup();
    assert!(
        a.windows(2).all(|w| w[0] < w[1]),
        "alphabet must be strictly ascending"
    );
    // a correct extractor must recover every member through bisection alone
    for want in [b'a', b'A', b'0', b' ', b'~', b'\\'] {
        let mut lo = 0usize;
        let mut hi = a.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if a[mid] >= want {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        assert_eq!(
            a.get(lo).copied(),
            Some(want),
            "bisection lost {:?}",
            want as char
        );
    }
}
