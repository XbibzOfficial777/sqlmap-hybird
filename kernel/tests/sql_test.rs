//! SQL front-end tests: lexing edge cases, parser grammar, rewriter safety,
//! payload generation and DBMS fingerprinting.

use xqlmap_kernel::sql::{lexer, parser, payloads, rewriter};

// ---------------------------------------------------------------- lexer

#[test]
fn lexer_never_splits_inside_literals() {
    let sql = "SELECT 'a -- b', \"c /* d */\", `weird name` FROM t WHERE x='it''s'";
    let toks = lexer::lex(sql);
    let strings: Vec<&str> = toks
        .iter()
        .filter(|t| t.kind == lexer::Kind::Str)
        .map(|t| t.text.as_str())
        .collect();
    assert_eq!(strings, vec!["'a -- b'", "'it''s'"]);
    let idents: Vec<&str> = toks
        .iter()
        .filter(|t| t.kind == lexer::Kind::QuotedIdent)
        .map(|t| t.text.as_str())
        .collect();
    assert_eq!(idents, vec!["\"c /* d */\"", "`weird name`"]);
}

#[test]
fn lexer_handles_comments() {
    let sql = "1 UNION/**/SELECT 1 -- trailing\n# hash\n/* block */ 2";
    let toks = lexer::lex(sql);
    let comments: Vec<&str> = toks
        .iter()
        .filter(|t| t.kind == lexer::Kind::Comment)
        .map(|t| t.text.as_str())
        .collect();
    assert_eq!(comments.len(), 4, "got {:?}", comments);
    // The comment must not swallow the rest of the payload.
    assert_eq!(
        toks.iter()
            .filter(|t| t.kind == lexer::Kind::Number)
            .count(),
        3
    );
}

#[test]
fn lexer_handles_postgres_dollar_quoting() {
    let sql = "SELECT $tag$ hello 'world' $tag$";
    let toks = lexer::lex(sql);
    let s: Vec<&str> = toks
        .iter()
        .filter(|t| t.kind == lexer::Kind::Str)
        .map(|t| t.text.as_str())
        .collect();
    assert_eq!(s, vec!["$tag$ hello 'world' $tag$"]);
}

#[test]
fn lexer_handles_escape_strings_and_brackets() {
    let toks = lexer::lex("SELECT E'a\\'b', [col with ]] bracket] FROM t");
    assert!(toks
        .iter()
        .any(|t| t.kind == lexer::Kind::Str && t.text.starts_with("E'")));
    assert!(toks
        .iter()
        .any(|t| t.kind == lexer::Kind::QuotedIdent && t.text.starts_with('[')));
}

#[test]
fn normalize_strips_comments_and_case() {
    let n = lexer::normalize("select/*x*/ 1  from t -- hi\n where a=1");
    assert_eq!(n, "SELECT 1 FROM t WHERE a=1");
}

#[test]
fn normalize_keeps_literal_contents() {
    let n = lexer::normalize("SELECT 'select from where' -- not a keyword\n");
    assert!(
        n.contains("'select from where'"),
        "literal was lowercased: {}",
        n
    );
}

// ---------------------------------------------------------------- parser

#[test]
fn parser_reads_select_structure() {
    let st = parser::parse(
        "SELECT id, username FROM users WHERE id=1 AND (role='admin' OR role='root') ORDER BY id DESC LIMIT 10",
    )
    .unwrap();
    let sel = match st {
        parser::Statement::Select(s) => s,
        other => panic!("expected select, got {:?}", other),
    };
    assert_eq!(sel.arity(), 2);
    assert_eq!(sel.tables(), vec!["users"]);
    assert!(sel.where_.is_some());
    assert_eq!(sel.order_by.len(), 1);
    assert!(sel.order_by[0].desc);
    assert_eq!(sel.limit.as_deref(), Some("10"));
    let mut cols = Vec::new();
    sel.where_.as_ref().unwrap().columns(&mut cols);
    assert!(cols.contains(&"id".to_string()));
    assert!(cols.contains(&"role".to_string()));
}

#[test]
fn parser_counts_union_arity() {
    let st = parser::parse("SELECT a,b,c FROM t UNION ALL SELECT d,e,f FROM u").unwrap();
    let sel = match st {
        parser::Statement::Select(s) => s,
        _ => panic!(),
    };
    assert_eq!(sel.arity(), 3);
    assert!(sel.union.is_some());
    assert!(sel.union_all);
}

#[test]
fn parser_handles_functions_and_between() {
    let st = parser::parse("SELECT count(*) FROM t WHERE id BETWEEN 1 AND 10 AND len(name) > 3")
        .unwrap();
    let sel = match st {
        parser::Statement::Select(s) => s,
        _ => panic!(),
    };
    let w = sel.where_.as_ref().unwrap();
    assert!(w.depth() >= 2);
}

#[test]
fn parser_handles_in_list_and_is_null() {
    let st = parser::parse("SELECT * FROM t WHERE id IN (1,2,3) AND x IS NOT NULL AND y LIKE 'a%'")
        .unwrap();
    let sel = match st {
        parser::Statement::Select(s) => s,
        _ => panic!(),
    };
    assert_eq!(sel.arity(), 1);
}

#[test]
fn parser_rejects_garbage_without_panicking() {
    for bad in ["", "   ", "!!!", "SELECT", "SELECT FROM"] {
        let _ = parser::parse(bad); // must not panic
    }
    assert!(parser::parse("SELECT").is_err());
}

#[test]
fn parser_accepts_non_select_statements() {
    let st = parser::parse("INSERT INTO t VALUES (1)").unwrap();
    match st {
        parser::Statement::Other { head, .. } => assert_eq!(head, "INSERT"),
        _ => panic!("expected Other"),
    }
}

#[test]
fn parser_handles_injection_shaped_sql() {
    // This is the shape the engine actually feeds it.
    // Garbage prefix: the parser must refuse (so callers fall back to the
    // token path) rather than panic or silently mis-parse.
    let r = parser::parse("id=1' UNION SELECT NULL,NULL,version()-- -");
    assert!(r.is_err(), "expected a clean rejection, got {:?}", r);
    // The SELECT part on its own parses fine — that is what the engine uses.
    let ok = parser::parse("SELECT NULL,NULL,version()").unwrap();
    match ok {
        parser::Statement::Select(s) => assert_eq!(s.arity(), 3),
        _ => panic!(),
    }
}

// ---------------------------------------------------------------- rewriter

#[test]
fn rewriter_does_not_touch_literal_contents() {
    let r = rewriter::rewrite(
        "SELECT 'a b c' FROM t WHERE name='x y'",
        &rewriter::RewriteOpts {
            comment_spaces: true,
            ..Default::default()
        },
    );
    assert!(r.sql.contains("'a b c'"), "literal corrupted: {}", r.sql);
    assert!(r.sql.contains("'x y'"), "literal corrupted: {}", r.sql);
    // but the space between real tokens IS rewritten (and no space inside the
    // literals was touched — that is the property under test)
    assert!(r.sql.starts_with("SELECT"), "{}", r.sql);
    assert!(
        !r.sql.contains("SELECT 'a b c'"),
        "token spaces not rewritten: {}",
        r.sql
    );
    assert!(
        r.sql.matches("/*").count() >= 3,
        "expected inline comments: {}",
        r.sql
    );
}

#[test]
fn rewriter_recases_only_keywords() {
    let r = rewriter::rewrite(
        "select id from users where name='Select'",
        &rewriter::RewriteOpts {
            keyword_case: "upper".into(),
            ..Default::default()
        },
    );
    assert!(r.sql.starts_with("SELECT"), "{}", r.sql);
    assert!(r.sql.contains("'Select'"), "literal recased: {}", r.sql);
}

#[test]
fn rewriter_versioned_comments() {
    let r = rewriter::rewrite(
        "SELECT 1 FROM t",
        &rewriter::RewriteOpts {
            versioned_comments: true,
            version_number: "50000".into(),
            ..Default::default()
        },
    );
    assert!(r.sql.contains("/*!50000SELECT*/"), "{}", r.sql);
    assert!(r.sql.contains("/*!50000FROM*/"), "{}", r.sql);
    // the bare number must survive unwrapped
    assert!(r.sql.contains(" 1 "), "number mangled: {}", r.sql);
}

#[test]
fn rewriter_hex_strings_match_original_bytes() {
    let r = rewriter::rewrite(
        "SELECT 'AB' FROM t",
        &rewriter::RewriteOpts {
            hex_strings: true,
            ..Default::default()
        },
    );
    assert!(r.sql.contains("0x4142"), "{}", r.sql);
}

#[test]
fn rewriter_split_strings_is_equivalent_sql() {
    let r = rewriter::rewrite(
        "SELECT 'abcdefgh' FROM t",
        &rewriter::RewriteOpts {
            split_strings: true,
            ..Default::default()
        },
    );
    assert!(r.sql.contains("CONCAT('abcd','efgh')"), "{}", r.sql);
}

#[test]
fn rewriter_drops_existing_comments() {
    // By default comments survive a rewrite (chaining must compose)...
    let keep = rewriter::rewrite("1/**/UNION/**/SELECT", &rewriter::RewriteOpts::default());
    assert_eq!(keep.comments_removed, 0);
    assert!(keep.sql.contains("/**/"), "{}", keep.sql);
    // ...and are dropped only when explicitly requested.
    let r = rewriter::rewrite(
        "1/**/UNION/**/SELECT",
        &rewriter::RewriteOpts {
            strip_comments: true,
            ..Default::default()
        },
    );
    assert!(r.comments_removed >= 2);
    assert!(!r.sql.contains("/**/"), "{}", r.sql);
    // and the tokens stay separated
    assert!(r.sql.contains("1 UNION SELECT"), "tokens merged: {}", r.sql);
}

#[test]
fn rewriter_collapses_whitespace() {
    let r = rewriter::rewrite(
        "1   UNION\n\n\tSELECT  2",
        &rewriter::RewriteOpts {
            collapse_ws: true,
            ..Default::default()
        },
    );
    assert_eq!(r.sql, "1 UNION SELECT 2");
}

#[test]
fn versioned_helper_is_token_safe() {
    let out = rewriter::versioned("SELECT 'SLEEP(5)' FROM t", "50000");
    assert!(out.contains("/*!50000SELECT*/"));
    assert!(out.contains("'SLEEP(5)'"), "{}", out);
}

#[test]
fn safe_comment_matches_dialect() {
    assert_eq!(rewriter::safe_comment("mysql"), "#\n");
    assert_eq!(rewriter::safe_comment("postgresql"), "--\n");
    assert_eq!(rewriter::safe_comment("nonsense"), "/**/");
}

// ---------------------------------------------------------------- payloads

#[test]
fn payloads_cover_every_family_for_mysql() {
    let p = payloads::generate("mysql", 3, 5);
    let families: std::collections::BTreeSet<String> =
        p.iter().map(|x| format!("{:?}", x.family)).collect();
    for want in ["Boolean", "Error", "Union", "Time", "Stacked", "Inline"] {
        assert!(
            families.contains(want),
            "missing family {} in {:?}",
            want,
            families
        );
    }
    assert!(
        p.iter().all(|x| x.template.contains("{v}")),
        "every payload keeps the value slot"
    );
}

#[test]
fn payloads_are_risk_gated() {
    let low = payloads::generate("mssql", 1, 5);
    let high = payloads::generate("mssql", 3, 5);
    assert!(
        low.iter().all(|p| p.risk <= 2),
        "risk 1 must not include stacked queries"
    );
    assert!(high.iter().any(|p| p.family == payloads::Family::Stacked));
    assert!(high.len() > low.len());
}

#[test]
fn payloads_use_dialect_delay_functions() {
    let pg = payloads::generate("postgresql", 1, 4);
    assert!(pg.iter().any(|p| p.sql.contains("pg_sleep(4)")));
    let ms = payloads::generate("mssql", 1, 4);
    assert!(ms.iter().any(|p| p.sql.contains("WAITFOR DELAY '0:00:04'")));
    let ora = payloads::generate("oracle", 1, 4);
    assert!(ora
        .iter()
        .any(|p| p.sql.contains("dbms_pipe.receive_message")));
    let my = payloads::generate("mysql", 1, 4);
    assert!(my.iter().any(|p| p.sql.contains("SLEEP(4)")));
}

#[test]
fn metadata_queries_are_dialect_correct() {
    assert!(payloads::metadata_query("databases", "mysql", "", "")
        .contains("information_schema.schemata"));
    assert!(payloads::metadata_query("databases", "postgresql", "", "").contains("pg_database"));
    assert!(payloads::metadata_query("databases", "mssql", "", "").contains("sys.databases"));
    assert!(payloads::metadata_query("tables", "mysql", "shop", "").contains("table_schema='shop'"));
    assert!(
        payloads::metadata_query("columns", "sqlite", "", "users").contains("pragma_table_info")
    );
}

#[test]
fn fingerprint_identifies_common_banners() {
    let (dbms, ver) =
        payloads::fingerprint_dbms("You have an error ... MySQL server version 5.7.44-log")
            .unwrap();
    assert_eq!(dbms, "MySQL");
    assert!(ver.starts_with("5.7"), "version = {}", ver);
    let (dbms, _) = payloads::fingerprint_dbms("PostgreSQL 14.2 on x86_64-pc-linux-gnu").unwrap();
    assert_eq!(dbms, "PostgreSQL");
    assert!(payloads::fingerprint_dbms("nothing to see").is_none());
}

#[test]
fn union_alignment_builds_valid_lists() {
    let n = payloads::union_nulls(3, Some((2, "marker")));
    assert_eq!(n, "NULL,NULL,'marker'");
    assert_eq!(
        payloads::order_by_ladder(3),
        vec!["ORDER BY 1", "ORDER BY 2", "ORDER BY 3"]
    );
}

// ---------------------------------------------------------------- dialects

#[test]
fn every_declared_dialect_has_delay_and_metadata() {
    let mut missing = Vec::new();
    for d in payloads::SUPPORTED_DIALECTS {
        if *d == "postgres" {
            continue; // alias
        }
        let has_delay = payloads::generate(d, 2, 3)
            .iter()
            .any(|p| p.family == payloads::Family::Time);
        let has_dbs = !payloads::metadata_query("databases", d, "", "").is_empty();
        let has_tables = !payloads::metadata_query("tables", d, "x", "").is_empty();
        let has_cols = !payloads::metadata_query("columns", d, "x", "t").is_empty();
        let has_version = !payloads::metadata_query("version", d, "", "").is_empty();
        if !(has_delay && has_dbs && has_tables && has_cols && has_version) {
            missing.push(format!(
                "{}: delay={} dbs={} tables={} cols={} version={}",
                d, has_delay, has_dbs, has_tables, has_cols, has_version
            ));
        }
    }
    assert!(
        missing.is_empty(),
        "incomplete dialects:\n{}",
        missing.join("\n")
    );
    assert!(
        payloads::SUPPORTED_DIALECTS.len() >= 20,
        "expected a broad dialect set"
    );

    // Partial dialects must still be probeable (delay payloads), and must be
    // *declared* partial rather than silently pretending to support everything.
    for d in payloads::PARTIAL_DIALECTS {
        assert!(
            payloads::generate(d, 2, 3)
                .iter()
                .any(|p| p.family == payloads::Family::Time),
            "partial dialect {} has no delay payload",
            d
        );
        assert!(payloads::dialect_supported(d), "{} should be probed", d);
        assert!(
            !payloads::dialect_complete(d),
            "{} is not fully enumerable",
            d
        );
        assert!(
            payloads::metadata_query("tables", d, "x", "").is_empty(),
            "{} must not claim table enumeration",
            d
        );
    }
}

#[test]
fn dialect_normalisation_is_forgiving() {
    let cases = [
        ("MySQL", "mysql"),
        ("mariadb", "mariadb"),
        ("Postgres", "postgresql"),
        ("PostgreSQL", "postgresql"),
        ("Microsoft SQL Server", "mssql"),
        ("SQLServer", "mssql"),
        ("Oracle DB", "oracle"),
        ("SQLite3", "sqlite"),
        ("IBM DB2", "db2"),
        ("CockroachDB", "cockroachdb"),
    ];
    for (input, want) in cases {
        assert_eq!(payloads::normalize_dialect(input), want, "input={}", input);
    }
    assert!(!payloads::dialect_supported("some-unknown-db"));
    assert!(payloads::dialect_supported("Microsoft SQL Server"));
}

#[test]
fn delay_payloads_do_not_leak_across_dialects() {
    // Each dialect must use its own delay primitive; a MySQL SLEEP() inside a
    // DB2 payload would be a silent no-op and cause a false negative.
    let forbidden = [
        ("db2", "SLEEP("),
        ("firebird", "SLEEP("),
        ("oracle", "SLEEP("),
        ("mssql", "SLEEP("),
        ("informix", "SLEEP("),
        ("derby", "SLEEP("),
    ];
    for (d, bad) in forbidden {
        for p in payloads::generate(d, 1, 3) {
            assert!(
                !p.sql
                    .to_ascii_uppercase()
                    .contains(&bad.to_ascii_uppercase()),
                "{} payload contains {}: {}",
                d,
                bad,
                p.sql
            );
        }
    }
}

#[test]
fn unsupported_dialect_is_flagged_not_silent() {
    assert!(!payloads::dialect_supported("acme-db"));
    // and still produces *something* (MySQL fallback) rather than emptiness
    assert!(!payloads::generate("acme-db", 1, 3).is_empty());
}

#[test]
fn shell_expr_wraps_query_per_dialect() {
    let e = payloads::shell_expr("mysql", "SELECT 'abc'");
    assert_eq!(e, "(SELECT 'abc')");
    // unknown dialects fall back to a plain wrap instead of failing
    assert_eq!(payloads::shell_expr("nope", "SELECT 1"), "(SELECT 1)");
    // an apostrophe inside the query must survive verbatim
    let q = "SELECT 'it''s'";
    assert_eq!(payloads::shell_expr("postgresql", q), format!("({})", q));
}

#[test]
fn quote_literal_escapes_single_quotes() {
    assert_eq!(payloads::quote_literal("it's"), "'it''s'");
    assert_eq!(payloads::quote_literal("abc"), "'abc'");
}
