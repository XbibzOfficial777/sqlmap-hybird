//! Tests for the command-execution planner.
//!
//! The planner is the highest-risk code in the engine, so the invariants are
//! asserted rather than assumed: nothing is produced without authorization,
//! every created artefact has an undo, and no dialect gets a primitive it does
//! not actually have.

use xqlmap_kernel::os;

#[test]
fn unauthorized_plan_contains_no_executable_sql() {
    for dbms in ["mysql", "postgresql", "mssql", "oracle"] {
        let p = os::plan(dbms, false);
        assert!(
            p.steps.is_empty(),
            "{} leaked steps without authorization",
            dbms
        );
        assert!(
            p.unsupported
                .as_deref()
                .unwrap_or("")
                .contains("not authorized"),
            "{} must say why it refused",
            dbms
        );
        assert!(p.cleanup().is_empty());
        assert!(p.exec_template.is_none());
    }
}

#[test]
fn every_created_artefact_has_an_undo() {
    for dbms in ["mysql", "mariadb", "postgresql", "mssql", "oracle"] {
        let p = os::plan(dbms, true);
        assert!(!p.steps.is_empty(), "{} produced an empty plan", dbms);
        for step in &p.steps {
            let upper = step.sql.to_uppercase();
            let creates = upper.starts_with("CREATE")
                || upper.contains(" INTO DUMPFILE")
                || upper.contains(" INTO OUTFILE")
                || upper.contains("SP_CONFIGURE");
            if creates && !step.probe {
                assert!(
                    step.undo.is_some(),
                    "{}: step '{}' creates state but has no undo: {}",
                    dbms,
                    step.intent,
                    step.sql
                );
            }
        }
    }
}

#[test]
fn cleanup_runs_in_reverse_order() {
    let p = os::plan("mysql", true);
    let undo = p.cleanup();
    assert!(
        undo.len() >= 3,
        "expected several undo steps, got {:?}",
        undo
    );
    // the DROP FUNCTION for sys_eval must come before the one for sys_exec
    let eval_at = undo
        .iter()
        .position(|u| u.contains("sys_eval"))
        .expect("sys_eval drop");
    let exec_at = undo
        .iter()
        .position(|u| u.contains("sys_exec"))
        .expect("sys_exec drop");
    assert!(eval_at < exec_at, "undo must unwind in reverse: {:?}", undo);
}

#[test]
fn dialects_without_primitives_are_reported_not_faked() {
    for dbms in ["sqlite", "access", "clickhouse", "cassandra"] {
        let p = os::plan(dbms, true);
        assert!(p.steps.is_empty(), "{} must not produce steps", dbms);
        assert!(p.unsupported.is_some(), "{} must explain itself", dbms);
    }
    let (_, why) = os::capability("sqlite");
    assert!(why.is_some());
    let (chan, why) = os::capability("MySQL");
    assert!(why.is_none());
    assert_eq!(chan, os::Channel::Dbms);
}

#[test]
fn mysql_plan_uses_sys_eval_and_documents_limits() {
    let p = os::plan("mysql", true);
    let all: Vec<&str> = p.steps.iter().map(|s| s.sql.as_str()).collect();
    assert!(all.iter().any(|s| s.contains("CREATE FUNCTION sys_eval")));
    assert!(all.iter().any(|s| s.contains("@@plugin_dir")));
    assert_eq!(p.exec_template.as_deref(), Some("SELECT sys_eval('{cmd}')"));
    assert!(p.caveats.iter().any(|c| c.contains("truncates")));
}

#[test]
fn postgres_plan_uses_copy_from_program() {
    let p = os::plan("postgres", true);
    assert!(p
        .steps
        .iter()
        .any(|s| s.sql.contains("COPY xqlmap_out FROM PROGRAM")));
    assert!(p.cleanup().iter().any(|u| u.contains("DROP TABLE")));
}

#[test]
fn mssql_plan_reverts_the_config_change() {
    let p = os::plan("mssql", true);
    let undo = p.cleanup();
    assert!(
        undo.iter().any(|u| u.contains("'xp_cmdshell', 0")),
        "xp_cmdshell must be disabled again: {:?}",
        undo
    );
}

#[test]
fn render_is_readable_sql_with_undo_comments() {
    let p = os::plan("mysql", true);
    let text = p.render();
    assert!(text.contains("-- os plan for mysql"));
    assert!(text.contains("-- 1."));
    assert!(text.contains("-- undo:"));
    // every statement in the render ends with a semicolon
    for line in text
        .lines()
        .filter(|l| !l.starts_with("--") && !l.is_empty())
    {
        assert!(
            line.trim_end().ends_with(';'),
            "missing terminator: {}",
            line
        );
    }
}

#[test]
fn web_plan_warns_about_the_leftover_file() {
    let p = os::web_plan("mysql", true, "/var/www/html/x.php");
    assert_eq!(p.channel, os::Channel::Web);
    assert!(p
        .steps
        .iter()
        .any(|s| s.sql.contains("INTO OUTFILE") && s.sql.contains("0x3c3f706870")));
    assert!(p.caveats.iter().any(|c| c.contains("delete")));
    assert_eq!(
        p.exec_template.as_deref(),
        Some("GET /var/www/html/x.php?c={cmd}")
    );
}

#[test]
fn web_plan_is_also_gated() {
    let p = os::web_plan("mysql", false, "/tmp/x.php");
    assert!(p.steps.is_empty());
    assert!(p.unsupported.is_some());
}
