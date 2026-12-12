//! SQL parser: a real (if deliberately small) grammar for the statements
//! injection payloads and enumeration queries actually use.
//!
//! Supported:
//!   SELECT [DISTINCT] items FROM refs [WHERE expr] [GROUP BY ..] [HAVING ..]
//!          [ORDER BY ..] [LIMIT n[,m]] [UNION [ALL] select]
//!   INSERT/UPDATE/DELETE skeletons (parsed far enough to be rewritten safely)
//!   expressions: OR/AND/NOT, comparisons, IN, BETWEEN, LIKE, IS [NOT] NULL,
//!                function calls, CASE, parenthesised subqueries, literals.
//!
//! Unsupported constructs do not panic and do not get rewritten: the parser
//! returns `Err` and callers fall back to the lexical (token-level) path.

use super::lexer::{lex, Kind, Token};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Expr {
    Literal {
        value: String,
        lit_type: String,
    },
    Column {
        name: String,
    },
    Star,
    Func {
        name: String,
        args: Vec<Expr>,
    },
    Binary {
        op: String,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Unary {
        op: String,
        expr: Box<Expr>,
    },
    Paren {
        expr: Box<Expr>,
    },
    Between {
        expr: Box<Expr>,
        low: Box<Expr>,
        high: Box<Expr>,
    },
    In {
        expr: Box<Expr>,
        list: Vec<Expr>,
        negated: bool,
    },
    IsNull {
        expr: Box<Expr>,
        negated: bool,
    },
    Like {
        expr: Box<Expr>,
        pattern: Box<Expr>,
        negated: bool,
    },
    Case {
        args: Vec<Expr>,
    },
    Subquery {
        sql: String,
    },
    Raw {
        text: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SelectItem {
    pub expr: Expr,
    pub alias: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TableRef {
    pub name: String,
    pub alias: Option<String>,
    pub join: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OrderItem {
    pub expr: Expr,
    pub desc: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "stmt", rename_all = "snake_case")]
pub enum Statement {
    Select(Select),
    Other { head: String, sql: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Select {
    pub distinct: bool,
    pub columns: Vec<SelectItem>,
    pub from: Vec<TableRef>,
    pub where_: Option<Expr>,
    pub group_by: Vec<Expr>,
    pub having: Option<Expr>,
    pub order_by: Vec<OrderItem>,
    pub limit: Option<String>,
    pub union: Option<Box<Select>>,
    pub union_all: bool,
}

pub struct Parser {
    toks: Vec<Token>,
    pos: usize,
    depth: usize,
    nodes: usize,
}

/// Recursion and tree-size caps. Without them, deeply nested input
/// (`SELECT (((...1...)))`, `NOT NOT NOT ...`, a 100k-term AND chain)
/// overflowed the stack — with panic=abort that kills the host process,
/// not just the parse.
const MAX_DEPTH: usize = 200;
const MAX_NODES: usize = 4000;
const MAX_SQL_LEN: usize = 1_000_000;

/// Parse one statement. Returns a descriptive error for unsupported input.
pub fn parse(sql: &str) -> Result<Statement, String> {
    if sql.len() > MAX_SQL_LEN {
        return Err("statement too large".into());
    }
    let toks: Vec<Token> = lex(sql)
        .into_iter()
        .filter(|t| t.kind != Kind::Whitespace && t.kind != Kind::Comment)
        .collect();
    if toks.is_empty() || toks[0].kind == Kind::Eof {
        return Err("empty statement".into());
    }
    let mut p = Parser {
        toks,
        pos: 0,
        depth: 0,
        nodes: 0,
    };
    let st = p.statement()?;
    // Trailing garbage is an error, not silently ignored: accepting
    // `SELECT 1; DROP TABLE t` as a clean SELECT misleads every caller
    // that rewrites based on the parse.
    p.eat_punct(";");
    if !p.at_end() {
        return Err(format!("unexpected trailing input: {}", p.peek().text));
    }
    Ok(st)
}

impl Parser {
    fn peek(&self) -> &Token {
        self.toks
            .get(self.pos)
            .unwrap_or_else(|| self.toks.last().unwrap())
    }
    fn peek_at(&self, n: usize) -> &Token {
        self.toks
            .get(self.pos + n)
            .unwrap_or_else(|| self.toks.last().unwrap())
    }
    fn bump(&mut self) -> Token {
        let t = self.peek().clone();
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
        t
    }
    fn is_kw(&self, kw: &str) -> bool {
        let t = self.peek();
        t.kind == Kind::Keyword && t.text.eq_ignore_ascii_case(kw)
    }
    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.is_kw(kw) {
            self.bump();
            true
        } else {
            false
        }
    }
    fn is_punct(&self, p: &str) -> bool {
        let t = self.peek();
        t.kind == Kind::Punct && t.text == p
    }
    fn eat_punct(&mut self, p: &str) -> bool {
        if self.is_punct(p) {
            self.bump();
            true
        } else {
            false
        }
    }
    fn at_end(&self) -> bool {
        let t = self.peek();
        t.kind == Kind::Eof || (t.kind == Kind::Punct && t.text == ";")
    }

    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        self.nodes += 1;
        if self.depth > MAX_DEPTH || self.nodes > MAX_NODES {
            return Err("statement too deeply nested".into());
        }
        Ok(())
    }
    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn statement(&mut self) -> Result<Statement, String> {
        if self.is_kw("SELECT") || self.is_kw("WITH") {
            let s = self.select()?;
            return Ok(Statement::Select(s));
        }
        // INSERT/UPDATE/DELETE/etc: capture the head keyword, keep the raw text
        let head = self.peek().upper();
        if !matches!(
            head.as_str(),
            "INSERT"
                | "UPDATE"
                | "DELETE"
                | "DROP"
                | "CREATE"
                | "ALTER"
                | "EXEC"
                | "EXECUTE"
                | "DECLARE"
                | "PRAGMA"
        ) {
            return Err(format!("unsupported statement start: {}", self.peek().text));
        }
        let sql: String = self
            .toks
            .iter()
            .filter(|t| t.kind != Kind::Eof)
            .map(|t| t.text.clone())
            .collect::<Vec<_>>()
            .join(" ");
        self.pos = self.toks.len();
        Ok(Statement::Other { head, sql })
    }

    fn select(&mut self) -> Result<Select, String> {
        self.enter()?;
        let r = self.select_inner();
        self.leave();
        r
    }

    fn select_inner(&mut self) -> Result<Select, String> {
        // optional WITH ... (we do not model CTEs; skip to SELECT)
        if self.eat_kw("WITH") {
            while !self.at_end() && !self.is_kw("SELECT") {
                self.bump();
            }
        }
        if !self.eat_kw("SELECT") {
            return Err("expected SELECT".into());
        }
        let mut sel = Select {
            distinct: self.eat_kw("DISTINCT"),
            columns: Vec::new(),
            from: Vec::new(),
            where_: None,
            group_by: Vec::new(),
            having: None,
            order_by: Vec::new(),
            limit: None,
            union: None,
            union_all: false,
        };
        sel.columns = self.select_items()?;

        if self.eat_kw("FROM") {
            loop {
                if self.at_end() {
                    break;
                }
                let join = if self.is_kw("LEFT")
                    || self.is_kw("RIGHT")
                    || self.is_kw("INNER")
                    || self.is_kw("OUTER")
                {
                    let mut j = self.bump().upper();
                    if self.is_kw("OUTER") || self.is_kw("JOIN") {
                        j.push(' ');
                        j.push_str(&self.bump().upper());
                    }
                    Some(j)
                } else {
                    None
                };
                if !(self.peek().kind == Kind::Ident
                    || self.peek().kind == Kind::QuotedIdent
                    || self.is_kw("INFORMATION_SCHEMA"))
                {
                    break;
                }
                let mut name = self.bump().text;
                while self.is_punct(".") {
                    self.bump();
                    name.push('.');
                    name.push_str(&self.bump().text);
                }
                let alias = if self.eat_kw("AS") || self.peek().kind == Kind::Ident {
                    Some(self.bump().text)
                } else {
                    None
                };
                sel.from.push(TableRef {
                    name,
                    alias,
                    join: join.clone(),
                });
                if self.is_punct(",") {
                    self.bump();
                    continue;
                }
                if !(self.is_kw("JOIN")
                    || self.is_kw("LEFT")
                    || self.is_kw("RIGHT")
                    || self.is_kw("INNER"))
                {
                    break;
                }
            }
        }

        if self.eat_kw("WHERE") {
            sel.where_ = Some(self.expr(0)?);
        }
        if self.eat_kw("GROUP") {
            self.eat_kw("BY");
            loop {
                sel.group_by.push(self.expr(0)?);
                if !self.eat_punct(",") {
                    break;
                }
            }
        }
        if self.eat_kw("HAVING") {
            sel.having = Some(self.expr(0)?);
        }
        if self.eat_kw("ORDER") {
            self.eat_kw("BY");
            loop {
                let e = self.expr(0)?;
                let desc = if self.eat_kw("DESC") {
                    true
                } else {
                    self.eat_kw("ASC");
                    false
                };
                sel.order_by.push(OrderItem { expr: e, desc });
                if !self.eat_punct(",") {
                    break;
                }
            }
        }
        if self.eat_kw("LIMIT") {
            let mut lim = self.bump().text;
            if self.is_punct(",") {
                self.bump();
                lim.push(',');
                lim.push_str(&self.bump().text);
            }
            sel.limit = Some(lim);
        }
        // UNION [ALL] select
        if self.is_kw("UNION") {
            self.bump();
            sel.union_all = self.eat_kw("ALL");
            let sub = self.select()?;
            sel.union = Some(Box::new(sub));
        }
        Ok(sel)
    }

    fn select_items(&mut self) -> Result<Vec<SelectItem>, String> {
        let mut items = Vec::new();
        loop {
            if self.at_end() || self.is_kw("FROM") {
                break;
            }
            if self.is_punct("*") {
                self.bump();
                items.push(SelectItem {
                    expr: Expr::Star,
                    alias: None,
                });
            } else {
                let e = self.expr(0)?;
                let alias = if self.eat_kw("AS") {
                    Some(self.bump().text)
                } else {
                    None
                };
                items.push(SelectItem { expr: e, alias });
            }
            if !self.eat_punct(",") {
                break;
            }
        }
        if items.is_empty() {
            return Err("SELECT without columns".into());
        }
        Ok(items)
    }

    /// Precedence-climbing expression parser.
    fn expr(&mut self, min_prec: u8) -> Result<Expr, String> {
        self.enter()?;
        let r = self.expr_inner(min_prec);
        self.leave();
        r
    }

    fn expr_inner(&mut self, min_prec: u8) -> Result<Expr, String> {
        let mut lhs = self.unary()?;
        while let Some((op, prec)) = self.binop() {
            self.nodes += 1;
            if self.nodes > MAX_NODES {
                return Err("statement too deeply nested".into());
            }
            if prec < min_prec {
                break;
            }
            // consume the operator token(s)
            if op == "NOT IN" || op == "NOT LIKE" || op == "NOT BETWEEN" {
                self.bump(); // NOT
            }
            self.bump(); // operator keyword/op
            if op == "IS NOT" {
                self.bump(); // NOT
            }
            match op.as_str() {
                "BETWEEN" | "NOT BETWEEN" => {
                    let low = self.expr(prec + 1)?;
                    if !self.eat_kw("AND") {
                        return Err("BETWEEN without AND".into());
                    }
                    let high = self.expr(prec + 1)?;
                    lhs = Expr::Between {
                        expr: Box::new(lhs),
                        low: Box::new(low),
                        high: Box::new(high),
                    };
                }
                "IN" | "NOT IN" => {
                    let negated = op.starts_with("NOT");
                    if self.is_punct("(") {
                        self.bump();
                        if self.is_kw("SELECT") {
                            let start = self.pos;
                            let sub = self.select()?;
                            let _ = sub;
                            self.eat_punct(")");
                            let _ = start;
                            lhs = Expr::In {
                                expr: Box::new(lhs),
                                list: vec![Expr::Subquery {
                                    sql: "(SELECT ...)".into(),
                                }],
                                negated,
                            };
                        } else {
                            let mut list = Vec::new();
                            loop {
                                if self.is_punct(")") {
                                    break;
                                }
                                list.push(self.expr(0)?);
                                if !self.eat_punct(",") {
                                    break;
                                }
                            }
                            self.eat_punct(")");
                            lhs = Expr::In {
                                expr: Box::new(lhs),
                                list,
                                negated,
                            };
                        }
                    } else {
                        lhs = Expr::Raw { text: op.clone() };
                    }
                }
                "IS" | "IS NOT" => {
                    let negated = op == "IS NOT";
                    if self.eat_kw("NULL") {
                        lhs = Expr::IsNull {
                            expr: Box::new(lhs),
                            negated,
                        };
                    } else {
                        let rhs = self.expr(prec + 1)?;
                        lhs = Expr::Binary {
                            op: op.clone(),
                            left: Box::new(lhs),
                            right: Box::new(rhs),
                        };
                    }
                }
                "LIKE" | "NOT LIKE" => {
                    let rhs = self.expr(prec + 1)?;
                    lhs = Expr::Like {
                        expr: Box::new(lhs),
                        pattern: Box::new(rhs),
                        negated: op.starts_with("NOT"),
                    };
                }
                _ => {
                    let rhs = self.expr(prec + 1)?;
                    lhs = Expr::Binary {
                        op: op.clone(),
                        left: Box::new(lhs),
                        right: Box::new(rhs),
                    };
                }
            }
        }
        Ok(lhs)
    }

    fn binop(&self) -> Option<(String, u8)> {
        let t = self.peek();
        if t.kind == Kind::Keyword {
            let u = t.upper();
            let next_is_negatable = self.peek_at(1).kind == Kind::Keyword
                && matches!(self.peek_at(1).upper().as_str(), "IN" | "LIKE" | "BETWEEN");
            match u.as_str() {
                "OR" => return Some(("OR".into(), 1)),
                "AND" => return Some(("AND".into(), 2)),
                "LIKE" => return Some(("LIKE".into(), 4)),
                "BETWEEN" => return Some(("BETWEEN".into(), 4)),
                "IN" => return Some(("IN".into(), 4)),
                "IS" => {
                    if self.peek_at(1).kind == Kind::Keyword
                        && self.peek_at(1).text.eq_ignore_ascii_case("NOT")
                    {
                        return Some(("IS NOT".into(), 4));
                    }
                    return Some(("IS".into(), 4));
                }
                "NOT" if next_is_negatable => {
                    let n2 = self.peek_at(1).upper();
                    return Some((format!("NOT {}", n2), 4));
                }
                _ => {}
            }
            return None;
        }
        if t.kind == Kind::Operator {
            let op = match t.text.as_str() {
                "=" => "=",
                "<>" | "!=" => "<>",
                "<" => "<",
                ">" => ">",
                "<=" => "<=",
                ">=" => ">=",
                "||" => "||",
                "+" => return Some(("+".into(), 5)),
                "-" => return Some(("-".into(), 5)),
                "*" => return Some(("*".into(), 6)),
                "/" => return Some(("/".into(), 6)),
                "%" => return Some(("%".into(), 6)),
                _ => return None,
            };
            return Some((op.to_string(), 3));
        }
        None
    }

    fn unary(&mut self) -> Result<Expr, String> {
        self.enter()?;
        let r = self.unary_inner();
        self.leave();
        r
    }

    fn unary_inner(&mut self) -> Result<Expr, String> {
        if self.is_kw("NOT") {
            self.bump();
            let e = self.unary()?;
            return Ok(Expr::Unary {
                op: "NOT".into(),
                expr: Box::new(e),
            });
        }
        if self.peek().kind == Kind::Operator
            && matches!(self.peek().text.as_str(), "-" | "+" | "~")
        {
            let op = self.bump().text;
            let e = self.unary()?;
            return Ok(Expr::Unary {
                op,
                expr: Box::new(e),
            });
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Expr, String> {
        self.primary_inner()
    }

    /// Each arm returns; the early returns keep the token-cursor bumps close to
    /// the kind that owns them, which reads better than a match on a value.
    #[allow(clippy::needless_return)]
    fn primary_inner(&mut self) -> Result<Expr, String> {
        let t = self.peek().clone();
        match t.kind {
            Kind::Punct if t.text == "(" => {
                self.bump();
                if self.is_kw("SELECT") || self.is_kw("WITH") {
                    let raw_start = self.pos;
                    let _ = self.select()?;
                    let end = self.pos;
                    let sql: String = self.toks[raw_start..end]
                        .iter()
                        .map(|x| x.text.clone())
                        .collect::<Vec<_>>()
                        .join(" ");
                    self.eat_punct(")");
                    return Ok(Expr::Subquery { sql });
                }
                let inner = self.expr(0)?;
                self.eat_punct(")");
                return Ok(Expr::Paren {
                    expr: Box::new(inner),
                });
            }
            Kind::Number => {
                self.bump();
                return Ok(Expr::Literal {
                    value: t.text.clone(),
                    lit_type: "number".into(),
                });
            }
            Kind::Str => {
                self.bump();
                return Ok(Expr::Literal {
                    value: t.text.clone(),
                    lit_type: "string".into(),
                });
            }
            Kind::Param => {
                self.bump();
                return Ok(Expr::Literal {
                    value: t.text.clone(),
                    lit_type: "param".into(),
                });
            }
            Kind::Operator if t.text == "*" => {
                self.bump();
                return Ok(Expr::Star);
            }
            Kind::Keyword => {
                let u = t.upper();
                if u == "NULL" {
                    self.bump();
                    return Ok(Expr::Literal {
                        value: "NULL".into(),
                        lit_type: "null".into(),
                    });
                }
                if u == "TRUE" || u == "FALSE" {
                    self.bump();
                    return Ok(Expr::Literal {
                        value: u,
                        lit_type: "bool".into(),
                    });
                }
                if u == "CASE" {
                    self.bump();
                    let mut depth = 1;
                    let mut args = Vec::new();
                    while depth > 0 && !self.at_end() {
                        let t2 = self.bump();
                        if t2.kind == Kind::Keyword && t2.text.eq_ignore_ascii_case("CASE") {
                            depth += 1;
                        }
                        if t2.kind == Kind::Keyword && t2.text.eq_ignore_ascii_case("END") {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        args.push(Expr::Raw { text: t2.text });
                    }
                    return Ok(Expr::Case { args });
                }
                // function call like COUNT(...) / SLEEP(...) / VERSION()
                if self.peek_at(1).kind == Kind::Punct && self.peek_at(1).text == "(" {
                    self.bump();
                    self.bump();
                    let mut args = Vec::new();
                    loop {
                        if self.is_punct(")") || self.at_end() {
                            break;
                        }
                        args.push(self.expr(0)?);
                        if !self.eat_punct(",") {
                            break;
                        }
                    }
                    self.eat_punct(")");
                    return Ok(Expr::Func { name: u, args });
                }
                // keyword used as an identifier (e.g. a column named "end")
                self.bump();
                return Ok(Expr::Column {
                    name: t.text.clone(),
                });
            }
            Kind::Ident | Kind::QuotedIdent => {
                self.bump();
                let mut name = t.text.clone();
                while self.is_punct(".") {
                    self.bump();
                    name.push('.');
                    name.push_str(&self.bump().text);
                }
                if self.is_punct("(") {
                    self.bump();
                    let mut args = Vec::new();
                    loop {
                        if self.is_punct(")") || self.at_end() {
                            break;
                        }
                        args.push(self.expr(0)?);
                        if !self.eat_punct(",") {
                            break;
                        }
                    }
                    self.eat_punct(")");
                    return Ok(Expr::Func { name, args });
                }
                return Ok(Expr::Column { name });
            }
            Kind::Eof => return Err("unexpected end of statement".into()),
            _ => {
                self.bump();
                return Ok(Expr::Raw { text: t.text });
            }
        }
    }
}

// ---------------------------------------------------------------- helpers

impl Expr {
    /// Collect every column name referenced in the tree.
    pub fn columns(&self, out: &mut Vec<String>) {
        match self {
            Expr::Column { name } => out.push(name.clone()),
            Expr::Binary { left, right, .. } => {
                left.columns(out);
                right.columns(out);
            }
            Expr::Unary { expr, .. } | Expr::Paren { expr } | Expr::IsNull { expr, .. } => {
                expr.columns(out)
            }
            Expr::Between { expr, low, high } => {
                expr.columns(out);
                low.columns(out);
                high.columns(out);
            }
            Expr::In { expr, list, .. } => {
                expr.columns(out);
                for e in list {
                    e.columns(out);
                }
            }
            Expr::Like { expr, pattern, .. } => {
                expr.columns(out);
                pattern.columns(out);
            }
            Expr::Func { args, .. } | Expr::Case { args } => {
                for a in args {
                    a.columns(out);
                }
            }
            _ => {}
        }
    }

    pub fn depth(&self) -> usize {
        match self {
            Expr::Binary { left, right, .. } => 1 + left.depth().max(right.depth()),
            Expr::Unary { expr, .. } | Expr::Paren { expr } | Expr::IsNull { expr, .. } => {
                1 + expr.depth()
            }
            Expr::Between { expr, low, high } => {
                1 + expr.depth().max(low.depth()).max(high.depth())
            }
            Expr::In { expr, list, .. } => {
                1 + list
                    .iter()
                    .map(|e| e.depth())
                    .max()
                    .unwrap_or(0)
                    .max(expr.depth())
            }
            Expr::Like { expr, .. } => 1 + expr.depth(),
            Expr::Func { args, .. } => 1 + args.iter().map(|a| a.depth()).max().unwrap_or(0),
            _ => 1,
        }
    }
}

impl Select {
    pub fn column_names(&self) -> Vec<String> {
        let mut v = Vec::new();
        for c in &self.columns {
            c.expr.columns(&mut v);
        }
        v
    }
    pub fn tables(&self) -> Vec<String> {
        self.from.iter().map(|t| t.name.clone()).collect()
    }
    /// Number of result columns — what UNION alignment needs.
    pub fn arity(&self) -> usize {
        self.columns.len()
    }
}
