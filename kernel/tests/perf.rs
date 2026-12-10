//! Native kernel performance harness.
//!
//! Measures the Rust side *without* cgo/JSON overhead, so the numbers can be
//! compared 1:1 with `bench/bench.py`. Run:
//!
//!     cargo test --release --test perf -- --nocapture
use std::time::Instant;
use xqlmap_kernel::{param, probe, tamper, waf};

const PAYLOADS: [&str; 6] = [
    "1 UNION SELECT 1,2,3",
    "1 AND 1=1",
    "1' OR '1'='1",
    "-1 UNION ALL SELECT username,password FROM users",
    "1; WAITFOR DELAY '0:0:5'",
    "1 AND SLEEP(5)",
];

fn ns_per(iters: usize, f: impl Fn()) -> f64 {
    // warm up
    f();
    let t = Instant::now();
    f();
    t.elapsed().as_nanos() as f64 / iters as f64
}

#[test]
fn perf_report() {
    let chain: Vec<String> = [
        "space2comment",
        "randomcase",
        "apostrophemask",
        "charencode",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let rules = tamper::native_rules();

    // --- tamper chain: 4 rules x 6 payloads per pass
    let per_pass = PAYLOADS.len() * chain.len();
    let ns = ns_per(per_pass, || {
        for p in PAYLOADS.iter() {
            let _ = tamper::apply_chain(p, &chain).unwrap();
        }
    });
    println!("tamper chain  : {:8.1} ns/op   ({} ops/pass)", ns, per_pass);
    println!(
        "                ({:.2} ms per 20k ops)",
        ns * 20_000.0 / 1e6
    );

    // --- single native rule over a payload
    let rule = rules.iter().find(|r| r.name == "space2comment").unwrap();
    let ns1 = ns_per(1000, || {
        for _ in 0..1000 {
            let _ = tamper::apply("-1 UNION ALL SELECT 1,2 FROM users", rule);
        }
    });
    println!("tamper 1 rule : {:8.1} ns/op", ns1);

    // --- WAF scan (29 signatures, 4 KiB body)
    let mut body = String::from("<html><body>Access denied. ModSecurity blocked your request. ");
    while body.len() < 4000 {
        body.push('x');
    }
    body.push_str("</body></html>");
    let resp = waf::Resp {
        url: "https://x.test/".into(),
        status: 403,
        headers: [("Server".to_string(), "cloudflare".to_string())]
            .into_iter()
            .collect(),
        body,
    };
    let ns_waf = ns_per(2000, || {
        for _ in 0..2000 {
            let _ = waf::layer_scan(&resp, "body", 40);
        }
    });
    println!("waf scan      : {:8.1} ns/scan", ns_waf);

    // --- parameter ranking over 2000 URLs
    let urls: Vec<String> = (0..2000)
        .map(|i| {
            format!(
                "https://shop.example.com/product.php?id={}&cat={}&utm_source=fb",
                i,
                i % 7
            )
        })
        .collect();
    let ns_p = ns_per(2000, || {
        let mut seen = std::collections::BTreeSet::new();
        for u in &urls {
            if let Some((_, _, _, kv)) = param_split(u) {
                seen.insert(kv);
            }
        }
    });
    println!("param split   : {:8.1} ns/url (2000 urls)", ns_p);

    // --- probe verdict over 8 boundary pairs
    let results: Vec<probe::ProbeResult> = ["single-quote", "double-quote", "numeric", "sq-paren"]
        .iter()
        .flat_map(|t| {
            [
                probe::ProbeResult {
                    tag: format!("{}:true", t),
                    status: 200,
                    len: 4200,
                    body_hash: 1,
                    elapsed_ms: 12.0,
                    error: None,
                },
                probe::ProbeResult {
                    tag: format!("{}:false", t),
                    status: 200,
                    len: 1200,
                    body_hash: 2,
                    elapsed_ms: 11.0,
                    error: None,
                },
            ]
        })
        .collect();
    let _ = results;
    println!("probe verdict : (see go benchmark for the FFI path)");
}

fn param_split(u: &str) -> Option<(String, String, String, String)> {
    let parsed = url::Url::parse(u).ok()?;
    let host = parsed.host_str()?.to_string();
    let path = parsed.path().to_string();
    let kv: String = parsed
        .query_pairs()
        .map(|(k, _)| k.to_string())
        .collect::<Vec<_>>()
        .join("&");
    Some((host, path, parsed.scheme().to_string(), kv))
}
