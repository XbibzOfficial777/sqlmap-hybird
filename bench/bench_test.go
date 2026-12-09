// Benchmarks for the Rust kernel, called exactly like production code does.
// Run: go test -bench . -benchmem ./bench/
package bench

import (
	"fmt"
	"testing"

	"github.com/xqlmap/xqlmap/internal/kernel"
)

var payloads = []string{
	"1 UNION SELECT 1,2,3",
	"1 AND 1=1",
	"1' OR '1'='1",
	"-1 UNION ALL SELECT username,password FROM users",
	"1; WAITFOR DELAY '0:0:5'",
	"1 AND SLEEP(5)",
}

var chain = []string{"space2comment", "randomcase", "apostrophemask", "charencode"}

func BenchmarkTamperChain(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		for _, p := range payloads {
			if _, err := kernel.TamperApply(p, chain, 0); err != nil {
				b.Fatal(err)
			}
		}
	}
}

func BenchmarkWAFFingerprint(b *testing.B) {
	body := "<html><body>Access denied. ModSecurity blocked your request."
	for len(body) < 4000 {
		body += "x"
	}
	body += "</body></html>"
	resp := []kernel.Response{{
		URL: "https://x.test/", Status: 403,
		Headers: map[string]string{"Server": "cloudflare", "CF-RAY": "abc"},
		Body:    body,
	}}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := kernel.WAFingerprint(resp, 40); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParamDiscover(b *testing.B) {
	urls := make([]string, 0, 2000)
	for i := 0; i < 2000; i++ {
		urls = append(urls, fmt.Sprintf("https://shop.example.com/product.php?id=%d&cat=%d&utm_source=fb", i, i%7))
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := kernel.ParamDiscover(urls, 15, 5000); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkProbeVerdict(b *testing.B) {
	results := []map[string]any{}
	for _, tag := range []string{"single-quote", "double-quote", "numeric", "sq-paren"} {
		results = append(results,
			map[string]any{"tag": tag + ":true", "status": 200, "len": 4200, "body_hash": 1},
			map[string]any{"tag": tag + ":false", "status": 200, "len": 1200, "body_hash": 2},
		)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := kernel.ProbeVerdict(results, 24); err != nil {
			b.Fatal(err)
		}
	}
}
