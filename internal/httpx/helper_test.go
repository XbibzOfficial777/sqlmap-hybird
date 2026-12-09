package httpx

import "github.com/xqlmap/xqlmap/internal/cli"

// testOpts returns a client config suitable for tests (short timeouts, no
// pacing, one retry).
func testOpts() *cli.Options {
	o := cli.Defaults()
	o.URL = "http://127.0.0.1/"
	o.TimeoutMS = 4000
	o.Retries = 1
	o.Threads = 4
	o.DelayMS = 0
	return o
}
