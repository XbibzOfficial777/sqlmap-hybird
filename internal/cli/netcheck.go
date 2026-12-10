package cli

import (
	"context"
	"fmt"
	"net"
	"time"
)

// CheckInternet implements `--check-internet`: confirm there is outbound
// connectivity before blaming the target for being unreachable. It returns a
// description of the outcome and whether the check passed.
//
// The probe is a DNS lookup plus a TCP connect to a public resolver, which is
// the least intrusive way to answer "is this host online at all?".
func CheckInternet(ctx context.Context) (string, bool) {
	d := net.Dialer{Timeout: 3 * time.Second}
	for _, target := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
		conn, err := d.DialContext(ctx, "tcp", target)
		if err == nil {
			_ = conn.Close()
			return fmt.Sprintf("internet reachable (%s)", target), true
		}
	}
	// A blocked 53/tcp does not mean offline: fall back to a DNS lookup.
	if _, err := net.DefaultResolver.LookupHost(ctx, "one.one.one.one"); err == nil {
		return "internet reachable (DNS)", true
	}
	return "no outbound connectivity: the target is unreachable for local reasons", false
}
