package cli

// Version can be overridden at link time:
//
//	go build -ldflags "-X github.com/xqlmap/xqlmap/internal/cli.Version=1.4.2"
//
// GoReleaser and the Makefile both do this, so `xqlmap --version` reports the
// tag that was actually released instead of a hard-coded string.
var Version = "3.1.0"

// BuildInfo identifies the build; set from -ldflags in release builds.
var BuildInfo = "dev"
