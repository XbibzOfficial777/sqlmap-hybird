package scan

import "os"

// stdinIsTerminal reports whether stdin is an interactive device. Used to
// refuse destructive actions in piped/batch invocations where no human can
// acknowledge them.
func stdinIsTerminal() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
