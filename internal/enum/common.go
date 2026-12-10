package enum

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// commonTables and commonColumns are the names an application database almost
// always has. `--common-tables`/`--common-columns` exist for the case where
// information_schema is unavailable (a restricted account): the engine asks about
// these names directly instead of giving up.
var commonTables = []string{
	"users", "user", "admin", "admins", "members", "accounts", "customers",
	"orders", "products", "items", "sessions", "logins", "passwords", "config",
	"settings", "logs", "posts", "comments", "articles", "news", "files",
	"uploads", "messages", "employees", "staff", "roles", "permissions",
}

var commonColumns = []string{
	"id", "user_id", "username", "user", "login", "name", "email", "password",
	"pass", "passwd", "hash", "token", "secret", "role", "admin", "created_at",
	"updated_at", "title", "content", "body", "url", "path", "filename",
}

// CommonTables returns the candidate names.
func CommonTables() []string { return append([]string(nil), commonTables...) }

// CommonColumns returns the candidate names.
func CommonColumns() []string { return append([]string(nil), commonColumns...) }

// commonFiles are the paths worth probing for file read / web shell staging.
var commonFiles = []string{
	"/etc/passwd", "/etc/shadow", "/etc/hosts", "/etc/my.cnf", "/etc/httpd/conf/httpd.conf",
	"/etc/apache2/apache2.conf", "/etc/nginx/nginx.conf", "/var/www/html/index.php",
	"C:\\Windows\\win.ini", "C:\\boot.ini", "C:\\inetpub\\wwwroot\\web.config",
}

// CommonFiles returns the candidate paths (`--common-files`).
func CommonFiles() []string { return append([]string(nil), commonFiles...) }

// Findish reports whether `candidate` names a file that exists on the DBMS host,
// given the readback function for that target. It is used by --common-files.
func Findish(exists func(string) bool) []string {
	var out []string
	for _, f := range commonFiles {
		if exists(f) {
			out = append(out, f)
		}
	}
	return out
}

// DummyRun generates harmless SQL for `--dummy`: it exercises the channel without
// touching data, which is what a dry run of the extraction path needs.
func DummyRun(iterations int) []string {
	if iterations <= 0 {
		iterations = 10
	}
	out := make([]string, 0, iterations)
	for i := 0; i < iterations; i++ {
		out = append(out, fmt.Sprintf("SELECT %d", i))
	}
	return out
}

// ResolveTmpDir implements --tmp-dir: a directory the run may write to. The
// default is the OS temp dir, and the value is created when missing.
func ResolveTmpDir(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return os.TempDir(), nil
	}
	if err := os.MkdirAll(p, 0o750); err != nil {
		return "", fmt.Errorf("--tmp-dir: %w", err)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return abs, nil
}
