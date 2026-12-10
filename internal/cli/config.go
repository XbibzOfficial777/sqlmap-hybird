package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

// configFile is the on-disk form of a saved run. sqlmap uses an INI-ish file;
// this project writes JSON because it round-trips the typed fields exactly,
// which is what --save-config has to guarantee.
type configFile struct {
	Version string            `json:"version"`
	Flags   map[string]string `json:"flags"`
}

// SaveConfig writes the flags that were actually given on this command line, so
// `--save-config` produces a file that reproduces the run and nothing more.
func (o *Options) SaveConfig(path string) error {
	cfg := configFile{Version: Version, Flags: map[string]string{}}
	for name := range o.All {
		v, ok := o.Raw[name]
		if !ok {
			continue
		}
		cfg.Flags[name] = v
	}
	// Typed flags live in fields, not Raw, so record them from their values.
	for name, v := range o.typedAsRaw() {
		cfg.Flags[name] = v
	}
	// The config plumbing flags are not part of the run.
	delete(cfg.Flags, "save-config")
	delete(cfg.Flags, "config-file")
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// typedAsRaw renders the typed fields as flag strings, skipping anything left at
// its default. It is the inverse of the parser for the flags this project wires.
func (o *Options) typedAsRaw() map[string]string {
	m := map[string]string{}
	set := func(name, v string) {
		if v != "" && o.All[strings.TrimLeft(name, "-")] {
			m[name] = v
		}
	}
	setB := func(name string, b bool) {
		if b && o.All[name] {
			m[name] = "true"
		}
	}
	// url is deliberately not saved: a configuration file describes how to scan,
	// not what to scan.
	_ = o.URL
	set("data", o.Data)
	set("cookie", o.Cookie)
	set("method", o.Method)
	set("param", o.Param)
	set("skip", o.Skip)

	set("dbms", o.DBMS)
	set("proxy", o.Proxy)
	set("proxy-user", o.ProxyUser)
	set("output-dir", o.OutputDir)
	set("session-file", o.SessionFile)
	set("db", o.DB)
	set("table", o.Table)
	set("os-cmd", o.OSCmd)
	set("os-channel", o.OSChannel)
	set("os-path", o.OSPath)
	set("host", o.Host)
	set("referer", o.Referer)
	set("string", o.Raw["string"])
	set("regexp", o.Raw["regexp"])
	set("not-string", o.Raw["not-string"])
	setB("batch", o.Batch)
	setB("random-agent", o.RandomUA)
	setB("spider", o.Spider)
	setB("json", o.JSON)
	setB("silent", o.Silent)
	setB("i-am-authorized", o.Authorized)
	setB("force-ssl", o.ForceSSL)
	setB("shell", o.Shell)
	// The wizard sets values without a command-line flag behind them, so a
	// non-default value is reason enough to save it.
	if o.Level != 1 {
		m["level"] = fmt.Sprint(o.Level)
	}
	if o.Risk != 1 {
		m["risk"] = fmt.Sprint(o.Risk)
	}
	if o.Technique != "" && o.Technique != "BEUSTQ" {
		m["technique"] = o.Technique
	}
	if o.Threads != 10 && o.All["threads"] {
		m["threads"] = fmt.Sprint(o.Threads)
	}
	if len(o.Tamper) > 0 && o.All["tamper"] {
		m["tamper"] = strings.Join(o.Tamper, ",")
	}
	if len(o.SafeURLs) > 0 && o.All["safe-url"] {
		m["safe-url"] = o.SafeURLs[0]
	}
	return m
}

// LoadConfig merges a saved configuration under the current command line. Flags
// given on the command line always win, which is what makes it usable as a
// baseline: `xqlmap -c base.json -u <other target>`.
func (o *Options) LoadConfig(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("--config-file: %w", err)
	}
	var cfg configFile
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("--config-file %s is not valid JSON: %w", path, err)
	}
	var argv []string
	names := make([]string, 0, len(cfg.Flags))
	for k := range cfg.Flags {
		names = append(names, k)
	}
	sort.Strings(names) // deterministic order keeps tests and diffs stable
	for _, name := range names {
		v := cfg.Flags[name]
		if o.All[name] {
			continue // explicit command-line flag wins
		}
		if name == "url" {
			continue // the target always comes from the command line
		}
		if v == "" || v == "true" {
			argv = append(argv, "--"+name)
			continue
		}
		argv = append(argv, "--"+name+"="+v)
	}
	return argv, nil
}

// MergeConfig applies a saved configuration on top of the current options by
// replaying the file's flags first and the command line last, so an explicit
// flag always wins. Replaying through the parser (rather than copying fields)
// means every flag the parser understands is replayable, typed or not.
func (o *Options) MergeConfig(path string) error {
	argv, err := o.LoadConfig(path)
	if err != nil {
		return err
	}
	if len(argv) == 0 {
		return nil
	}
	merged, err := parse(append(argv, o.Argv...), false)
	if err != nil {
		return err
	}
	// Flags that only came from the file must be absent from All so callers can
	// still tell "the user asked for this" from "the file did".
	for _, a := range argv {
		name := strings.TrimLeft(strings.SplitN(a, "=", 2)[0], "-")
		fromCLI := false
		for _, b := range o.Argv {
			if strings.HasPrefix(strings.TrimLeft(b, "-"), name) {
				fromCLI = true
				break
			}
		}
		if !fromCLI {
			delete(merged.All, name)
		}
	}
	*o = *merged
	return nil
}
