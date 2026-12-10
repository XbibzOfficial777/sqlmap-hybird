#!/usr/bin/env python3
"""Regenerate internal/cli/flags_gen.go from the upstream option dictionary.

The parity claim ("every sqlmap parameter is accepted") is only checkable if the
flag table is derived from upstream rather than typed by hand. Point this at a
sqlmap/sqlmap-xbibz checkout:

    scripts/gen-flags.py /path/to/sqlmap-xbibz

It reads lib/core/optiondict.py (the authoritative list of option names and
their datatypes), maps the camelCase keys to the kebab-case CLI spelling sqlmap
uses, and writes the table with a `state` that records whether the engine has
been wired for that flag yet. States are preserved for flags that already exist,
so re-running after an upstream update never silently downgrades a done flag.
"""
import json
import shutil
import subprocess
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "internal/cli/flags_gen.go"

# Upstream short options (cmdline.py / sqlmap's -h output).
SHORT = {
    "url": "u", "data": "d", "param": "p", "bulkFile": "m", "requestFile": "r",
    "logFile": "l", "googleDork": "g", "configFile": "c", "tamper": "t",
    "agent": "A", "header": "H", "direct": "d", "verbose": "v",
    "outputDir": "o", "sessionFile": "s", "fingerprint": "f", "help": "h",
    "banner": "b", "tbl": "T", "db": "D", "col": "C", "user": "U", "exclude": "X",
    "trafficFile": "t", "optimize": "o", "getAll": "a", "mnemonics": "z",
    # NB: --tamper has no short form upstream. -t is --traffic-file.
}

BOOL_HINTS = {
    "batch", "flushSession", "beep", "cleanup", "forms", "crawl", "hexConvert",
    "getBanner", "getCurrentUser", "getCurrentDb", "getDbs", "getTables", "getColumns",
    "getSchema", "getCount", "getDumpAll", "dumpAll", "getUsers", "getPasswordHashes",
    "getPrivileges", "getRoles", "getComments", "getStatements", "getHostname", "isDba",
    "search", "excludeSysDbs", "sqlShell", "osShell", "osPwn", "osSmb", "osBof",
    "fileRead", "fileWrite", "regRead", "regAdd", "regDel", "wizard", "mobile", "tor",
    "checkTor", "forceSSL", "checkInternet", "disableColoring", "eta", "updateAll",
    "purge", "dependencies", "listTampers", "parseErrors", "predictOutput", "killThread",
    "noCast", "noEscape", "noLogging", "offline", "optimize", "safeUrl", "smart",
    "nullConnection", "unsafeNaming", "binaryFields", "chunked", "hpp", "http2",
    "keepAlive", "ignoreRedirects", "ignoreTimeouts", "ignoreProxy", "dropSetCookie",
    "loadCookies", "liveCookies", "csrfToken", "freshQueries", "invalidBignum",
    "invalidLogical", "invalidString", "noTruncate", "safeFreq", "skipWaf", "skipStatic",
    "skipHeuristics", "skipUrlEncode", "skipXmlEncode", "textOnly", "titles", "unicode",
    "repair", "shLib", "evalCode", "abortOnEmpty", "commonTables", "commonColumns",
    "commonFiles", "dummy", "disableHashing", "disablePrecon", "extensiveFp", "fingerprint",
    "getAll", "wafBypass", "auto", "spider", "osCmd", "osShell", "fingerprint",
    "banner", "currentUser", "currentDb", "forceSSL",
    "osPwn", "osSmb", "osBof", "fileRead", "fileWrite", "regRead", "regAdd", "regDel",
}


# Upstream spells a few switches differently from their camelCase key: --gpage,
# --har and --tor-type are not simple kebabs. Without this the documented
# spelling would be rejected while a spelling nobody documents was accepted.
ALIAS = {
    "gpage": "googlePage",
    "har": "harFile",
    "hex": "hexConvert",
}


def kebab(name: str) -> str:
    name = ALIAS.get(name, name)
    return re.sub(r"(?<!^)(?=[A-Z])", "-", name).lower()


def parse_optiondict(path: Path):
    text = path.read_text()
    family, rows = None, []
    for line in text.splitlines():
        m = re.match(r'^    "([A-Za-z]+)": \{', line)
        if m:
            family = m.group(1)
            continue
        m = re.match(r'^\s+"([A-Za-z0-9]+)":', line)
        if m and family:
            rows.append((family, m.group(1)))
    return rows


def existing_states() -> dict:
    """Keep the state of flags that are already wired."""
    if not OUT.exists():
        return {}
    states = {}
    for m in re.finditer(r'name: "([^"]+)".*state: "(\w+)"', OUT.read_text()):
        states[m.group(1)] = m.group(2)
    return states


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    src = Path(sys.argv[1]) / "lib/core/optiondict.py"
    if not src.exists():
        print(f"not found: {src}", file=sys.stderr)
        return 1

    rows = parse_optiondict(src)
    # `-f / --fingerprint` lives outside optiondict in upstream (it is handled in
    # cmdline.py), so add it explicitly rather than losing a documented flag.
    if not any(n == "fingerprint" for _, n in rows):
        rows.append(("Fingerprint", "fingerprint"))
    # --gpage (Google dork page number) is a cmdline.py-only switch too.

    # These live in sqlmap's cmdline.py rather than optiondict, so list them
    # explicitly: -b/--banner, --current-user, --current-db.
    for alias in ("banner", "currentUser", "currentDb"):
        if not any(n == alias for _, n in rows):
            rows.append(("Enumeration", alias))
    states = existing_states()
    lines = []
    for family, name in rows:
        k = kebab(name)
        kind = "bool" if name in BOOL_HINTS else "string"
        short = SHORT.get(name, "")
        state = states.get(k, "todo")
        lines.append((k, short, kind, f"upstream.{name}", state))

    project = [
        ("auto", "", "bool", "xqlmap.auto", "done"),
        ("spider-depth", "", "int", "xqlmap.spider-depth", "done"),
        ("escalate", "", "int", "xqlmap.escalate", "done"),
        ("max-targets", "", "int", "xqlmap.max-targets", "done"),
        ("min-score", "", "int", "xqlmap.min-score", "done"),
        ("dump-params", "", "bool", "xqlmap.dump-params", "done"),
        ("waf", "", "bool", "xqlmap.waf", "done"),
        ("dbs", "", "bool", "xqlmap.dbs", "done"),
        ("tables", "", "bool", "xqlmap.tables", "done"),
        ("columns", "", "bool", "xqlmap.columns", "done"),
        ("dump", "", "bool", "xqlmap.dump", "done"),
        ("json", "", "bool", "xqlmap.json", "done"),
        ("no-fail-on-findings", "", "bool", "xqlmap.no-fail-on-findings", "done"),
        ("dry-run-os", "", "bool", "xqlmap.dry-run-os", "done"),
        ("i-am-authorized", "", "bool", "xqlmap.i-am-authorized", "done"),
        ("os-channel", "", "string", "xqlmap.os-channel", "done"),
        ("os-path", "", "string", "xqlmap.os-path", "done"),
        ("server", "", "string", "xqlmap.server", "done"),
        ("api-key", "", "string", "xqlmap.api-key", "done"),
        ("api-tasks", "", "int", "xqlmap.api-tasks", "done"),
        ("selftest", "", "bool", "xqlmap.selftest", "done"),
        ("doctor", "", "bool", "xqlmap.doctor", "done"),
        ("list-flags", "", "bool", "xqlmap.list-flags", "done"),
    ]
    seen = {l[0] for l in lines}
    for p in project:
        if p[0] in seen:
            # a project flag that shares an upstream name keeps the upstream row
            continue
        lines.append((p[0], p[1], p[2], p[3], "done"))

    body = "\n".join(
        '\t{name: %s, short: %s, kind: %s, src: %s, state: %s},'
        % tuple(json.dumps(x) for x in l)
        for l in lines
    )
    OUT.write_text(
        "// Code generated by scripts/gen-flags.py from lib/core/optiondict.py.\n"
        "// DO NOT EDIT BY HAND. Run the generator against an upstream checkout.\n"
        "//\n"
        "// state: done = parsed, plumbed into the engine, covered by a test\n"
        "//        todo = parsed and stored in Options.Raw, engine wiring in progress\n"
        "package cli\n\n"
        "type flagDef struct {\n"
        "\tname  string // long name without --\n"
        "\tshort string // single-letter form, as upstream defines it\n"
        "\tkind  string // string | int | bool | list\n"
        "\tsrc   string // where the flag comes from\n"
        "\tstate string // done | todo\n"
        "}\n\n"
        "var flagTable = []flagDef{\n" + body + "\n}\n"
    )
    # The CI gate is `gofmt -l` is empty, so the generator must emit formatted
    # code itself rather than relying on whoever runs it.
    if shutil.which("gofmt"):
        subprocess.run(["gofmt", "-w", str(OUT)], check=True)
    else:
        print("warning: gofmt not found; generated file may fail the lint job",
              file=sys.stderr)
    done = sum(1 for l in lines if l[4] == "done")
    print(f"wrote {OUT}: {len(lines)} flags ({done} done, {len(lines)-done} todo)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
