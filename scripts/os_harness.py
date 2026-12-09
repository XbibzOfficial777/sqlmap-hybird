#!/usr/bin/env python3
"""Reference harness for the xqlmap command-execution planner.

This is NOT a remote service and NOT part of the shipped engine. It is a local
emulator of the primitive the engine relies on, so the planner can be tested
end to end without a vulnerable host:

  * SQLite stands in for the DBMS, with a real ``sys_eval(cmd)`` function that
    runs the command through ``/bin/sh`` (the shape of the classic MySQL
    ``lib_mysqludf_sys``).
  * ``INTO OUTFILE`` / ``INTO DUMPFILE`` are emulated, because SQLite has no
    equivalent and the planner's web-shell channel uses them.

Everything happens in a scratch directory as the invoking user, which is removed
on exit unless ``--keep`` is passed.

    python3 scripts/os_harness.py                 # run the reference scenario
    python3 scripts/os_harness.py --sql "SELECT sys_eval('id')"
    python3 scripts/os_harness.py --keep --out /tmp/osx
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile

RE_SYS_EVAL = re.compile(r"SELECT\s+sys_eval\(\s*'(?P<cmd>(?:[^']|'')*)'\s*\)", re.I)
RE_OUTFILE = re.compile(
    r"SELECT\s+(?P<expr>0x[0-9a-fA-F]+|'(?:[^']|'')*')\s+INTO\s+(?:OUT|DUMP)FILE\s+'(?P<path>(?:[^']|'')*)'",
    re.I,
)


class Harness:
    def __init__(self, workdir: str, allow: set[str]) -> None:
        self.workdir = workdir
        self.allow = allow
        self.db = sqlite3.connect(":memory:")
        self.db.create_function("sys_eval", 1, self._sys_eval)
        self.db.executescript(
            """
            CREATE TABLE xqlmap_out(line TEXT);
            CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT);
            INSERT INTO users(name) VALUES ('admin'), ('guest');
            """
        )

    def _sys_eval(self, cmd: str) -> str:
        first = (cmd.split() or [""])[0]
        if first not in self.allow:
            raise sqlite3.OperationalError(
                f"command {cmd!r} is not in the harness allow-list"
            )
        proc = subprocess.run(
            ["/bin/sh", "-c", cmd], capture_output=True, text=True, timeout=20
        )
        return proc.stdout + proc.stderr

    def exec(self, stmt: str) -> str:
        stmt = stmt.strip().rstrip(";").strip()
        if not stmt:
            return ""

        # emulated primitives first: SQLite cannot parse them itself
        m = RE_SYS_EVAL.search(stmt)
        if m and stmt.upper().startswith("SELECT SYS_EVAL"):
            cmd = m.group("cmd").replace("''", "'")
            return self._sys_eval(cmd)

        m = RE_OUTFILE.search(stmt)
        if m:
            expr, path = m.group("expr"), m.group("path").replace("''", "'")
            data = self._literal(expr)
            with open(path, "wb") as fh:
                fh.write(data)
            return f"{len(data)} bytes written to {path}"

        cur = self.db.execute(stmt)
        rows = cur.fetchall()
        return "\n".join(" | ".join("" if v is None else str(v) for v in row) for row in rows)

    @staticmethod
    def _literal(expr: str) -> bytes:
        if expr.lower().startswith("0x"):
            return bytes.fromhex(expr[2:])
        return expr[1:-1].replace("''", "'").encode()

    def close(self) -> None:
        self.db.close()


SCENARIO = [
    "SELECT sys_eval('id')",
    "SELECT sys_eval('uname -s')",
    "SELECT count(*) FROM users",
    "SELECT 0x68656c6c6f INTO OUTFILE '{dir}/staged.txt'",
    "SELECT sys_eval('cat /etc/hostname')",
]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sql", help="run one statement instead of the scenario")
    ap.add_argument("--out", help="scratch directory (default: a temp dir)")
    ap.add_argument("--keep", action="store_true", help="keep the scratch directory")
    ap.add_argument(
        "--allow",
        default="id,uname,whoami,echo,pwd,ls,cat,sh",
        help="command allow-list (first word), comma separated",
    )
    args = ap.parse_args()

    workdir = args.out or tempfile.mkdtemp(prefix="osx-")
    os.makedirs(workdir, mode=0o700, exist_ok=True)
    allow = {p.strip() for p in args.allow.split(",") if p.strip()}
    h = Harness(workdir, allow)
    try:
        if args.sql:
            try:
                print(h.exec(args.sql))
            except Exception as exc:  # noqa: BLE001 - harness reports everything
                print(f"error: {exc}", file=sys.stderr)
                return 1
            return 0

        failures = 0
        for stmt in SCENARIO:
            stmt = stmt.format(dir=workdir)
            try:
                out = h.exec(stmt)
                print(f"OK   {stmt}\n     -> {out.strip()[:200]}")
            except Exception as exc:  # noqa: BLE001
                failures += 1
                print(f"FAIL {stmt}\n     {exc}")
        staged = os.path.join(workdir, "staged.txt")
        if os.path.exists(staged):
            with open(staged, "rb") as fh:
                body = fh.read()
            print(f'\nOUTFILE wrote {len(body)} bytes: {body!r}')
            os.remove(staged)
            print("removed staged file (cleanup step)")
        print(f"\nscratch dir: {workdir}")
        return 1 if failures else 0
    finally:
        h.close()
        if not args.keep and not args.out:
            shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
