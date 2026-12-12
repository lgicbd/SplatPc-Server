#!/usr/bin/env python3
"""Daily backup made ON the server (unit splatoon-backup.timer, installed by deploy/backups.py install).

Writes <out>/splatoon-<stamp>.tar.gz and its .sha256: a consistent copy of the accounts database (sqlite3 backup API,
safe while the server writes), the configuration files and info.json (row counts, integrity). Keeps the last --keep
archives, so a PC switched off for days fetches the missed ones later (deploy/backups.py fetch). Standard library only.
It also holds a pg_dump of each Postgres listed in POSTGRES (the new server splatrecomp, deployed by Coolify).
Root only: an archive holds the accounts, admin_token and Coolify's .env (its keys and database password).
"""
import argparse
import hashlib
import io
import json
import os
import pathlib
import socket
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time

FILES = ["/opt/splatoon/server.json", "/etc/systemd/system/splatoon-nex-go.service", "/etc/caddy/Caddyfile",
         "/etc/netplan", "/etc/ufw/user.rules", "/etc/ufw/user6.rules", "/data/coolify/source/.env"]
# container name prefix:database:user. Coolify appends a deploy stamp to the container name, hence the prefix.
POSTGRES = ["postgres-id0iqgmhw3fuw8mo2phobghx:splatrecomp:splatrecomp"]


def snapshot(database: str, copy: pathlib.Path) -> dict:
    source = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    target = sqlite3.connect(copy)
    source.backup(target)
    source.close()
    target.execute("PRAGMA journal_mode=DELETE")   # a plain file, readable without its -wal
    tables = [name for (name,) in target.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
    info = {"integrity": target.execute("PRAGMA integrity_check").fetchone()[0],
            "rows": {name: target.execute(f'SELECT count(*) FROM "{name}"').fetchone()[0] for name in tables}}
    target.close()
    info["sha256"] = hashlib.sha256(copy.read_bytes()).hexdigest()
    return info


def postgres_dump(spec: str, run=subprocess.run) -> tuple:
    """pg_dump of a Postgres running in Docker, with its row counts; returns (sql, info)."""
    prefix, database, user = spec.split(":")
    found = run(["docker", "ps", "-q", "--filter", f"name=^{prefix}"], capture_output=True, check=True).stdout.split()
    if len(found) != 1:
        raise RuntimeError(f"{len(found)} running containers named {prefix}*")
    container = found[0].decode()
    dump = run(["docker", "exec", container, "pg_dump", "-U", user, "-d", database, "--clean", "--if-exists"],
               capture_output=True, check=True).stdout

    def query(sql: str) -> str:
        return run(["docker", "exec", container, "psql", "-U", user, "-d", database, "-At", "-c", sql],
                   capture_output=True, check=True).stdout.decode().strip()

    tables = query("SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY 1").split()
    rows = {table: int(query(f'SELECT count(*) FROM "{table}"')) for table in tables}
    return dump, {"rows": rows, "sha256": hashlib.sha256(dump).hexdigest()}


def prune(out: pathlib.Path, keep: int) -> list:
    archives = sorted(out.glob("splatoon-*.tar.gz"))
    removed = archives[:-keep] if keep > 0 else []
    for archive in removed:
        archive.unlink()
        pathlib.Path(f"{archive}.sha256").unlink(missing_ok=True)
    return [archive.name for archive in removed]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", default="/var/lib/splatoon/accounts.sqlite3")
    parser.add_argument("--out", default="/var/backups/splatoon")
    parser.add_argument("--keep", type=int, default=30, help="archives kept on the server")
    parser.add_argument("--file", action="append", dest="files", help="file or folder to save (default: the server's config)")
    parser.add_argument("--postgres", action="append", help="prefix:database:user of a Postgres container (default: POSTGRES)")
    args = parser.parse_args()

    os.umask(0o077)
    out = pathlib.Path(args.out)
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    name = f"splatoon-{time.strftime('%Y%m%d-%H%M%S')}"
    with tempfile.TemporaryDirectory(dir=out) as work:
        database = pathlib.Path(work, "accounts.sqlite3")
        info = {"host": socket.gethostname(), "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "database": snapshot(args.db, database)}
        partial = out / f"{name}.tar.gz.partial"
        with tarfile.open(partial, "w:gz") as tar:
            tar.add(database, "accounts.sqlite3")
            for path in args.files or FILES:
                if os.path.exists(path):
                    tar.add(path, path.lstrip("/"))
                else:
                    info.setdefault("missing", []).append(path)
            for spec in args.postgres or POSTGRES:
                database_name = spec.split(":")[1]
                try:
                    dump, info.setdefault("postgres", {})[database_name] = postgres_dump(spec)
                except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
                    info.setdefault("postgres", {})[database_name] = {"error": str(error)}
                    continue
                entry = tarfile.TarInfo(f"postgres/{database_name}.sql")
                entry.size, entry.mtime = len(dump), int(time.time())
                tar.addfile(entry, io.BytesIO(dump))
            data = json.dumps(info, indent=1).encode()
            entry = tarfile.TarInfo("info.json")
            entry.size, entry.mtime = len(data), int(time.time())
            tar.addfile(entry, io.BytesIO(data))
    archive = out / f"{name}.tar.gz"
    partial.rename(archive)
    pathlib.Path(f"{archive}.sha256").write_text(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
    removed = prune(out, args.keep)
    database_info = info["database"]
    print(f"{archive.name}: integrity {database_info['integrity']}, "
          + ", ".join(f"{table} {count}" for table, count in database_info["rows"].items())
          + "".join(f"; postgres {name} " + (f"FAILED {pg['error']}" if "error" in pg else ", ".join(f"{t} {c}" for t, c in pg["rows"].items()))
                    for name, pg in info.get("postgres", {}).items())
          + (f"; missing {info['missing']}" if "missing" in info else "") + (f"; removed {removed}" if removed else ""))
    if database_info["integrity"] != "ok":
        sys.exit("database copy failed its integrity check")
    if any("error" in pg for pg in info.get("postgres", {}).values()):
        sys.exit("a postgres dump failed (the archive was written without it)")


if __name__ == "__main__":
    main()
