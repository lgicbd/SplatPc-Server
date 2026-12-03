"""Copy the server's data and configuration to this machine, then check the copy. Read-only on the server.

    py -3.12 deploy/backup.py --host root@SERVER --key ~/.ssh/key --out C:\\Backups

Writes <out>/<prefix>-<stamp>/:
    accounts.sqlite3   consistent snapshot (sqlite3 backup API, safe with WAL and a running server)
    config.tar.gz      server.json, unit, Caddyfile, netplan, ufw rules, authorized_keys, the live binary
    inventory.txt      files, units, ports, firewall, addresses (no secrets)
    info.json          row counts and hashes, on the server and after the transfer

Nothing is written on the server: the snapshot goes through memory and stdout. server.json holds secrets, it is
saved but never printed. Keep the folder out of any git repository and any public or shared place.
"""
import argparse
import hashlib
import json
import pathlib
import sqlite3
import subprocess
import sys
import tarfile
import time

from remote import Target, add_target_args

# Runs on the server (python3 -): snapshot into memory, image to stdout, summary to stderr.
SNAPSHOT = r"""
import hashlib, json, sqlite3, sys
source = sqlite3.connect("file:%(db)s?mode=ro", uri=True)
copy = sqlite3.connect(":memory:")
source.backup(copy)
source.close()
image = copy.serialize()
tables = [name for (name,) in copy.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
summary = {
    "sha256": hashlib.sha256(image).hexdigest(),
    "size": len(image),
    "integrity": copy.execute("PRAGMA integrity_check").fetchone()[0],
    "rows": {name: copy.execute('SELECT count(*) FROM "%%s"' %% name).fetchone()[0] for name in tables},
}
sys.stderr.write(json.dumps(summary) + "\n")
sys.stdout.buffer.write(image)
"""

CONFIG_FILES = [
    "{root}/server.json", "{root}/go/splatoon-nex",
    "etc/systemd/system/{service}.service", "etc/systemd/system/{service}.service.d",
    "etc/caddy", "etc/netplan", "etc/ufw/user.rules", "etc/ufw/user6.rules", "root/.ssh/authorized_keys",
]

INVENTORY = """
section() {{ echo; echo "## $1"; }}
section files;     ls -la {root} {root}/go {data} {logs} /etc/caddy
section user;      id splatoon; getent group splatoon
section units;     systemctl show -p FragmentPath -p DropInPaths {service}; systemctl cat {service} caddy --no-pager
section state;     systemctl is-enabled {service} caddy; systemctl is-active {service} caddy
section firewall;  ufw status verbose
section addresses; ip -4 addr show
section listening; ss -lnup; ss -lntp
section cron;      crontab -l; ls -la /etc/cron.d
section docker;    command -v docker || echo "docker: not installed"
section machine;   lsb_release -ds; uname -r; nproc; free -m; df -h /
section python;    python3 -c "import sqlite3, sys; print(sys.version.split()[0], 'sqlite', sqlite3.sqlite_version)"
"""


def ssh_bytes(target: Target, command: str, stdin: bytes = None) -> subprocess.CompletedProcess:
    """Like Target.ssh, but binary-safe."""
    return subprocess.run(["ssh", *target._ssh_options(), target.host, command], capture_output=True, input=stdin)


def snapshot(target: Target, folder: pathlib.Path) -> dict:
    result = ssh_bytes(target, f"{target.python} -", (SNAPSHOT % {"db": target.db}).encode())
    if result.returncode != 0:
        sys.exit("Snapshot failed on the server:\n" + result.stderr.decode(errors="replace"))
    remote = json.loads(result.stderr.decode().strip().splitlines()[-1])
    image = result.stdout
    local = {"sha256": hashlib.sha256(image).hexdigest(), "size": len(image)}
    if local["sha256"] != remote["sha256"]:
        sys.exit(f"Transfer damaged the snapshot: {local} != {remote}")
    legacy = bytearray(image)
    legacy[18:20] = b"\x01\x01"   # header says WAL, which a memory database cannot open; the saved file keeps it
    check = sqlite3.connect(":memory:")
    check.deserialize(bytes(legacy))
    local["integrity"] = check.execute("PRAGMA integrity_check").fetchone()[0]
    local["rows"] = {name: check.execute(f'SELECT count(*) FROM "{name}"').fetchone()[0] for name in remote["rows"]}
    (folder / "accounts.sqlite3").write_bytes(image)
    return {"server": remote, "local": local}


def config_archive(target: Target, folder: pathlib.Path) -> list:
    paths = [path.format(root=target.root.lstrip("/"), service=target.service) for path in CONFIG_FILES]
    result = ssh_bytes(target, "tar --ignore-failed-read -czf - -C / " + " ".join(paths))
    if result.returncode not in (0, 2) or not result.stdout:
        sys.exit("Archive failed on the server:\n" + result.stderr.decode(errors="replace"))
    archive = folder / "config.tar.gz"
    archive.write_bytes(result.stdout)
    for line in result.stderr.decode(errors="replace").splitlines():
        print("  tar:", line)
    with tarfile.open(archive) as tar:
        files = [f"{member.name} ({member.size} B, {oct(member.mode & 0o777)}, {member.uname})" for member in tar if member.isfile()]
    if not any(f"{target.service}.service " in line for line in files):
        print(f"  warning: no {target.service}.service under /etc/systemd/system, its text is in inventory.txt (units)")
    return files


def inventory(target: Target, folder: pathlib.Path) -> None:
    script = INVENTORY.format(root=target.root, service=target.service, data=str(pathlib.PurePosixPath(target.db).parent),
                              logs=str(pathlib.PurePosixPath(target.log).parent))
    result = ssh_bytes(target, "bash -s", script.encode())
    (folder / "inventory.txt").write_bytes(result.stdout + b"\n## errors\n" + result.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    add_target_args(parser)
    parser.add_argument("--out", required=True, help="local folder that receives <prefix>-<stamp>/")
    parser.add_argument("--prefix", default="vps")
    args = parser.parse_args()
    target = Target(args)

    folder = pathlib.Path(args.out) / f"{args.prefix}-{time.strftime('%Y%m%d-%H%M%S')}"
    folder.mkdir(parents=True)
    database = snapshot(target, folder)
    files = config_archive(target, folder)
    inventory(target, folder)
    (folder / "info.json").write_text(json.dumps({"database": database, "config": files}, indent=1), encoding="utf-8")

    server, local = database["server"], database["local"]
    print("folder:", folder)
    print(f"database: {local['size']} B, sha256 {local['sha256'][:16]}..., same as on the server")
    print("integrity:", "server", server["integrity"], "/ copy", local["integrity"])
    print("rows:", ", ".join(f"{name} {count}" for name, count in local["rows"].items()))
    if local["rows"] != server["rows"] or local["integrity"] != "ok":
        sys.exit("COPY DIFFERS FROM THE SERVER: do not trust this backup")
    print("config.tar.gz:")
    for line in files:
        print("  " + line)
    print("inventory.txt written. Backup checked.")


if __name__ == "__main__":
    main()
