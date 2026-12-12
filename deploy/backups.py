"""Backups in three places: the server (daily, its own timer), this PC (fetches what it misses), and encrypted mirrors
(a cloud-synced folder, a USB key) that never hold a readable copy.

    py -3.12 deploy/backups.py install --host root@SERVER --key KEY [--apply]   daily timer on the server (dry run by default)
    py -3.12 deploy/backups.py status  --host root@SERVER --key KEY
    py -3.12 deploy/backups.py fetch   --host root@SERVER --key KEY --out DIR [--mirror DIR --key-file F]...
    py -3.12 deploy/backups.py keygen  --key-file F                              key of the encrypted mirrors
    py -3.12 deploy/backups.py decrypt --key-file F FILE.fernet [--to DIR]

fetch downloads every server archive this PC does not have yet, checks it (sha256, database integrity, row counts) and
copies it, encrypted with the key file (Fernet, from the cryptography package), to each --mirror whose drive is present.
Keep a copy of the key file away from this PC (password manager, paper): without it the mirrors cannot be read.
Its log line also says whether the server's Coolify is behind the latest release or hit by an advisory (coolify_check.py).
"""
import argparse
import hashlib
import io
import json
import pathlib
import sqlite3
import sys
import tarfile
import time

import coolify_check
from backup import ssh_bytes
from remote import Target, add_target_args

REMOTE_SCRIPT = "/usr/local/sbin/splatoon-backup"
UNIT = """[Unit]
Description=Splatoon daily backup: accounts database and configuration (deploy/server_backup.py)

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 {script} --db {db} --out {out} --keep {keep}
Nice=10
IOSchedulingClass=idle
"""
TIMER = """[Unit]
Description=Splatoon daily backup

[Timer]
OnCalendar=*-*-* 04:30:00
RandomizedDelaySec=15min
Persistent=true

[Install]
WantedBy=timers.target
"""
SUFFIX = ".fernet"


def install(target: Target, out: str, keep: int, apply: bool) -> None:
    script = (pathlib.Path(__file__).parent / "server_backup.py").read_text(encoding="utf-8")
    unit = UNIT.format(script=REMOTE_SCRIPT, db=target.db, out=out, keep=keep)
    print(f"server: {REMOTE_SCRIPT}, splatoon-backup.service and .timer (daily 04:30, missed runs done at boot), "
          f"archives in {out} (root only, last {keep} kept). The game server is not touched.")
    if not apply:
        print(unit + "\n" + TIMER + "Dry run only: nothing changed. --apply installs, enables the timer and runs one backup now.")
        return
    target.ssh(f"cat > {REMOTE_SCRIPT} && chmod 700 {REMOTE_SCRIPT}", stdin=script)
    target.ssh("cat > /etc/systemd/system/splatoon-backup.service", stdin=unit)
    target.ssh("cat > /etc/systemd/system/splatoon-backup.timer", stdin=TIMER)
    target.ssh("systemctl daemon-reload && systemctl enable --now splatoon-backup.timer && systemctl start splatoon-backup.service")
    status(target, out)


def status(target: Target, out: str) -> None:
    print(target.ssh("systemctl list-timers splatoon-backup.timer --no-pager | head -2; "
                     "journalctl -u splatoon-backup.service -n 3 --no-pager -o cat; "
                     f"ls -l {out} | tail -4", check=False))


def checked(name: str, data: bytes, digest: str) -> dict:
    """Stops when the archive is damaged; returns its info.json."""
    if hashlib.sha256(data).hexdigest() != digest:
        sys.exit(f"{name}: sha256 differs from the server's, transfer damaged")
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        info = json.load(tar.extractfile("info.json"))
        image = bytearray(tar.extractfile("accounts.sqlite3").read())
    image[18:20] = b"\x01\x01"   # in case the copy kept the WAL header, which a memory database cannot open
    database = sqlite3.connect(":memory:")
    database.deserialize(bytes(image))
    rows = {table: database.execute(f'SELECT count(*) FROM "{table}"').fetchone()[0] for table in info["database"]["rows"]}
    if database.execute("PRAGMA integrity_check").fetchone()[0] != "ok" or rows != info["database"]["rows"]:
        sys.exit(f"{name}: database copy damaged ({rows} != {info['database']['rows']})")
    return info


def keep_last(folder: pathlib.Path, pattern: str, keep: int) -> None:
    for old in sorted(folder.glob(pattern))[:-keep]:
        old.unlink()
        pathlib.Path(f"{old}.sha256").unlink(missing_ok=True)


def fernet(key_file: str):
    from cryptography.fernet import Fernet
    return Fernet(pathlib.Path(key_file).read_bytes().strip())


def mirror(archives: list, mirrors: list, key_file: str, keep: int) -> None:
    if mirrors and not key_file:
        sys.exit("--mirror needs --key-file: mirrors only hold encrypted copies")
    for place in map(pathlib.Path, mirrors):
        if not pathlib.Path(place.anchor).exists():
            print(f"mirror {place}: drive absent, skipped")
            continue
        place.mkdir(parents=True, exist_ok=True)
        added = [archive for archive in archives if not (place / (archive.name + SUFFIX)).exists()]
        for archive in added:
            partial = place / (archive.name + SUFFIX + ".partial")
            partial.write_bytes(fernet(key_file).encrypt(archive.read_bytes()))
            partial.replace(place / (archive.name + SUFFIX))
        keep_last(place, "splatoon-*.tar.gz" + SUFFIX, keep)
        print(f"mirror {place}: {len(added)} added, encrypted")


def verify(local: pathlib.Path, mirrors: list, key_file: str) -> None:
    """Each encrypted copy decrypts to the exact archive fetched here; nothing else, in clear, sits in the mirror."""
    problems = 0
    for place in map(pathlib.Path, mirrors):
        files = sorted(p for p in place.rglob("*") if p.is_file())
        foreign = [p.name for p in files if not p.name.endswith(SUFFIX)]
        good = 0
        for copy in (p for p in files if p.name.endswith(SUFFIX)):
            name = copy.name.removesuffix(SUFFIX)
            expected = (local / f"{name}.sha256").read_text().split()[0] if (local / f"{name}.sha256").exists() else None
            actual = hashlib.sha256(fernet(key_file).decrypt(copy.read_bytes())).hexdigest()
            if actual == expected:
                good += 1
            else:
                problems += 1
                print(f"  {copy.name}: decrypts to sha256 {actual[:16]}..., expected {expected and expected[:16]}")
        problems += len(foreign)
        print(f"mirror {place}: {good} encrypted copies identical to the archives here"
              + (f"; NOT ENCRYPTED, remove: {foreign}" if foreign else "; no file in clear"))
    if problems:
        sys.exit(f"{problems} problem(s) in the mirrors")


def fetch(target: Target, out: str, local: pathlib.Path, keep: int, mirrors: list, key_file: str, alert: bool = False,
          dry_run: bool = False) -> None:
    if not dry_run:
        local.mkdir(parents=True, exist_ok=True)
    listing = ssh_bytes(target, f"ls -1 {out}")
    if listing.returncode != 0:
        sys.exit("cannot list the server's backups:\n" + listing.stderr.decode(errors="replace"))
    names = sorted(n for n in listing.stdout.decode().split() if n.startswith("splatoon-") and n.endswith(".tar.gz"))
    missing = [n for n in names if not (local / n).exists()]
    if dry_run:
        print(f"server has {len(names)} archives, {len(missing)} to fetch: {missing}")
        for place in map(pathlib.Path, mirrors):
            print(f"mirror {place}: " + ("encrypted copies go here" if pathlib.Path(place.anchor).exists() else "drive absent, skipped"))
        print("Dry run only: nothing downloaded nor written.")
        return
    for name in missing:
        data = ssh_bytes(target, f"cat {out}/{name}").stdout
        digest = ssh_bytes(target, f"cat {out}/{name}.sha256").stdout.decode().split()[0]
        info = checked(name, data, digest)
        (local / f"{name}.partial").write_bytes(data)
        (local / f"{name}.partial").replace(local / name)
        (local / f"{name}.sha256").write_text(f"{digest}  {name}\n")
        print(f"{name}: ok, " + ", ".join(f"{t} {c}" for t, c in info["database"]["rows"].items())
              + "".join(f"; postgres {db} " + (f"FAILED {pg['error']}" if "error" in pg else ", ".join(f"{t} {c}" for t, c in pg["rows"].items()))
                        for db, pg in info.get("postgres", {}).items()))
    keep_last(local, "splatoon-*.tar.gz", keep)
    mirror(sorted(local.glob("splatoon-*.tar.gz")), mirrors, key_file, keep)
    newest = names[-1] if names else None
    age = (time.time() - time.mktime(time.strptime(newest[9:24], "%Y%m%d-%H%M%S"))) / 3600 if newest else None
    summary = f"{time.strftime('%Y-%m-%d %H:%M')} fetched {len(missing)}, server has {len(names)}, newest {newest}"
    if age is None or age > 36:
        summary += " -- WARNING: no server backup for more than 36 h, check the timer (backups.py status)"
    summary += " | " + coolify_check.check(target)
    note(local, summary, alert and "WARNING" in summary)


def note(local: pathlib.Path, text: str, alert: bool) -> None:
    """fetch.log keeps every run; --alert also shows problems in a window (the scheduled task has no console)."""
    print(text)
    with open(local / "fetch.log", "a", encoding="utf-8") as log:
        log.write(text + "\n")
    if alert and sys.platform == "win32":
        import ctypes
        ctypes.windll.user32.MessageBoxW(0, text, "Splatoon backups", 0x30)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    steps = parser.add_subparsers(dest="step", required=True)
    for name in ("install", "status", "fetch"):
        step = steps.add_parser(name, allow_abbrev=False)   # --key is the SSH key, never short for --key-file
        add_target_args(step)
        step.add_argument("--remote-dir", default="/var/backups/splatoon", help="archives on the server")
        step.add_argument("--keep", type=int, default=30, help="archives kept on the server (install) or here (fetch)")
    steps.choices["install"].add_argument("--apply", action="store_true", help="do it (default: dry run)")
    steps.choices["fetch"].add_argument("--out", required=True, help="folder of the plain archives (never a synced or git folder)")
    steps.choices["fetch"].add_argument("--mirror", action="append", default=[], help="folder that gets encrypted copies (repeatable)")
    steps.choices["fetch"].add_argument("--alert", action="store_true", help="show failures and stale backups in a window")
    steps.choices["fetch"].add_argument("--dry-run", action="store_true", help="list what would be fetched, write nothing")
    check = steps.add_parser("verify", help="each encrypted copy decrypts to the archive fetched here, nothing in clear")
    check.add_argument("--out", required=True, help="folder of the plain archives")
    check.add_argument("--mirror", action="append", required=True, help="mirror to check (repeatable)")
    for name in ("fetch", "keygen", "decrypt", "verify"):
        (steps.choices.get(name) or steps.add_parser(name)).add_argument("--key-file", required=name != "fetch",
                                                                         help="key of the encrypted copies")
    steps.choices["decrypt"].add_argument("file", help="the .fernet file")
    steps.choices["decrypt"].add_argument("--to", default=".", help="folder for the decrypted archive")
    args = parser.parse_args()

    if args.step == "keygen":
        from cryptography.fernet import Fernet
        key = pathlib.Path(args.key_file)
        if key.exists():
            sys.exit(f"{key} exists: never replace a key, the old copies need it")
        key.write_bytes(Fernet.generate_key())
        print(f"key written to {key}. Save a copy away from this PC (password manager, paper), never in a synced folder.")
        return
    if args.step == "decrypt":
        source = pathlib.Path(args.file)
        target = pathlib.Path(args.to) / source.name.removesuffix(SUFFIX)
        target.write_bytes(fernet(args.key_file).decrypt(source.read_bytes()))
        print("decrypted:", target)
        return
    if args.step == "verify":
        verify(pathlib.Path(args.out), args.mirror, args.key_file)
        return

    target = Target(args)
    if args.step == "install":
        install(target, args.remote_dir, args.keep, args.apply)
    elif args.step == "status":
        status(target, args.remote_dir)
    else:
        local = pathlib.Path(args.out)
        try:
            fetch(target, args.remote_dir, local, args.keep, args.mirror, args.key_file, args.alert, args.dry_run)
        except (SystemExit, Exception) as error:
            local.mkdir(parents=True, exist_ok=True)
            note(local, f"{time.strftime('%Y-%m-%d %H:%M')} FAILED: {error}", args.alert)
            raise


if __name__ == "__main__":
    main()
