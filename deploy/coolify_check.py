"""Compare the Coolify running on the server with the latest release and its published security advisories.

    py -3.12 deploy/coolify_check.py --host root@SERVER --key KEY

Coolify's auto-update is off, so a security fix only lands when someone updates by hand. The daily backup fetch
(deploy/backups.py fetch) appends this check to its log line; a WARNING there also opens its --alert window.
Sources: GitHub releases and repository security advisories of coollabsio/coolify (public API, no token).
"""
import argparse
import json
import re
import urllib.request

from backup import ssh_bytes
from remote import Target, add_target_args

REPO = "https://api.github.com/repos/coollabsio/coolify"
SECURITY_WORDS = re.compile(r"security|vulnerab|CVE-\d|GHSA-", re.IGNORECASE)
PRE_RELEASE_ORDER = {"alpha": 0, "beta": 1, "rc": 2}


def version_key(text: str) -> tuple:
    """4.7.10 > 4.7.10-rc.1 > 4.7.10-beta.436 > 4.7.10-beta.420.6; a leading v is ignored."""
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:-([a-z]+)((?:\.\d+)*))?", text.strip())
    if not match:
        raise ValueError(f"not a Coolify version: {text!r}")
    major, minor, patch, label, numbers = match.groups()
    pre = (3,) if label is None else (PRE_RELEASE_ORDER.get(label, -1), *map(int, filter(None, numbers.split("."))))
    return int(major), int(minor), int(patch), pre


def in_range(version: str, constraints: str) -> bool:
    """GitHub advisory range such as '>= 4.0.0, < 4.1.1' or '<= 4.0.0-beta.434'."""
    key = version_key(version)
    for constraint in filter(None, (part.strip() for part in constraints.split(","))):
        operator, bound = re.fullmatch(r"(>=|<=|>|<|=)?\s*(\S+)", constraint).groups()
        bound_key = version_key(bound)
        ok = {">=": key >= bound_key, "<=": key <= bound_key, ">": key > bound_key, "<": key < bound_key}.get(
            operator, key == bound_key)
        if not ok:
            return False
    return True


def is_patched(version: str, patched: str) -> bool:
    """patched_versions is a bare version ('4.1.1', meaning 4.1.1 and later) or a range ('>= v4.0.0-beta.253')."""
    patched = patched.strip()
    if not patched:
        return False
    return in_range(version, patched if patched[0] in "<>=" else f">= {patched}")


def affecting(advisories: list, version: str) -> list:
    """Advisories whose vulnerable range contains the version and whose patched versions do not (some ranges have no
    upper bound, CVE-2025-22605 for one). An unreadable range counts, to be checked by hand."""
    hits = []
    for advisory in advisories:
        for vulnerability in advisory.get("vulnerabilities") or []:
            constraints = vulnerability.get("vulnerable_version_range") or ""
            try:
                hit = in_range(version, constraints) and not is_patched(version, vulnerability.get("patched_versions") or "")
            except (ValueError, AttributeError):
                hit = True
            if hit:
                hits.append(f"{advisory['ghsa_id']} ({advisory.get('severity')})")
                break
    return hits


def newer_releases(releases: list, version: str) -> list:
    """Stable releases above the version, newest first, with a * when their notes mention security."""
    found = []
    for release in releases:
        if release.get("draft") or release.get("prerelease"):
            continue
        try:
            newer = version_key(release["tag_name"]) > version_key(version)
        except ValueError:
            continue
        if newer:
            found.append((version_key(release["tag_name"]),
                          release["tag_name"] + ("*" if SECURITY_WORDS.search(release.get("body") or "") else "")))
    return [name for _, name in sorted(found, reverse=True)]


def summarize(version: str, releases: list, advisories: list) -> str:
    newer = newer_releases(releases, version)
    hits = affecting(advisories, version)
    text = f"coolify {version}: " + (f"newer {', '.join(newer)} (* = security in notes)" if newer else "latest")
    if hits:
        text += f"; advisories for this version: {', '.join(hits)}"
    if newer or hits:
        text += " -- WARNING: update Coolify by hand (auto-update is off)"
    return text


def github(path: str, pages: int = 1) -> list:
    items = []
    for page in range(1, pages + 1):
        request = urllib.request.Request(f"{REPO}/{path}{'&' if '?' in path else '?'}per_page=100&page={page}",
                                         headers={"Accept": "application/vnd.github+json", "User-Agent": "splatoon-backups"})
        with urllib.request.urlopen(request, timeout=20) as response:
            batch = json.load(response)
        items += batch
        if len(batch) < 100:
            break
    return items


def installed_version(target: Target) -> str:
    result = ssh_bytes(target, "docker inspect -f '{{.Config.Image}}' coolify")
    if result.returncode != 0:
        raise RuntimeError("no coolify container on the server")
    return result.stdout.decode().strip().rsplit(":", 1)[-1]


def check(target: Target) -> str:
    """One line for the backup log; network or server trouble gives a 'skipped' line, never an exception."""
    try:
        return summarize(installed_version(target), github("releases"), github("security-advisories", pages=5))
    except Exception as error:   # the backup fetch must not fail because of this check
        return f"coolify check skipped: {error}"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    add_target_args(parser)
    print(check(Target(parser.parse_args())))


if __name__ == "__main__":
    main()
