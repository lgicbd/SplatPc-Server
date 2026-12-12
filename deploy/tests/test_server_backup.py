"""server_backup.py: the Postgres dump (docker is faked here).
    py -3 -m unittest discover -s deploy/tests -v
"""
import pathlib
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import server_backup  # noqa: E402


def fake_docker(containers: bytes):
    def run(command, **_):
        if command[:2] == ["docker", "ps"]:
            out = containers
        elif "pg_dump" in command:
            out = b"-- dump\n"
        elif "pg_tables" in command[-1]:
            out = b"friendships\nplayers\n"
        else:
            out = b"3\n" if '"players"' in command[-1] else b"0\n"
        return subprocess.CompletedProcess(command, 0, stdout=out)
    return run


class PostgresDump(unittest.TestCase):
    def test_dump_and_row_counts(self):
        dump, info = server_backup.postgres_dump("postgres-abc:splatrecomp:splatrecomp", run=fake_docker(b"f00d\n"))
        self.assertEqual(b"-- dump\n", dump)
        self.assertEqual({"friendships": 0, "players": 3}, info["rows"])

    def test_no_container_or_two_is_an_error(self):
        for containers in (b"", b"a\nb\n"):
            with self.assertRaises(RuntimeError):
                server_backup.postgres_dump("postgres-abc:db:user", run=fake_docker(containers))


if __name__ == "__main__":
    unittest.main()
