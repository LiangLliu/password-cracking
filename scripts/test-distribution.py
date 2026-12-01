#!/usr/bin/env python3
"""Offline installer and release tests using temporary prefixes and local Git remotes."""
from __future__ import annotations
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent

def run(command, cwd=None, env=None, input=None, check=True):
    return subprocess.run(command, cwd=cwd, env=env, input=input, text=True,
                          capture_output=True, check=check, timeout=60)

class DistributionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="password-distribution-test-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.prefix = self.base / "prefix"
        self.tools = self.base / "tools"
        self.tools.mkdir()
        self.archive = self.base / "release.tar.gz"
        executable = b"#!/bin/sh\nprintf 'password-cracking 9.9.9\\n'\n"
        with tarfile.open(self.archive, "w:gz") as archive:
            member = tarfile.TarInfo("password-cracking")
            member.size = len(executable)
            member.mode = 0o755
            archive.addfile(member, io.BytesIO(executable))
        self.checksum = self.base / "checksum"
        self.checksum.write_text(hashlib.sha256(self.archive.read_bytes()).hexdigest() + "  release.tar.gz\n")
        for program in ["awk", "tr", "sha256sum", "shasum", "tar", "gzip", "mkdir", "mktemp", "install", "mv", "rm", "cp", "cat"]:
            available = shutil.which(program)
            if available:
                (self.tools / program).symlink_to(available)
        self.write_tool("uname", "#!/bin/sh\ncase \"$1\" in -s) echo Linux ;; -m) echo x86_64 ;; esac\n")

    def write_tool(self, name, text):
        path = self.tools / name
        path.write_text(text)
        path.chmod(0o755)

    def download_mock(self, name):
        if name == "curl":
            arguments = """
while [ "$#" -gt 0 ]; do
    case "$1" in
        --output|-o) destination=$2; shift 2 ;;
        --retry) shift 2 ;;
        -*) shift ;;
        *) url=$1; shift ;;
    esac
done
"""
        else:
            arguments = """
while [ "$#" -gt 0 ]; do
    case "$1" in
        -O) destination=$2; shift 2 ;;
        -*) shift ;;
        *) url=$1; shift ;;
    esac
done
"""
        self.write_tool(name, "#!/bin/sh\nset -eu\n" + arguments + """
case "$url" in
    *.sha256)
        [ "${DIST_TEST_MISSING_CHECKSUM:-0}" = 0 ] || exit 22
        cp "$DIST_TEST_CHECKSUM" "$destination" ;;
    *) cp "$DIST_TEST_ARCHIVE" "$destination" ;;
esac
""")

    def install(self, downloader="curl", missing=False):
        self.download_mock(downloader)
        environment = os.environ.copy()
        environment.update({"PATH": str(self.tools), "DIST_TEST_ARCHIVE": str(self.archive),
                            "DIST_TEST_CHECKSUM": str(self.checksum), "DIST_TEST_MISSING_CHECKSUM": str(int(missing))})
        return run(["/bin/sh", str(ROOT / "scripts/install.sh"), "--version", "v9.9.9", "--prefix", str(self.prefix)],
                   env=environment, check=False)

    def test_posix_installer_with_curl(self):
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        installed = self.prefix / "bin/password-cracking"
        self.assertEqual(run([str(installed), "--version"]).stdout.strip(), "password-cracking 9.9.9")

    def test_wget_fallback_also_verifies_checksum(self):
        result = self.install("wget")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.prefix / "bin/password-cracking").is_file())

    def test_missing_checksum_preserves_existing_installation(self):
        installed = self.prefix / "bin/password-cracking"
        installed.parent.mkdir(parents=True)
        installed.write_text("original installation")
        result = self.install(missing=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(installed.read_text(), "original installation")

    def test_checksum_mismatch_does_not_install(self):
        with self.archive.open("ab") as archive:
            archive.write(b"corruption")
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksum mismatch", result.stderr)
        self.assertFalse((self.prefix / "bin/password-cracking").exists())

    def release_fixture(self):
        remote = self.base / "origin.git"
        work = self.base / "work"
        run(["git", "init", "--bare", "-q", str(remote)])
        run(["git", "init", "-b", "main", "-q", str(work)])
        run(["git", "config", "user.name", "Distribution Test"], cwd=work)
        run(["git", "config", "user.email", "test@example.invalid"], cwd=work)
        run(["git", "remote", "add", "origin", str(remote)], cwd=work)
        (work / "src").mkdir()
        (work / "src/main.rs").write_text("fn main() {}\n")
        (work / ".gitignore").write_text("/target\n")
        (work / "Cargo.toml").write_text('[package]\nname = "distribution-test-fixture"\nversion = "0.2.1"\nedition = "2024"\n')
        run(["cargo", "check", "--offline"], cwd=work)
        run(["git", "add", "."], cwd=work)
        run(["git", "commit", "-qm", "initial"], cwd=work)
        run(["git", "tag", "v0.2.1"], cwd=work)
        run(["git", "push", "-q", "origin", "main", "v0.2.1"], cwd=work)
        return remote, work

    def release(self, work):
        environment = os.environ.copy()
        environment["CARGO_NET_OFFLINE"] = "true"
        return run(["bash", str(ROOT / "scripts/release.sh"), "patch"], cwd=work,
                   env=environment, input="y\n", check=False)

    def remote_version(self, remote, ref):
        manifest = run(["git", "--git-dir", str(remote), "show", f"{ref}:Cargo.toml"]).stdout
        return re.search(r'^version = "([^"]+)"', manifest, re.MULTILINE)[1]

    def test_release_pushes_branch_and_tag_with_the_same_version(self):
        remote, work = self.release_fixture()
        result = self.release(work)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.remote_version(remote, "refs/heads/main"), "0.2.2")
        self.assertEqual(self.remote_version(remote, "v0.2.2"), "0.2.2")
        self.assertEqual(run(["git", "status", "--porcelain"], cwd=work).stdout, "")

    def test_rejected_tag_does_not_partially_push_branch(self):
        remote, work = self.release_fixture()
        hook = remote / "hooks/update"
        hook.write_text("#!/bin/sh\ncase \"$1\" in refs/tags/v0.2.2) exit 1 ;; esac\n")
        hook.chmod(0o755)
        result = self.release(work)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.remote_version(remote, "refs/heads/main"), "0.2.1")
        missing = run(["git", "--git-dir", str(remote), "rev-parse", "--verify", "refs/tags/v0.2.2"], check=False)
        self.assertNotEqual(missing.returncode, 0)

if __name__ == "__main__":
    unittest.main()
