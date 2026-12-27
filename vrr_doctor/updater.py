"""Fully manual update checker and safe user-space updater for BC250 VRR Diagnostics.

Never performs network requests unless explicitly invoked by the user.
"""

from __future__ import annotations

import dataclasses
import json
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Optional

from . import __version__

GITHUB_REPO = "mrtsrdrp/bc250-vrr-diagnostics"
REPO_CLONE_URL = f"https://github.com/{GITHUB_REPO}.git"
LATEST_RELEASE_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
RAW_INIT_URL = f"https://raw.githubusercontent.com/{GITHUB_REPO}/main/vrr_doctor/__init__.py"

_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
_INIT_VER_RE = re.compile(r'__version__\s*=\s*["\'](\d+\.\d+\.\d+)["\']')


@dataclasses.dataclass
class UpdateCheckResult:
    current_version: str
    latest_version: str
    update_available: bool
    source: str  # "release" or "main"
    message: str


def parse_semver(text: str) -> Optional[tuple[int, int, int]]:
    m = _SEMVER_RE.match(text.strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _fetch_text(url: str, timeout: int = 10) -> str:
    if not url.startswith("https://"):
        raise ValueError(f"Refusing non-HTTPS URL: {url}")
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"bc250-vrr-diagnostics/{__version__}",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(65536)
    return data.decode("utf-8", errors="replace")


def check_for_updates(current_version: str = __version__, timeout: int = 10) -> UpdateCheckResult:
    """Check GitHub once (HTTPS GET, zero PII) for a newer release or main version."""
    cur_tuple = parse_semver(current_version)
    if cur_tuple is None:
        raise ValueError(f"Invalid local version: {current_version!r}")

    latest_ver: Optional[str] = None
    source = "release"

    # 1. Try latest formal GitHub Release
    try:
        payload = json.loads(_fetch_text(LATEST_RELEASE_URL, timeout=timeout))
        tag = str(payload.get("tag_name", "")).strip()
        if parse_semver(tag) is not None:
            latest_ver = tag.lstrip("v")
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise RuntimeError(f"GitHub API returned HTTP {exc.code}.") from exc
    except (json.JSONDecodeError, KeyError):
        pass

    # 2. Fallback to main branch __version__ if no release tag exists yet
    if latest_ver is None:
        source = "main"
        init_txt = _fetch_text(RAW_INIT_URL, timeout=timeout)
        m = _INIT_VER_RE.search(init_txt)
        if not m:
            raise RuntimeError("Could not parse version from GitHub main branch.")
        latest_ver = m.group(1)

    latest_tuple = parse_semver(latest_ver)
    if latest_tuple is None:
        raise RuntimeError(f"Invalid remote version string: {latest_ver!r}")

    available = latest_tuple > cur_tuple
    if available:
        msg = f"v{current_version} is installed. v{latest_ver} is available to be updated. Would you like to start?"
    else:
        msg = f"v{current_version} is the latest version."

    return UpdateCheckResult(
        current_version=current_version,
        latest_version=latest_ver,
        update_available=available,
        source=source,
        message=msg,
    )


def perform_user_space_update(timeout: int = 120) -> str:
    """Clone latest main from GitHub into a temp dir and run user-space install.sh (no sudo)."""
    git_exe = shutil.which("git")
    if not git_exe:
        raise RuntimeError("git is required to apply updates.")
    bash_exe = shutil.which("bash")
    if not bash_exe:
        raise RuntimeError("bash is required to run install.sh.")

    with tempfile.TemporaryDirectory(prefix="bc250-vrr-update-") as td:
        clone_dir = Path(td) / "repo"
        subprocess.run(
            [git_exe, "clone", "--depth", "1", "--single-branch", "--branch", "main", REPO_CLONE_URL, str(clone_dir)],
            check=True,
            text=True,
            capture_output=True,
            timeout=timeout,
        )
        installer = clone_dir / "install.sh"
        if not installer.is_file() or installer.is_symlink():
            raise RuntimeError("Downloaded repository does not contain a valid regular install.sh.")
        proc = subprocess.run(
            [bash_exe, str(installer)],
            check=True,
            text=True,
            capture_output=True,
            timeout=timeout,
        )
        return proc.stdout.strip()
