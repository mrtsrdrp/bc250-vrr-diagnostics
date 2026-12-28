"""Fully manual update checker and safe user-space updater for BC250 VRR Diagnostics.

Never performs network requests unless explicitly invoked by the user.
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable, Optional

from . import __version__

GITHUB_REPO = "mrtsrdrp/bc250-vrr-diagnostics"
REPO_CLONE_URL = f"https://github.com/{GITHUB_REPO}.git"
LATEST_RELEASE_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
RAW_INIT_URL = f"https://raw.githubusercontent.com/{GITHUB_REPO}/main/vrr_doctor/__init__.py"

_ALLOWED_HOSTS = frozenset({"api.github.com", "raw.githubusercontent.com", "github.com"})
_MAX_RESPONSE_BYTES = 65536
_SEMVER_RE = re.compile(r"^v?([0-9]+)\.([0-9]+)\.([0-9]+)\Z", re.ASCII)
_INIT_VER_RE = re.compile(r'^__version__\s*=\s*(["\'])([0-9]+\.[0-9]+\.[0-9]+)\1\s*$', re.MULTILINE | re.ASCII)

_MAX_NOTES_CHARS = 2000
_TRUNC_SUFFIX = "\n… (truncated)"
_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_BIDI_CHARS = frozenset(
    {
        "\u061c",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)


def _emit(cb: Optional[Callable[[str], None]], msg: str) -> None:
    if cb is not None:
        cb(msg)


def _sanitize_release_notes(raw_body: str) -> str:
    text = raw_body.replace("\r\n", "\n").replace("\r", "\n")
    text = _ANSI_RE.sub("", text)
    cleaned = "".join(
        ch
        for ch in text
        if ch not in _BIDI_CHARS and (ch in ("\n", "\t") or (ord(ch) >= 0x20 and not (0x7F <= ord(ch) <= 0x9F)))
    ).strip()
    if len(cleaned) > _MAX_NOTES_CHARS:
        keep = _MAX_NOTES_CHARS - len(_TRUNC_SUFFIX)
        cleaned = cleaned[:keep].rstrip() + _TRUNC_SUFFIX
    return cleaned


@dataclasses.dataclass
class UpdateCheckResult:
    current_version: str
    latest_version: str
    update_available: bool
    source: str  # "release" or "main"
    target_ref: str  # tag (e.g. "v0.3.0") for release, or "main"
    message: str
    release_notes: str = ""


def parse_semver(text: str) -> Optional[tuple[int, int, int]]:
    m = _SEMVER_RE.match(text.strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _validate_url(url: str) -> None:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise ValueError(f"Refusing non-HTTPS URL: {url}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Refusing URL with userinfo: {url}")
    if parsed.port not in (None, 443):
        raise ValueError(f"Refusing non-default HTTPS port: {parsed.port!r}")
    if parsed.hostname not in _ALLOWED_HOSTS:
        raise ValueError(f"Refusing disallowed host: {parsed.hostname!r}")


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_url(newurl)
        try:
            fp.read(4096)
        except OSError:
            pass
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch_text(url: str, timeout: int = 10) -> str:
    _validate_url(url)
    host = urllib.parse.urlsplit(url).hostname
    headers = {"User-Agent": f"bc250-vrr-diagnostics/{__version__}"}
    if host == "api.github.com":
        headers["Accept"] = "application/vnd.github+json"

    req = urllib.request.Request(url, headers=headers)
    opener = urllib.request.build_opener(_HttpsOnlyRedirectHandler())
    with opener.open(req, timeout=timeout) as resp:
        _validate_url(resp.geturl())
        data = resp.read(_MAX_RESPONSE_BYTES + 1)
    if len(data) > _MAX_RESPONSE_BYTES:
        raise RuntimeError("Remote response exceeded 64 KiB safety limit.")
    return data.decode("utf-8", errors="replace")


def check_for_updates(
    current_version: str = __version__,
    timeout: int = 10,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> UpdateCheckResult:
    """Check GitHub once (HTTPS GET, zero PII) for a newer release or main version."""
    cur_tuple = parse_semver(current_version)
    if cur_tuple is None:
        raise ValueError(f"Invalid local version: {current_version!r}")

    latest_ver: Optional[str] = None
    source = "release"
    target_ref = "main"
    release_notes = ""

    # 1. Try latest formal GitHub Release
    _emit(progress_cb, "Checking latest GitHub release…")
    try:
        payload = json.loads(_fetch_text(LATEST_RELEASE_URL, timeout=timeout))
        if isinstance(payload, dict):
            tag = str(payload.get("tag_name", "")).strip()
            if parse_semver(tag) is not None:
                latest_ver = tag.lstrip("v")
                target_ref = tag
                raw_body = payload.get("body")
                if isinstance(raw_body, str) and raw_body.strip():
                    release_notes = _sanitize_release_notes(raw_body)
    except urllib.error.HTTPError as exc:
        try:
            exc.close()
        except Exception:
            pass
        if exc.code != 404:
            raise RuntimeError(f"GitHub API returned HTTP {exc.code}.") from exc
    except json.JSONDecodeError:
        pass

    # 2. Fallback to main branch __version__ if no release tag exists yet
    if latest_ver is None:
        _emit(progress_cb, "No release found — checking main branch…")
        source = "main"
        target_ref = "main"
        init_txt = _fetch_text(RAW_INIT_URL, timeout=timeout)
        m = _INIT_VER_RE.search(init_txt)
        if not m:
            raise RuntimeError("Could not parse version from GitHub main branch.")
        latest_ver = m.group(2)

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
        target_ref=target_ref,
        message=msg,
        release_notes=release_notes,
    )


def perform_user_space_update(
    target_ref: str = "main",
    timeout: int = 120,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> str:
    """Clone latest verified ref from GitHub into a temp dir and run user-space install.sh."""
    if os.geteuid() == 0:
        raise RuntimeError("Refusing to run user-space update as root.")
    if target_ref != "main" and _SEMVER_RE.match(target_ref) is None:
        raise ValueError(f"Invalid target ref: {target_ref!r}")

    git_exe = shutil.which("git")
    if not git_exe:
        raise RuntimeError("git is required to apply updates.")
    bash_exe = shutil.which("bash")
    if not bash_exe:
        raise RuntimeError("bash is required to run install.sh.")

    env = os.environ.copy()
    env["GIT_ALLOW_PROTOCOL"] = "https"
    env["GIT_TERMINAL_PROMPT"] = "0"

    with tempfile.TemporaryDirectory(prefix="bc250-vrr-update-") as td:
        clone_dir = Path(td) / "repo"
        _emit(progress_cb, f"Downloading {target_ref} from GitHub…")
        subprocess.run(
            [
                git_exe,
                "-c", "protocol.file.allow=never",
                "-c", "protocol.ext.allow=never",
                "-c", "core.hooksPath=/dev/null",
                "-c", "core.fsmonitor=false",
                "-c", "credential.helper=",
                "clone",
                "--depth", "1",
                "--single-branch",
                "--branch", target_ref,
                "--",
                REPO_CLONE_URL,
                str(clone_dir),
            ],
            check=True,
            text=True,
            capture_output=True,
            timeout=timeout,
            env=env,
        )
        installer = clone_dir / "install.sh"
        if not installer.is_file() or installer.is_symlink():
            raise RuntimeError("Downloaded repository does not contain a valid regular install.sh.")
        _emit(progress_cb, "Installing update (user-space, refreshing icons)…")
        proc = subprocess.run(
            [bash_exe, str(installer)],
            check=True,
            text=True,
            capture_output=True,
            timeout=timeout,
        )
        _emit(progress_cb, "Finalizing update…")
        return proc.stdout.strip()
