"""Publish the key directory on the researcher's GitHub Pages site with the gh CLI.

GitHub serves https://<user>.github.io from the repository <user>/<user>.github.io,
so the directory ends up at https://<user>.github.io/.well-known/http-message-signatures-directory.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path

from .keys import DIRECTORY_PATH

Runner = Callable[..., subprocess.CompletedProcess]


def _run(*args: str, cwd: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(list(args), cwd=cwd, check=check, capture_output=True, text=True)


def gh_user(run: Runner = _run) -> str | None:
    if shutil.which("gh") is None and run is _run:
        return None
    r = run("gh", "api", "user", "--jq", ".login", check=False)
    login = (r.stdout or "").strip()
    return login or None


def write_site(folder: Path, directory: dict) -> Path:
    target = folder / DIRECTORY_PATH.lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(directory, indent=2) + "\n")
    (folder / ".nojekyll").touch()
    return target


def publish_github_pages(user: str, directory: dict, run: Runner = _run) -> str:
    """Create or update <user>/<user>.github.io with the directory. Returns the agent origin."""
    repo = f"{user}/{user}.github.io"
    exists = run("gh", "repo", "view", repo, "--json", "name", check=False).returncode == 0
    with tempfile.TemporaryDirectory() as tmp:
        work = str(Path(tmp) / "site")
        if exists:
            run("gh", "repo", "clone", repo, work, "--", "--depth", "1")
        else:
            run("gh", "repo", "create", repo, "--public", "--description", "huntsig key directory")
            Path(work).mkdir()
            run("git", "init", "-q", "-b", "main", cwd=work)
            run("git", "remote", "add", "origin", f"https://github.com/{repo}.git", cwd=work)
        write_site(Path(work), directory)
        run("git", "add", "-A", cwd=work)
        staged = run("git", "diff", "--cached", "--quiet", cwd=work, check=False).returncode != 0
        if staged:
            run("git", "commit", "-q", "-m", "Publish huntsig key directory", cwd=work)
            run("git", "push", "-q", "-u", "origin", "HEAD", cwd=work)
    return f"https://{user.lower()}.github.io"
