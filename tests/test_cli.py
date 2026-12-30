import json
import subprocess

import pytest

from huntsig import KeyPair, build_directory, cli, publish
from huntsig import config as config_mod
from huntsig.base import Request
from huntsig.sign import Signer


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "HOME", tmp_path / ".huntsig")
    monkeypatch.setattr(cli, "HOME", tmp_path / ".huntsig")
    monkeypatch.setattr(cli, "gh_user", lambda: None)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_init_without_gh_writes_everything(home, capsys):
    rc = cli.main(["init", "--identity", "hackerone:zwanski", "--agent", "https://zwanski2019.github.io"])
    assert rc == 0
    cfg = config_mod.Config.load()
    assert cfg.agent == "https://zwanski2019.github.io" and cfg.primary == ("hackerone", "zwanski")
    d = json.loads((home / "huntsig-site/.well-known/http-message-signatures-directory").read_text())
    assert d["huntsig"]["identities"] == [{"platform": "hackerone", "handle": "zwanski"}]
    assert (home / "huntsig-site/.nojekyll").exists()
    assert oct((home / ".huntsig/key.pem").stat().st_mode & 0o777) == "0o600"
    # running again keeps the key
    keyid = KeyPair.load(home / ".huntsig/key.pem").keyid
    cli.main(["init", "--identity", "hackerone:zwanski", "--agent", "https://zwanski2019.github.io"])
    assert KeyPair.load(home / ".huntsig/key.pem").keyid == keyid


def test_curl_dry_run_and_check_round_trip(home, capsys, monkeypatch):
    cli.main(["init", "--identity", "hackerone:zwanski", "--agent", "https://zwanski2019.github.io"])
    capsys.readouterr()
    assert cli.main(["curl", "--dry-run", "-X", "POST", "-d", "a=1", "https://app.acme.example/x?y=1"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("curl -H") and "Signature-Input" in out and "https://app.acme.example/x?y=1" in out
    assert cli._curl_target(["-d", "a=1", "https://h/x"]) == ("POST", "https://h/x")
    assert cli._curl_target(["-I", "https://h/x"]) == ("HEAD", "https://h/x")

    # program side: paste a raw request into `huntsig check`
    cfg = config_mod.Config.load()
    key = KeyPair.load(cfg.key_path)
    req = Request.make("GET", "https://app.acme.example/api?id=1", {"Host": "app.acme.example"})
    Signer(key, cfg.agent, "hackerone", "zwanski").sign(req, {"program": "acme", "rule": "*.acme.example"})
    raw = "GET /api?id=1 HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in req.headers.items()) + "\r\n"
    (home / "req.txt").write_text(raw)
    directory = build_directory([key], [{"platform": "hackerone", "handle": "zwanski"}])
    monkeypatch.setattr(cli, "_fetch", lambda agent: directory)
    assert cli.main(["check", str(home / "req.txt"), "--trust", cfg.agent]) == 0
    assert "genuine researcher" in capsys.readouterr().out
    tampered = raw.replace("id=1", "id=2")
    (home / "bad.txt").write_text(tampered)
    assert cli.main(["check", str(home / "bad.txt")]) == 1


def test_worker_scaffold(home):
    assert cli.main(["worker", "w", "--trust", "https://zwanski2019.github.io"]) == 0
    assert "verifyHuntsig" in (home / "w/src/index.js").read_text()
    assert 'TRUSTED_AGENTS = "https://zwanski2019.github.io"' in (home / "w/wrangler.toml").read_text()


def test_demo_runs(capsys):
    assert cli.main(["demo"]) == 0
    out = capsys.readouterr().out
    assert out.count("✔") == 1 and out.count("✘") == 4


def test_publish_github_pages_new_repo(tmp_path):
    calls = []

    def run(*args, cwd=None, check=True):
        calls.append(args)
        rc = 1 if args[:3] == ("gh", "repo", "view") or args[:3] == ("git", "diff", "--cached") else 0
        if args[:2] == ("git", "init"):
            pass
        return subprocess.CompletedProcess(args, rc, "", "")

    agent = publish.publish_github_pages("Zwanski2019", {"keys": [], "huntsig": {}}, run=run)
    assert agent == "https://zwanski2019.github.io"
    names = [" ".join(c[:3]) for c in calls]
    assert "gh repo create" in names and "git push -q" in names
    assert ("gh", "repo", "create", "Zwanski2019/Zwanski2019.github.io", "--public", "--description", "huntsig key directory") in calls
