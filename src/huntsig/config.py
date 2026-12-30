"""~/.huntsig/config.toml: who you are and where your key directory lives."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

HOME = Path(os.environ.get("HUNTSIG_HOME", Path.home() / ".huntsig"))


@dataclass
class Config:
    agent: str
    identities: list[tuple[str, str]] = field(default_factory=list)
    key_path: Path = field(default_factory=lambda: HOME / "key.pem")

    @property
    def primary(self) -> tuple[str, str]:
        return self.identities[0]

    def save(self, path: Path | None = None) -> Path:
        p = path or HOME / "config.toml"
        p.parent.mkdir(parents=True, exist_ok=True)
        lines = [f'agent = "{self.agent}"', f'key = "{self.key_path}"', ""]
        for platform, handle in self.identities:
            lines += ["[[identity]]", f'platform = "{platform}"', f'handle = "{handle}"', ""]
        p.write_text("\n".join(lines))
        return p

    @classmethod
    def load(cls, path: Path | None = None) -> Config:
        p = path or HOME / "config.toml"
        if not p.exists():
            raise FileNotFoundError("no huntsig config yet: run `huntsig init`")
        d = tomllib.loads(p.read_text())
        ids = [(i["platform"], i["handle"]) for i in d.get("identity", [])]
        if not ids:
            raise ValueError(f"{p} lists no identity")
        return cls(agent=d["agent"], identities=ids, key_path=Path(d.get("key", HOME / "key.pem")))
