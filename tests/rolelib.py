from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]


def role_dirs() -> list[Path]:
    return sorted(
        path
        for path in (ROOT / "ansible" / "roles").iterdir()
        if path.is_dir()
    )


def galaxy_info(role: Path) -> dict:
    with (role / "meta" / "main.yml").open() as stream:
        return yaml.safe_load(stream)["galaxy_info"]


def role_version(role: Path) -> str:
    with (role / "meta" / "version.yml").open() as stream:
        return yaml.safe_load(stream)["version"]


__all__ = ["ROOT", "role_dirs", "galaxy_info", "role_version"]
