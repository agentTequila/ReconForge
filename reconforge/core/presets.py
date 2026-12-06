"""YAML presets: named, stackable scan configurations.

Built-ins ship in reconforge/data/presets/. User presets in
~/.config/reconforge/presets/ (or %APPDATA%\\reconforge\\presets on
Windows) override built-ins by name. An empty `modules` list means
"all modules for the profile" (today's behaviour).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

_BUILTIN_DIR = Path(__file__).resolve().parent.parent / "data" / "presets"


def user_preset_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg) / "reconforge" / "presets"
    if os.name == "nt":
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
        return base / "reconforge" / "presets"
    return Path.home() / ".config" / "reconforge" / "presets"


@dataclass(frozen=True)
class Preset:
    name: str
    description: str = ""
    profile: str = "passive"
    modules: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    config: dict = field(default_factory=dict)


def _load_file(path: Path) -> Preset:
    import yaml

    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    name = str(raw.get("name") or path.stem)
    return Preset(
        name=name,
        description=str(raw.get("description", "") or ""),
        profile=str(raw.get("profile", "passive") or "passive"),
        modules=tuple(str(m) for m in raw.get("modules", []) or []),
        exclude=tuple(str(m) for m in raw.get("exclude", []) or []),
        config=dict(raw.get("config", {}) or {}),
    )


def builtin_preset_names() -> list[str]:
    if not _BUILTIN_DIR.exists():
        return []
    return sorted(p.stem for p in _BUILTIN_DIR.glob("*.yml"))


def load_preset(name: str, user_dir: Path | None = None) -> Preset:
    if name is None or not str(name).strip():
        raise ValueError("empty preset name")
    key = str(name).strip()
    base = Path(user_dir) if user_dir is not None else user_preset_dir()
    user_file = base / f"{key}.yml"
    if user_file.exists():
        return _load_file(user_file)
    builtin = _BUILTIN_DIR / f"{key}.yml"
    if builtin.exists():
        return _load_file(builtin)
    available = sorted(set(builtin_preset_names()) | {
        p.stem for p in base.glob("*.yml")} if base.exists() else set(builtin_preset_names()))
    raise ValueError(
        f"unknown preset: {key} (available: {', '.join(available) or 'none'})")


def resolve_presets(names: list[str], user_dir: Path | None = None) -> Preset:
    """Stack presets in order: modules union, exclude subtracts at the end,
    profile from the last preset, config merged (later wins)."""
    if not names:
        return Preset(name="")
    presets = [load_preset(n, user_dir=user_dir) for n in names]
    modules: list[str] = []
    exclude: list[str] = []
    config: dict = {}
    for p in presets:
        for m in p.modules:
            if m not in modules:
                modules.append(m)
        for x in p.exclude:
            if x not in exclude:
                exclude.append(x)
        config.update(p.config)
    final_modules = tuple(m for m in modules if m not in set(exclude))
    return Preset(
        name="+".join(p.name for p in presets),
        description=presets[-1].description,
        profile=presets[-1].profile,
        modules=final_modules,
        exclude=tuple(exclude),
        config=config,
    )
