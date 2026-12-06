"""YAML presets: loading, stacking, user override."""

import pytest

from reconforge.core.presets import (
    builtin_preset_names,
    load_preset,
    resolve_presets,
    user_preset_dir,
)


def _write_preset(path, body):
    path.write_text(body, encoding="utf-8")
    return path


def test_builtin_passive_loads():
    p = load_preset("passive")
    assert p.name == "passive" and p.profile == "passive"


def test_builtin_names_include_core_presets():
    names = builtin_preset_names()
    for n in ("passive", "active", "subdomain-enum", "web", "deep", "monitor"):
        assert n in names


def test_stacking_unions_modules_and_applies_excludes(tmp_path):
    _write_preset(tmp_path / "a.yml",
                  "name: a\nprofile: passive\nmodules: [m.one, m.two]\n")
    _write_preset(tmp_path / "b.yml",
                  "name: b\nprofile: active\nmodules: [m.three]\nexclude: [m.two]\n")
    resolved = resolve_presets(["a", "b"], user_dir=tmp_path)
    assert resolved.modules == ("m.one", "m.three")
    assert resolved.exclude == ("m.two",)
    assert resolved.profile == "active"


def test_unknown_preset_lists_available():
    with pytest.raises(ValueError, match="no-such-preset"):
        load_preset("no-such-preset")


def test_user_preset_overrides_builtin(tmp_path):
    _write_preset(tmp_path / "passive.yml",
                  "name: passive\ndescription: mine\nprofile: passive\nmodules: [only.mine]\n")
    p = load_preset("passive", user_dir=tmp_path)
    assert p.modules == ("only.mine",)


def test_user_preset_dir_shape():
    d = user_preset_dir()
    assert d.name == "presets"
