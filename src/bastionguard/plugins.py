from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

from bastionguard.registry import MODULES, ModuleSpec


def load_plugins(plugins_dir: str | Path) -> list[dict[str, str]]:
    pdir = Path(plugins_dir)
    loaded: list[dict[str, str]] = []
    if not pdir.is_dir():
        return loaded
    for py in sorted(pdir.glob("*.py")):
        if py.name.startswith("_"):
            continue
        spec = importlib.util.spec_from_file_location(f"bastionguard_plugin_{py.stem}", py)
        if spec is None or spec.loader is None:
            continue
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for item in getattr(mod, "REGISTER", []):
            if isinstance(item, ModuleSpec):
                loaded.append(item.to_dict())
    return loaded


def run_self_test() -> dict[str, Any]:
    cats = {m.category for m in MODULES}
    return {
        "ok": len(MODULES) == 100 and len(cats) == 10,
        "modules_registered": len(MODULES),
        "categories": sorted(cats),
    }
