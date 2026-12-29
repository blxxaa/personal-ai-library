"""Initialize a new personal library. Existing paths are never overwritten."""
import argparse
import json
from pathlib import Path

from pkb_core import build_index
from pkb_runtime import DATABASE


def initialize(root: Path) -> None:
    root = root.expanduser().resolve()
    if root.is_relative_to(Path(__file__).resolve().parents[1]):
        raise ValueError("请选择代码仓库之外的新目录")
    root.mkdir(parents=True, exist_ok=False)
    for folder in (".pkb", "vault/00-管理中心", "vault/01-资料档案", "vault/02-主题知识",
                   "vault/03-实践经验", "work/preview", "work/backups", "raw", "inbox"):
        (root / folder).mkdir(parents=True)
    registry = {"schema_version": "0.5-03b", "counters": {"SRC": 0, "KNW": 0, "EXP": 0}, "entries": []}
    (root / ".pkb/id-registry.json").write_text(json.dumps(registry, indent=2), encoding="utf-8")
    result = build_index(root)
    if not result.get("ok"):
        raise RuntimeError(str(result)[:500])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DATABASE)
    args = parser.parse_args()
    try:
        initialize(args.root)
    except FileExistsError:
        parser.error("目录已存在，未覆盖。请选择全新目录。")
    print(args.root.resolve())
