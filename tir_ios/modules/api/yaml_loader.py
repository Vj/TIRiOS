"""Lightweight JSON/YAML OpenAPI specification loader (uses PyYAML if installed, else built-in YAML subset)."""

import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

from tir_ios.core.exceptions import AcquisitionError


def _parse_scalar(val: str) -> Any:
    s = val.strip()
    if not s or s in {"~", "null", "Null", "NULL"}:
        return None
    if s in {"true", "True", "TRUE"}:
        return True
    if s in {"false", "False", "FALSE"}:
        return False
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return s[1:-1]
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in inner.split(",")]
    try:
        if "." in s:
            return float(s)
        return int(s)
    except ValueError:
        return s


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _parse_simple_yaml(raw_text: str) -> Dict[str, Any]:
    """Parses standard indentation-based OpenAPI YAML documents without external dependencies."""
    tokens: List[Tuple[int, str]] = []
    for raw_line in raw_text.splitlines():
        cleaned = _strip_yaml_comment(raw_line).rstrip()
        if not cleaned.strip() or cleaned.strip() in {"---", "..."}:
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned.strip()))

    if not tokens:
        return {}

    def _parse_block(idx: int, min_indent: int) -> Tuple[Any, int]:
        if idx >= len(tokens):
            return {}, idx
        indent, text = tokens[idx]
        if text.startswith("- "):
            arr: List[Any] = []
            while idx < len(tokens):
                cur_indent, cur_text = tokens[idx]
                if cur_indent < indent or not cur_text.startswith("- "):
                    break
                if cur_indent > indent:
                    break
                after = cur_text[2:].strip()
                if not after:
                    child, idx = _parse_block(idx + 1, cur_indent + 1)
                    arr.append(child)
                elif ":" in after and not after.startswith(("http://", "https://")):
                    k, _, v = after.partition(":")
                    item: Dict[str, Any] = {k.strip().strip("'\""): _parse_scalar(v) if v.strip() else {}}
                    idx += 1
                    if not v.strip() and idx < len(tokens) and tokens[idx][0] > cur_indent:
                        sub, idx = _parse_block(idx, cur_indent + 2)
                        item[k.strip().strip("'\"")] = sub
                    if idx < len(tokens) and tokens[idx][0] > cur_indent and not tokens[idx][1].startswith("- "):
                        extra, idx = _parse_block(idx, cur_indent + 1)
                        if isinstance(extra, dict):
                            item.update(extra)
                    arr.append(item)
                else:
                    arr.append(_parse_scalar(after))
                    idx += 1
            return arr, idx

        mapping: Dict[str, Any] = {}
        while idx < len(tokens):
            cur_indent, cur_text = tokens[idx]
            if cur_indent < min_indent or cur_text.startswith("- "):
                break
            if ":" not in cur_text:
                idx += 1
                continue
            key_raw, _, val_raw = cur_text.partition(":")
            key = key_raw.strip().strip("'\"")
            val_str = val_raw.strip()
            idx += 1
            if val_str:
                mapping[key] = _parse_scalar(val_str)
            elif idx < len(tokens) and tokens[idx][0] > cur_indent:
                child, idx = _parse_block(idx, cur_indent + 1)
                mapping[key] = child
            else:
                mapping[key] = {}
        return mapping, idx

    parsed, _ = _parse_block(0, 0)
    return parsed if isinstance(parsed, dict) else {}


def load_spec_file(spec_path: Path) -> Dict[str, Any]:
    path = Path(spec_path)
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        try:
            import yaml

            data = yaml.safe_load(raw)
            if not isinstance(data, dict):
                raise AcquisitionError(f"YAML spec '{path.name}' did not parse into an object.")
            return data
        except ImportError:
            parsed = _parse_simple_yaml(raw)
            if not parsed:
                raise AcquisitionError(f"Failed to parse YAML OpenAPI specification '{path.name}'.")
            return parsed

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AcquisitionError(f"Invalid JSON OpenAPI specification '{path.name}': {exc}") from exc
    if not isinstance(data, dict):
        raise AcquisitionError(f"JSON spec '{path.name}' must contain a top-level object.")
    return data
