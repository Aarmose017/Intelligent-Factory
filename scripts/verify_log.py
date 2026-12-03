"""Verify the SHA-256 hash chain of a JSONL response log.

    python scripts/verify_log.py [path/to/log.jsonl]

Exits 0 if every chained entry matches its prev_hash and recomputed SHA-256,
or exits 1 naming the exact tampered or missing line.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine.log import LOG, verify_chain


def main():
    args = sys.argv[1:]
    allow_empty = "--allow-empty" in args
    pos = [a for a in args if a != "--allow-empty"]
    target = pathlib.Path(pos[0]) if pos else LOG
    ok, checked, legacy, err = verify_chain(target, require_chained=not allow_empty)
    if not ok:
        print(f"TAMPER DETECTED in {target}: {err}", file=sys.stderr)
        sys.exit(1)
    extra = f" ({legacy} pre-chain legacy line(s) skipped)" if legacy else ""
    print(f"OK: {checked} hash-chained entries verified in {target}{extra}")


if __name__ == "__main__":
    main()
