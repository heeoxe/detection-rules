"""룰 메타데이터 점검 + 가짜 로그 매칭 테스트.

tests/<룰 파일명>/match.jsonl   : 반드시 탐지돼야 하는 이벤트
tests/<룰 파일명>/nomatch.jsonl : 탐지되면 안 되는 이벤트 (오탐 방지)
각 줄의 "_case"는 사람이 읽는 설명이며 평가에서 제외된다.

사용: python tests/run_tests.py
"""
import json
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from sigma_eval import load_rule, matches  # noqa: E402

REQUIRED = ["title", "id", "description", "author", "date", "tags", "logsource", "falsepositives", "level"]


def check_meta(path: Path, raw: dict, seen_ids: set) -> list:
    errs = [f"필수 항목 없음: {k}" for k in REQUIRED if not raw.get(k)]
    try:
        rid = str(uuid.UUID(str(raw.get("id"))))
        if rid in seen_ids:
            errs.append(f"id 중복: {rid}")
        seen_ids.add(rid)
    except ValueError:
        errs.append("id가 UUID 형식이 아님")
    if not any(str(t).startswith("attack.t") for t in raw.get("tags") or []):
        errs.append("ATT&CK 기법 태그(attack.tXXXX) 없음")
    return errs


def load_cases(path: Path) -> list:
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def main() -> int:
    import yaml

    failed, total, seen_ids = 0, 0, set()
    for rule_path in sorted((ROOT / "rules").rglob("*.yml")):
        name = rule_path.stem
        raw = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
        problems = check_meta(rule_path, raw, seen_ids)
        rule = load_rule(str(rule_path))
        tdir = ROOT / "tests" / name
        pos, neg = load_cases(tdir / "match.jsonl"), load_cases(tdir / "nomatch.jsonl")
        if not pos:
            problems.append("match.jsonl 테스트 없음")
        if not neg:
            problems.append("nomatch.jsonl 테스트 없음")

        results = []
        for expect, cases in ((True, pos), (False, neg)):
            for c in cases:
                event = {k: v for k, v in c.items() if k != "_case"}
                got = matches(rule, event)
                total += 1
                ok = got == expect
                results.append((ok, expect, c.get("_case", "")))
                if not ok:
                    failed += 1

        status = "PASS" if not problems and all(r[0] for r in results) else "FAIL"
        print(f"[{status}] {name}  ({sum(r[0] for r in results)}/{len(results)})")
        for p in problems:
            failed += 1
            print(f"    ! {p}")
        for ok, expect, case in results:
            if not ok:
                print(f"    x {'탐지 누락' if expect else '오탐'}: {case}")

    print(f"\n{total}개 케이스, 실패 {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
