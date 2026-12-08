"""Sigma 룰을 JSON 이벤트에 직접 적용해 보는 최소 평가기 (테스트 전용).

pySigma로 룰을 파싱해 조건 트리를 얻고, 트리를 이벤트에 대해 평가한다.
실제 SIEM 백엔드를 대신하는 것이 아니라 "가짜 로그에서 의도대로 걸리는지"를 확인하는 용도.
문자열 비교는 Sigma 기본 규칙대로 대소문자를 구분하지 않는다.
"""
import re
from functools import lru_cache
from pathlib import Path

from sigma.conditions import (ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT,
                              ConditionOR, ConditionValueExpression)
from sigma.rule import SigmaRule
from sigma.types import (SigmaBool, SigmaNull, SigmaNumber, SigmaRegularExpression, SigmaString,
                         SpecialChars)

_MISSING = object()


def get_field(event: dict, field: str):
    """'Parameters.ForwardTo' 같은 점 표기 필드를 중첩 dict에서 찾는다. 평탄화된 키도 허용."""
    if field in event:
        return event[field]
    cur = event
    for part in field.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return _MISSING
        cur = cur[part]
    return cur


def _string_regex(value: SigmaString) -> re.Pattern:
    parts = []
    for p in value.s:
        if p is SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif p is SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        else:
            parts.append(re.escape(str(p)))
    return re.compile("".join(parts), re.IGNORECASE | re.DOTALL)


def _match_value(actual, value) -> bool:
    if isinstance(value, SigmaNull):
        return actual is _MISSING or actual is None
    if actual is _MISSING or actual is None:
        return False
    if isinstance(actual, list):  # 다중 값 필드는 하나라도 맞으면 매치
        return any(_match_value(a, value) for a in actual)
    if isinstance(value, SigmaString):
        return _string_regex(value).fullmatch(str(actual)) is not None
    if isinstance(value, SigmaRegularExpression):
        return re.search(value.regexp, str(actual)) is not None
    if isinstance(value, SigmaNumber):
        try:
            return float(actual) == float(value.number)
        except (TypeError, ValueError):
            return False
    if isinstance(value, SigmaBool):
        return str(actual).lower() == str(value.boolean).lower()
    raise NotImplementedError(f"지원하지 않는 값 타입: {type(value).__name__}")


def _all_strings(obj):
    if isinstance(obj, dict):
        for v in obj.values():
            yield from _all_strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _all_strings(v)
    elif obj is not None:
        yield str(obj)


def _eval(node, event) -> bool:
    if isinstance(node, ConditionAND):
        return all(_eval(a, event) for a in node.args)
    if isinstance(node, ConditionOR):
        return any(_eval(a, event) for a in node.args)
    if isinstance(node, ConditionNOT):
        return not _eval(node.args[0], event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return _match_value(get_field(event, node.field), node.value)
    if isinstance(node, ConditionValueExpression):  # 필드 없는 키워드 검색
        return any(_match_value(s, node.value) for s in _all_strings(event))
    raise NotImplementedError(f"지원하지 않는 조건 노드: {type(node).__name__}")


@lru_cache(maxsize=None)
def load_rule(path: str) -> SigmaRule:
    return SigmaRule.from_yaml(Path(path).read_text(encoding="utf-8"))


def matches(rule: SigmaRule, event: dict) -> bool:
    return any(_eval(c.parse(), event) for c in rule.detection.parsed_condition)
