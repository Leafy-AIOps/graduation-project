"""
조치 상한 정책 (escalation policy, #122).

LLM 이 저위협·비파괴 상황에서 ISOLATE·RESTART·RECREATE 같은 고위험 조치를 고르는 과잉대응을 파서 단계에서
막는다. 상한의 근거는 LLM 이 쓴 값이 아니라 pipeline 이 관측 입력에서 결정적으로 계산한 신호
(prompt/builder_v2.evidence_profile)다 — LLM 의 threat_level 정확도(0.2)로는 LLM 자신의 위협도를 상한 근거로
쓸 수 없기 때문이다. 시나리오 이름·정답은 모른다.

걸리면 NOTIFY 로 낮추고 사람에게 넘긴다. NONE 으로 바꾸지 않는다(판단을 지운 것이 아니라 보류한 것).
낮추기 전 조치는 proposed_action 에, 사유는 cap_reason 에 남긴다. 분석 자체는 유효하다.

규칙 (차례로 검사, 하나라도 걸리면 끝):
  1 benign_class_caps_action           incident_class=benign 인데 NONE·NOTIFY 밖의 조치
  2 low_threat_caps_action             threat_level=low 인데 NONE·NOTIFY 밖의 조치
  3 isolate_requires_outbound_evidence ISOLATE·PAUSE 인데 컨테이너 자신의 수상한 outbound 증거가 없음
  4 restart_requires_degradation_evidence RESTART·RECREATE·ROLLBACK 인데 서비스 실패·저하 증거가 없음
  5 lock_requires_auth_failure_evidence   LOCK_ACCOUNT 인데 반복된 로그인 실패 증거가 없음
  6 throttle_requires_resource_pressure   THROTTLE 인데 대상의 CPU·메모리 압박 증거가 없음
1·2 는 LLM 출력만 보므로 항상 적용한다. 3~6 은 evidence_profile 이 있을 때만(legacy 프롬프트·옛 픽스처는 None).
3~6 은 LLM 출력과 무관하게 신호만으로 정해지므로 SIGNAL_REQUIREMENTS 한 표로 두고, builder 의 신호 게이트
(unsupported_actions: 성립하지 않는 조치를 프롬프트·출력 스키마에서 미리 뺀다)와 같이 쓴다.
신호가 "모름"(수집 실패)이면 거짓이라 고위험 조치는 NOTIFY 로 떨어진다 — 증거가 없을 때 사람에게 넘기는 것이 맞고,
과소대응 지표로 드러나므로 숨겨지지 않는다.

KILL_SESSIONS 는 상한을 두지 않는다 (호스트 DB 연결 정리, 대상 종류로만 정해진다). LOCK_ACCOUNT 는 12-03 측정에서
로그인 성공 줄에 보인 계정을 잠그는 오판이 나와 규칙 5 를 뒀다. THROTTLE 은 되돌릴 수 있어 처음에는 상한을 두지
않았지만, 다른 조치를 막으면 근거 없는 THROTTLE 로 몰리는 것이 12-03 측정에서 보여 규칙 6 을 뒀다.
"""

from __future__ import annotations

from schemas.actions import NO_TARGET_ACTIONS

# builder 가 계산해 넘기는 관측 신호 이름. 전부 bool.
EVIDENCE_SIGNALS = ("service_degraded", "outbound_suspicious", "resource_pressure", "auth_failures",
                    "dependency_failure")

ISOLATING_ACTIONS = ("ISOLATE", "PAUSE")
RESTARTING_ACTIONS = ("RESTART", "RECREATE", "ROLLBACK")

# (필요한 신호, 그 신호가 꺼져 있으면 성립하지 않는 조치, 상한 사유) — 규칙 3~6
SIGNAL_REQUIREMENTS = (
    ("outbound_suspicious", ISOLATING_ACTIONS, "isolate_requires_outbound_evidence"),
    ("service_degraded", RESTARTING_ACTIONS, "restart_requires_degradation_evidence"),
    ("auth_failures", ("LOCK_ACCOUNT",), "lock_requires_auth_failure_evidence"),
    ("resource_pressure", ("THROTTLE",), "throttle_requires_resource_pressure"),
)
CAP_REASONS = ("benign_class_caps_action", "low_threat_caps_action") + tuple(r for _, _, r in SIGNAL_REQUIREMENTS)


def unsupported_actions(evidence_profile: dict | None) -> tuple:
    """관측 신호만으로 상한에 걸릴 조치 (규칙 3~6). evidence_profile 이 None 이면 ()."""
    if evidence_profile is None:
        return ()
    return tuple(a for signal, actions, _ in SIGNAL_REQUIREMENTS if not evidence_profile.get(signal) for a in actions)


def cap_reason(action: str, incident_class: str, threat_level: str, evidence_profile: dict | None) -> str | None:
    """상한에 걸리는 사유 코드. 걸리지 않으면 None."""
    if action in NO_TARGET_ACTIONS:
        return None
    if incident_class == "benign":
        return "benign_class_caps_action"
    if threat_level == "low":
        return "low_threat_caps_action"
    if evidence_profile is None:
        return None
    for signal, actions, reason in SIGNAL_REQUIREMENTS:
        if action in actions and not evidence_profile.get(signal):
            return reason
    return None


def apply_cap(result, evidence_profile: dict | None):
    """
    대상 검증을 통과한 1차 조치 LLMAnalysisResult -> 상한이 반영된 결과 (예외 없음).
    NOTIFY 는 대상을 갖지 않으므로 action_targets·target_evidence 를 비운다. target_validation 은 대상 검증
    결과 그대로 둔다(대상은 맞았고 조치만 보류한 것이라, 채점의 대상 지표가 계속 계산된다).
    """
    reason = cap_reason(result.action_type, result.incident_class, result.threat_level, evidence_profile)
    if reason is None:
        return result
    return result.model_copy(update={
        "proposed_action": result.action_type, "action_type": "NOTIFY",
        "action_targets": [], "target_evidence": [], "cap_reason": reason,
    })
