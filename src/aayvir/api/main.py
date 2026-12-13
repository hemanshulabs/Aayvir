"""FastAPI entry point for safety controls and simulated threat analysis."""

from contextlib import asynccontextmanager
import json
from pathlib import Path
import subprocess
import sys
from functools import lru_cache
import re
from tempfile import TemporaryDirectory
from typing import Any
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from aayvir.adaptive.learning import (
    CandidatePolicy,
    classify_bypass,
    recommend_candidate,
)
from aayvir.adaptive.mtd import AliasMapper
from aayvir.adaptive.scenarios import generate_scenario, validate_scenario
from aayvir.adaptive.validation import validate_candidate, validate_candidate_automated
from aayvir.core.config import load_settings
from aayvir.core.engine import analyze_and_simulate
from aayvir.core.safety import EmergencyStopAuditEntry, emergency_stop_manager
from aayvir.dashboard.portal import get_portal_html
from aayvir.defense.policies import load_policies
from aayvir.lab.adapters import HostOnlyLabController
from aayvir.ml.bundle import maybe_auto_fetch_model_bundle
from aayvir.ml.inference import FamilyModelRouter, load_active_versions
from aayvir.reporting.exports import (
    adaptive_bundle_to_json,
    incidents_to_csv,
    incidents_to_json,
    vendor_feedback_to_json,
)
from aayvir.storage.database import make_engine
from aayvir.storage.incidents import IncidentRepository, schema_status
from aayvir.storage.lifecycle import LifecycleRepository

@asynccontextmanager
async def lifespan(_app: FastAPI):
    maybe_auto_fetch_model_bundle()
    yield


app = FastAPI(
    title="AAYVIR",
    version="0.1.0",
    description=(
        "Adaptive AI-Based Vulnerability and Intrusion Response "
        "(Simulation-First Prototype)"
    ),
    lifespan=lifespan,
)


REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


@app.middleware("http")
async def attach_request_id(request: Request, call_next):
    supplied = request.headers.get("X-Request-ID", "")
    request_id = supplied if REQUEST_ID_PATTERN.fullmatch(supplied) else f"REQ-{uuid4().hex[:16]}"
    request.state.request_id = request_id
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    return response


def record_audit(
    repository: LifecycleRepository,
    request: Request,
    *,
    event_type: str,
    entity_type: str,
    entity_id: str,
    details: dict | None = None,
) -> dict:
    return repository.save_audit(
        audit_id=f"AUD-{uuid4().hex[:12].upper()}",
        request_id=request.state.request_id,
        event_type=event_type,
        entity_type=entity_type,
        entity_id=entity_id,
        details=details,
    )


class StopRequest(BaseModel):
    reason: str = Field(
        min_length=3, description="Operational reason for triggering emergency stop"
    )
    operator: str = Field(default="api_user", description="Operator identity initiating the stop")
    details: dict[str, Any] = Field(default_factory=dict)


class ResumeRequest(BaseModel):
    reason: str = Field(
        min_length=3, description="Operational reason for resuming operations"
    )
    operator: str = Field(
        default="api_user", description="Operator identity authorizing resumption"
    )
    details: dict[str, Any] = Field(default_factory=dict)


class AnalyzeRequest(BaseModel):
    features: dict[str, float]
    asset_criticality: int = Field(default=50, ge=0, le=100)
    behavior_indicators: int = Field(default=0, ge=0, le=20)
    force_simulated_bypass: bool = False


class ScenarioRunRequest(BaseModel):
    family: str
    base_features: dict[str, float]
    target: str = "127.0.0.1"
    duration_seconds: int = Field(default=5, ge=1, le=30)
    variation_ratio: float = Field(default=0.1, ge=0, le=0.25)
    seed: int = 42
    asset_criticality: int = Field(default=50, ge=0, le=100)
    behavior_indicators: int = Field(default=0, ge=0, le=20)
    force_simulated_bypass: bool = False


class ScenarioBatchRequest(BaseModel):
    scenarios: list[ScenarioRunRequest] = Field(min_length=1)


class ScenarioReplayRequest(BaseModel):
    asset_criticality: int = Field(default=50, ge=0, le=100)
    behavior_indicators: int = Field(default=0, ge=0, le=20)
    force_simulated_bypass: bool = False


class CandidateValidationRequest(BaseModel):
    bypass_retest_blocked: bool
    benign_cases_tested: int = Field(ge=0)
    benign_false_positives: int = Field(ge=0)
    service_continuity_passed: bool
    safety_checks_passed: bool
    max_false_positive_rate: float = Field(default=0.05, ge=0, le=1)


class PolicyChangeRequest(BaseModel):
    operator: str = Field(min_length=3)
    confirmation: str


class CandidateReviseRequest(BaseModel):
    actions: list[str] | None = None
    severities: list[str] | None = None
    rationale: str | None = None
    operator: str = Field(default="operator", min_length=2)


class RetentionPreviewRequest(BaseModel):
    older_than_days: int | None = Field(default=30, ge=0)
    cutoff_date: str | None = None


class RetentionPruneRequest(BaseModel):
    confirmation: str
    operator: str = Field(min_length=2)
    older_than_days: int | None = Field(default=30, ge=0)
    cutoff_date: str | None = None
    reason: str = "Operator authorized retention pruning"


def effective_policies(repository: LifecycleRepository) -> list[dict]:
    """Prefer validated lab policy versions, then fall back to configured baselines."""
    return [*repository.active_policies(), *load_policies()]


def get_model_router() -> FamilyModelRouter:
    try:
        versions = load_active_versions()
        threshold = load_settings().models.confidence_threshold
        return load_model_router(tuple(sorted(versions.items())), threshold)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(status_code=503, detail=f"Development models unavailable. {exc}") from exc


@lru_cache(maxsize=1)
def load_model_router(versions: tuple[tuple[str, str], ...], threshold: float) -> FamilyModelRouter:
    return FamilyModelRouter(dict(versions), confidence_threshold=threshold)


@lru_cache(maxsize=1)
def get_incident_repository() -> IncidentRepository:
    settings = load_settings()
    repository = IncidentRepository(make_engine(settings.storage.database_url))
    repository.initialize()
    return repository


@lru_cache(maxsize=1)
def get_lifecycle_repository() -> LifecycleRepository:
    settings = load_settings()
    repository = LifecycleRepository(make_engine(settings.storage.database_url))
    repository.initialize()
    return repository


@lru_cache(maxsize=1)
def get_alias_mapper() -> AliasMapper:
    settings = load_settings()
    return AliasMapper("trusted-aayvir-core", alias_prefix=settings.mtd.alias_prefix)


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    """Interactive single-page web testing portal for AAYVIR."""
    return HTMLResponse(get_portal_html())


@app.get("/health")
def health() -> dict[str, Any]:
    """Health check reflecting runtime mode and emergency stop status."""
    status = emergency_stop_manager.get_status()
    return {
        "status": "ok",
        "mode": "simulation-only",
        "emergency_stop": status["engaged"],
        "safety_status": status["status_label"],
    }


@app.get("/api/safety/status")
def get_safety_status() -> dict[str, Any]:
    """Expose the visible status of the global emergency stop."""
    return emergency_stop_manager.get_status()


@app.post("/api/safety/emergency-stop", response_model=EmergencyStopAuditEntry)
def engage_emergency_stop(
    req: StopRequest,
    request: Request,
    repository: LifecycleRepository = Depends(get_lifecycle_repository),
) -> EmergencyStopAuditEntry:
    """Trigger global emergency stop to immediately block scenario execution."""
    entry = emergency_stop_manager.engage(
        reason=req.reason,
        operator=req.operator,
        details=req.details,
    )
    record_audit(
        repository,
        request,
        event_type="emergency_stop_engaged",
        entity_type="safety_transition",
        entity_id=entry.entry_id,
        details={"operator": entry.operator, "reason": entry.reason},
    )
    return entry


@app.post("/api/safety/resume", response_model=EmergencyStopAuditEntry)
def resume_operations(
    req: ResumeRequest,
    request: Request,
    repository: LifecycleRepository = Depends(get_lifecycle_repository),
) -> EmergencyStopAuditEntry:
    """Disengage emergency stop and resume normal operational mode."""
    if not emergency_stop_manager.is_engaged():
        raise HTTPException(status_code=400, detail="Emergency stop is not currently engaged.")
    entry = emergency_stop_manager.disengage(
        reason=req.reason,
        operator=req.operator,
        details=req.details,
    )
    record_audit(
        repository,
        request,
        event_type="operations_resumed",
        entity_type="safety_transition",
        entity_id=entry.entry_id,
        details={"operator": entry.operator, "reason": entry.reason},
    )
    return entry


@app.get("/api/safety/audit", response_model=list[EmergencyStopAuditEntry])
def get_safety_audit(limit: int = 50) -> list[EmergencyStopAuditEntry]:
    """Return audit log of safety stop and resume events."""
    return emergency_stop_manager.get_audit_log(limit=limit)


@app.get("/api/models/status")
def get_models_status() -> dict[str, Any]:
    try:
        router = get_model_router()
        versions = {family: metadata["version"] for family, (_, metadata) in router.models.items()}
    except HTTPException as exc:
        return {"ready": False, "active_versions": {}, "detail": exc.detail}
    return {"ready": True, "active_versions": versions, "loaded_families": sorted(router.models)}


@app.get("/api/models/benchmark")
def get_model_benchmark() -> list[dict]:
    report_path = Path(load_settings().paths.reports) / "development_models.json"
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=503, detail="Development benchmark report unavailable.") from exc
    model_status = get_models_status()
    versions = model_status["active_versions"]
    return [
        {
            "family": family,
            "algorithm": entry["selected_algorithm"],
            "dataset": entry["dataset_id"],
            "external_dataset": external.get("dataset_id"),
            "test_f1": entry["test_metrics"]["f1"],
            "external_f1": external.get("metrics", {}).get("f1"),
            "gate_passed": entry["activation"]["accepted"],
            "version": entry["version"],
            "loaded": versions.get(family) == entry["version"],
            "trained_at": entry["trained_at"],
        }
        for family, entry in report.items()
        for external in [entry.get("external_evaluation") or {}]
    ]


@app.get("/api/system/schema")
def get_schema_status(
    repository: IncidentRepository = Depends(get_incident_repository),
) -> dict:
    return schema_status(repository.engine)


@app.post("/api/analyze")
def analyze_event(
    payload: AnalyzeRequest,
    request: Request,
    router: FamilyModelRouter = Depends(get_model_router),
    repository: IncidentRepository = Depends(get_incident_repository),
    lifecycle: LifecycleRepository = Depends(get_lifecycle_repository),
) -> dict[str, Any]:
    if emergency_stop_manager.is_engaged():
        raise HTTPException(status_code=423, detail="Emergency stop is engaged; analysis is halted")
    settings = load_settings()
    try:
        incident = analyze_and_simulate(
            payload.features,
            router=router,
            policies=effective_policies(lifecycle),
            asset_criticality=payload.asset_criticality,
            behavior_indicators=payload.behavior_indicators,
            severity_thresholds=settings.severity.thresholds,
            risk_config_version=settings.severity.version,
            force_bypass=payload.force_simulated_bypass,
            allowed_targets=set(settings.safety.allowed_targets),
        )
    except (ValueError, LookupError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    stored = repository.save(incident)
    stored["control_actions"] = lifecycle.save_control_actions(incident)
    record_audit(
        lifecycle,
        request,
        event_type="incident_analyzed",
        entity_type="incident",
        entity_id=incident.incident_id,
        details={
            "family": incident.event.family,
            "severity": incident.event.severity.value,
            "outcome": incident.outcome.value,
            "policy_id": incident.policy_id,
            "control_action_ids": [item["action_id"] for item in stored["control_actions"]],
        },
    )
    return stored


def _prepare_scenario(request: ScenarioRunRequest, settings, replay_of: str | None = None):
    if request.family not in settings.models.families:
        raise ValueError("Unknown configured attack family")
    if request.duration_seconds > settings.safety.max_scenario_duration_seconds:
        raise ValueError("Scenario exceeds configured duration limit")
    scenario = generate_scenario(
        request.family,
        request.base_features,
        target=request.target,
        duration_seconds=request.duration_seconds,
        variation_ratio=request.variation_ratio,
        seed=request.seed,
        replay_of=replay_of,
    )
    validate_scenario(scenario, set(settings.safety.allowed_targets))
    return scenario


def _execute_prepared_scenario(
    scenario,
    payload: ScenarioRunRequest,
    *,
    settings,
    router,
    incidents: IncidentRepository,
    lifecycle: LifecycleRepository,
    alias_mapper: AliasMapper,
    request: Request,
) -> dict[str, Any]:
    incident = analyze_and_simulate(
        scenario.simulated_features,
        router=router,
        policies=effective_policies(lifecycle),
        asset_criticality=payload.asset_criticality,
        behavior_indicators=payload.behavior_indicators,
        severity_thresholds=settings.severity.thresholds,
        risk_config_version=settings.severity.version,
        force_bypass=payload.force_simulated_bypass,
        target=scenario.target,
        duration_seconds=scenario.duration_seconds,
        allowed_targets=set(settings.safety.allowed_targets),
    )
    stored_incident = incidents.save(incident)
    stored_incident["control_actions"] = lifecycle.save_control_actions(incident)
    stored_scenario = lifecycle.save_scenario(scenario, incident)
    learning = None
    if incident.outcome.value == "bypassed":
        case = classify_bypass(incident)
        candidate = recommend_candidate(case, incident.actions)
        learning = lifecycle.save_learning_case(case, candidate)

    rotation = None
    if settings.mtd.enabled:
        audit = alias_mapper.rotate_for_risk(
            incident.event.severity,
            trigger=incident.incident_id,
            rotate_on=set(settings.mtd.rotate_on_severity),
        )
        if audit:
            rotation = lifecycle.save_mtd_rotation(audit)
    record_audit(
        lifecycle,
        request,
        event_type="scenario_completed",
        entity_type="incident",
        entity_id=incident.incident_id,
        details={
            "scenario_id": scenario.scenario_id,
            "incident_id": incident.incident_id,
            "outcome": incident.outcome.value,
            "learning_case_id": learning["case"]["case_id"] if learning else None,
            "mtd_rotation_id": rotation["rotation_id"] if rotation else None,
            "replay_of": scenario.replay_of,
            "control_action_ids": [
                item["action_id"] for item in stored_incident["control_actions"]
            ],
        },
    )
    return {
        "scenario": stored_scenario,
        "incident": stored_incident,
        "learning": learning,
        "mtd_rotation": rotation,
        "safety_boundary": "feature-level simulation only; no network traffic emitted",
    }


@app.post("/api/scenarios/run")
def run_scenario(
    payload: ScenarioRunRequest,
    request: Request,
    router: FamilyModelRouter = Depends(get_model_router),
    incidents: IncidentRepository = Depends(get_incident_repository),
    lifecycle: LifecycleRepository = Depends(get_lifecycle_repository),
    alias_mapper: AliasMapper = Depends(get_alias_mapper),
) -> dict[str, Any]:
    """Run a bounded feature variation through the simulated closed loop."""
    settings = load_settings()
    try:
        scenario = _prepare_scenario(payload, settings)
        return _execute_prepared_scenario(
            scenario,
            payload,
            settings=settings,
            router=router,
            incidents=incidents,
            lifecycle=lifecycle,
            alias_mapper=alias_mapper,
            request=request,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=423, detail=str(exc)) from exc
    except (ValueError, LookupError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/scenarios/batch")
def run_scenario_batch(
    payload: ScenarioBatchRequest,
    request: Request,
    router: FamilyModelRouter = Depends(get_model_router),
    incidents: IncidentRepository = Depends(get_incident_repository),
    lifecycle: LifecycleRepository = Depends(get_lifecycle_repository),
    alias_mapper: AliasMapper = Depends(get_alias_mapper),
) -> dict[str, Any]:
    """Preflight and run a bounded batch sequentially in simulation."""
    settings = load_settings()
    if len(payload.scenarios) > settings.safety.max_scenarios_per_batch:
        raise HTTPException(status_code=422, detail="Scenario batch exceeds configured limit")
    try:
        prepared = [_prepare_scenario(item, settings) for item in payload.scenarios]
        results = [
            _execute_prepared_scenario(
                scenario,
                item,
                settings=settings,
                router=router,
                incidents=incidents,
                lifecycle=lifecycle,
                alias_mapper=alias_mapper,
                request=request,
            )
            for scenario, item in zip(prepared, payload.scenarios, strict=True)
        ]
    except RuntimeError as exc:
        raise HTTPException(status_code=423, detail=str(exc)) from exc
    except (ValueError, LookupError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"count": len(results), "results": results, "mode": "sequential_simulation"}


@app.get("/api/learning-cases")
def list_learning_cases(
    family: str | None = None,
    weakness: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    repository: LifecycleRepository = Depends(get_lifecycle_repository),
) -> list[dict]:
    return repository.list_learning_cases(family=family, weakness=weakness, limit=limit)


@app.get("/api/scenarios")
def list_scenarios(
    family: str | None = None,
    outcome: str | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    repository: LifecycleRepository = Depends(get_lifecycle_repository),
) -> list[dict]:
    return repository.list_scenarios(
        family=family,
        outcome=outcome,
        start_time=start_time,
        end_time=end_time,
        limit=limit,
    )


@app.get("/api/scenarios/{scenario_id}")
def get_scenario(
    scenario_id: str,
    repository: LifecycleRepository = Depends(get_lifecycle_repository),
) -> dict:
    scenario = repository.get_scenario(scenario_id)
    if not scenario:
        raise HTTPException(status_code=404, detail="Scenario not found")
    return scenario


@app.post("/api/scenarios/{scenario_id}/replay")
def replay_scenario(
    scenario_id: str,
    payload: ScenarioReplayRequest,
    request: Request,
    router: FamilyModelRouter = Depends(get_model_router),
    incidents: IncidentRepository = Depends(get_incident_repository),
    lifecycle: LifecycleRepository = Depends(get_lifecycle_repository),
    alias_mapper: AliasMapper = Depends(get_alias_mapper),
) -> dict[str, Any]:
    original = lifecycle.get_scenario(scenario_id)
    if not original:
        raise HTTPException(status_code=404, detail="Scenario not found")
    replay_request = ScenarioRunRequest(
        family=original["family"],
        base_features=original["simulated_features"],
        target=original["target"],
        duration_seconds=original["duration_seconds"],
        variation_ratio=0,
        seed=original["seed"],
        asset_criticality=payload.asset_criticality,
        behavior_indicators=payload.behavior_indicators,
        force_simulated_bypass=payload.force_simulated_bypass,
    )
    settings = load_settings()
    try:
        scenario = _prepare_scenario(replay_request, settings, replay_of=scenario_id)
        return _execute_prepared_scenario(
            scenario,
            replay_request,
            settings=settings,
            router=router,
            incidents=incidents,
            lifecycle=lifecycle,
            alias_mapper=alias_mapper,
            request=request,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=423, detail=str(exc)) from exc
    except (ValueError, LookupError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/learning-cases/{case_id}/validate")
def validate_policy_candidate(
    case_id: str,
    payload: CandidateValidationRequest,
    request: Request,
    repository: LifecycleRepository = Depends(get_lifecycle_repository),
) -> dict:
    stored = repository.get_learning_case(case_id)
    if not stored:
        raise HTTPException(status_code=404, detail="Learning case not found")
    candidate = CandidatePolicy.model_validate(stored["candidate"])
    try:
        evidence = validate_candidate(
            candidate,
            bypass_retest_blocked=payload.bypass_retest_blocked,
            benign_cases_tested=payload.benign_cases_tested,
            benign_false_positives=payload.benign_false_positives,
            service_continuity_passed=payload.service_continuity_passed,
            safety_checks_passed=payload.safety_checks_passed,
            max_false_positive_rate=payload.max_false_positive_rate,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    result = repository.save_validation(case_id, evidence)
    record_audit(
        repository,
        request,
        event_type="candidate_validated",
        entity_type="learning_case",
        entity_id=case_id,
        details={"validation_id": evidence.validation_id, "status": evidence.status.value},
    )
    return result


@app.post("/api/learning-cases/{case_id}/validate-automated")
def validate_policy_candidate_automated(
    case_id: str,
    request: Request,
    router: FamilyModelRouter = Depends(get_model_router),
    repository: LifecycleRepository = Depends(get_lifecycle_repository),
) -> dict:
    if emergency_stop_manager.is_engaged():
        raise HTTPException(status_code=423, detail="Emergency stop is engaged")
    stored = repository.get_learning_case(case_id)
    if not stored:
        raise HTTPException(status_code=404, detail="Learning case not found")
    candidate = CandidatePolicy.model_validate(stored["candidate"])
    scenario = repository.get_scenario_by_incident(stored["case"]["incident_id"])
    if not scenario:
        raise HTTPException(status_code=404, detail="Bypass scenario not found for this learning case")
    settings = load_settings()
    try:
        evidence = validate_candidate_automated(
            candidate,
            bypass_features=scenario["simulated_features"],
            router=router,
            baseline_policies=load_policies(),
            severity_thresholds=settings.severity.thresholds,
            risk_config_version=settings.severity.version,
        )
    except Exception as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    result = repository.save_validation(case_id, evidence)
    record_audit(
        repository,
        request,
        event_type="candidate_validated_automated",
        entity_type="learning_case",
        entity_id=case_id,
        details={
            "validation_id": evidence.validation_id,
            "status": evidence.status.value,
            "bypass_retest_blocked": evidence.bypass_retest_blocked,
            "benign_cases_tested": evidence.benign_cases_tested,
            "benign_false_positives": evidence.benign_false_positives,
        },
    )
    return result


@app.post("/api/learning-cases/{case_id}/revise")
def revise_policy_candidate(
    case_id: str,
    payload: CandidateReviseRequest,
    request: Request,
    repository: LifecycleRepository = Depends(get_lifecycle_repository),
) -> dict:
    stored = repository.get_learning_case(case_id)
    if not stored:
        raise HTTPException(status_code=404, detail="Learning case not found")
    try:
        updated = repository.revise_candidate(
            case_id,
            actions=payload.actions,
            severities=payload.severities,
            rationale=payload.rationale,
            operator=payload.operator,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    record_audit(
        repository,
        request,
        event_type="candidate_revised",
        entity_type="learning_case",
        entity_id=case_id,
        details={"operator": payload.operator, "revision": updated["candidate"].get("revision", 1)},
    )
    return updated


@app.get("/api/learning-cases/{case_id}/history")
def get_candidate_history(
    case_id: str,
    repository: LifecycleRepository = Depends(get_lifecycle_repository),
) -> dict:
    stored = repository.get_learning_case(case_id)
    if not stored:
        raise HTTPException(status_code=404, detail="Learning case not found")
    return {
        "case_id": case_id,
        "validations": repository.list_validation_attempts(case_id),
        "revisions": repository.list_candidate_revisions(case_id),
    }


@app.post("/api/learning-cases/{case_id}/activate")
def activate_policy_candidate(
    case_id: str,
    payload: PolicyChangeRequest,
    request: Request,
    repository: LifecycleRepository = Depends(get_lifecycle_repository),
) -> dict:
    if payload.confirmation != "ACTIVATE_SIMULATED_POLICY":
        raise HTTPException(
            status_code=422, detail="Explicit simulation activation confirmation required"
        )
    if emergency_stop_manager.is_engaged():
        raise HTTPException(status_code=423, detail="Emergency stop is engaged")
    try:
        policy = repository.activate_candidate(case_id, payload.operator)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    record_audit(
        repository,
        request,
        event_type="policy_activated",
        entity_type="policy",
        entity_id=f"{policy['id']}:{policy['version']}",
        details={"source_case_id": case_id, "operator": payload.operator},
    )
    return policy


@app.get("/api/policies/versions")
def list_policy_versions(
    status: str | None = None,
    family: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    repository: LifecycleRepository = Depends(get_lifecycle_repository),
) -> list[dict]:
    return repository.list_policy_versions(status=status, family=family, limit=limit)


@app.post("/api/policies/{policy_id}/rollback")
def rollback_policy(
    policy_id: str,
    payload: PolicyChangeRequest,
    request: Request,
    repository: LifecycleRepository = Depends(get_lifecycle_repository),
) -> dict:
    if payload.confirmation != "ROLLBACK_SIMULATED_POLICY":
        raise HTTPException(
            status_code=422, detail="Explicit simulation rollback confirmation required"
        )
    try:
        policy = repository.rollback_policy(policy_id, payload.operator)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    record_audit(
        repository,
        request,
        event_type="policy_rolled_back",
        entity_type="policy",
        entity_id=f"{policy['id']}:{policy['version']}",
        details={"operator": payload.operator},
    )
    return policy


@app.get("/api/mtd/rotations")
def list_mtd_rotations(
    limit: int = Query(default=100, ge=1, le=500),
    repository: LifecycleRepository = Depends(get_lifecycle_repository),
) -> list[dict]:
    return repository.list_mtd_rotations(limit=limit)


@app.get("/api/control-actions")
def list_control_actions(
    incident_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    repository: LifecycleRepository = Depends(get_lifecycle_repository),
) -> list[dict]:
    return repository.list_control_actions(incident_id=incident_id, limit=limit)


@app.get("/api/audit")
def list_audit_records(
    request_id: str | None = None,
    entity_id: str | None = None,
    event_type: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    repository: LifecycleRepository = Depends(get_lifecycle_repository),
) -> list[dict]:
    return repository.list_audit(
        request_id=request_id,
        entity_id=entity_id,
        event_type=event_type,
        limit=limit,
    )


@app.get("/api/incidents")
def list_incidents(
    family: str | None = None,
    severity: str | None = None,
    outcome: str | None = None,
    policy_id: str | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    repository: IncidentRepository = Depends(get_incident_repository),
) -> list[dict]:
    return repository.list(
        family=family,
        severity=severity,
        outcome=outcome,
        policy_id=policy_id,
        start_time=start_time,
        end_time=end_time,
        limit=limit,
    )


@app.post("/api/storage/retention/preview")
def preview_retention_prune(
    payload: RetentionPreviewRequest,
    incidents: IncidentRepository = Depends(get_incident_repository),
    lifecycle: LifecycleRepository = Depends(get_lifecycle_repository),
) -> dict:
    from datetime import datetime, timedelta, timezone
    if payload.cutoff_date:
        cutoff = datetime.fromisoformat(payload.cutoff_date)
    else:
        days = payload.older_than_days if payload.older_than_days is not None else 30
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    return lifecycle.preview_retention_prune(incidents, cutoff_date=cutoff)


@app.post("/api/storage/retention/prune")
def execute_retention_prune(
    payload: RetentionPruneRequest,
    request: Request,
    incidents: IncidentRepository = Depends(get_incident_repository),
    lifecycle: LifecycleRepository = Depends(get_lifecycle_repository),
) -> dict:
    if payload.confirmation != "CONFIRM_PRUNE_RECORDS":
        raise HTTPException(
            status_code=422,
            detail="Explicit confirmation string 'CONFIRM_PRUNE_RECORDS' required to prune data",
        )
    from datetime import datetime, timedelta, timezone
    if payload.cutoff_date:
        cutoff = datetime.fromisoformat(payload.cutoff_date)
    else:
        days = payload.older_than_days if payload.older_than_days is not None else 30
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    try:
        return lifecycle.prune_retention(
            incidents,
            cutoff_date=cutoff,
            operator=payload.operator,
            confirmation=payload.confirmation,
            reason=payload.reason,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/incidents/{incident_id}")
def get_incident(
    incident_id: str,
    repository: IncidentRepository = Depends(get_incident_repository),
    lifecycle: LifecycleRepository = Depends(get_lifecycle_repository),
) -> dict:
    incident = repository.get(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    incident["control_actions"] = lifecycle.list_control_actions(incident_id=incident_id)
    incident["scenario"] = lifecycle.get_scenario_by_incident(incident_id)
    incident["learning"] = lifecycle.get_learning_case_by_incident(incident_id)
    incident["mtd_rotations"] = lifecycle.mtd_rotations_for_incident(incident_id)
    incident["audit"] = lifecycle.list_audit(entity_id=incident_id)
    return incident


@app.get("/api/reports/incidents")
def export_incidents(
    format: str = Query(default="json", pattern="^(json|csv)$"),
    family: str | None = None,
    severity: str | None = None,
    repository: IncidentRepository = Depends(get_incident_repository),
) -> Response:
    incidents = repository.list(family=family, severity=severity, limit=500)
    if format == "csv":
        return Response(
            incidents_to_csv(incidents),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=aayvir-incidents.csv"},
        )
    return Response(
        incidents_to_json(incidents),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=aayvir-incidents.json"},
    )


@app.get("/api/reports/adaptive")
def export_adaptive_cycle(
    repository: LifecycleRepository = Depends(get_lifecycle_repository),
) -> Response:
    payload = adaptive_bundle_to_json(
        scenarios=repository.list_scenarios(limit=500),
        learning_cases=repository.list_learning_cases(limit=500),
        policy_versions=repository.list_policy_versions(limit=500),
        mtd_rotations=repository.list_mtd_rotations(limit=500),
        control_actions=repository.list_control_actions(limit=500),
        audit_records=repository.list_audit(limit=500),
    )
    return Response(
        payload,
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=aayvir-adaptive-cycle.json"},
    )


@app.get("/api/reports/learning-cases/{case_id}/vendor-feedback")
def export_vendor_feedback(
    case_id: str,
    repository: LifecycleRepository = Depends(get_lifecycle_repository),
) -> Response:
    learning_record = repository.get_learning_case(case_id)
    if not learning_record:
        raise HTTPException(status_code=404, detail="Learning case not found")
    return Response(
        vendor_feedback_to_json(learning_record),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=aayvir-vendor-feedback.json"},
    )


class LabTestActionRequest(BaseModel):
    action: str = Field(default="rate_limit")
    target: str = Field(default="127.0.0.1")
    duration_seconds: int = Field(default=5, ge=1, le=60)
    force_bypass: bool = False


@app.post("/api/lab/test-action")
def test_lab_action(payload: LabTestActionRequest) -> dict[str, Any]:
    """Applies a simulated control action against host-only lab components."""
    controller = HostOnlyLabController(set(load_settings().safety.allowed_targets))
    outcome, results = controller.execute_controls(
        actions=[payload.action],
        target=payload.target,
        duration_seconds=payload.duration_seconds,
        force_bypass=payload.force_bypass,
    )
    return {
        "outcome": outcome.value,
        "results": [
            {
                "action": r.action,
                "adapter": r.adapter,
                "status": r.status.value,
                "detail": r.detail,
            }
            for r in results
        ],
    }


@app.post("/api/acceptance/run")
def run_acceptance_suite(full_report: bool = False) -> dict[str, Any]:
    """Executes the full T1-T10 acceptance demonstration suite and returns structured results."""
    import os
    if emergency_stop_manager.is_engaged():
        raise HTTPException(status_code=423, detail="Emergency stop is engaged")
    project_root = Path(__file__).resolve().parents[3]
    runner_path = project_root / "scripts" / "run_acceptance_tests.py"
    env = os.environ.copy()
    env["PYTHONPATH"] = str(project_root / "src")

    try:
        with TemporaryDirectory() as tmp:
            report_file = Path(tmp) / "acceptance_evidence.json"
            subprocess.run(
                [sys.executable, str(runner_path), "--report", str(report_file)],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=90,
                check=True,
                env=env,
                cwd=str(project_root),
            )
            data = json.loads(report_file.read_text(encoding="utf-8"))
    except subprocess.TimeoutExpired as exc:
        raise HTTPException(status_code=504, detail="Acceptance run timed out.") from exc
    except subprocess.CalledProcessError as exc:
        lines = (exc.stderr or exc.stdout or "").strip().splitlines()
        detail = lines[-1] if lines else f"Runner exited with code {exc.returncode}."
        raise HTTPException(status_code=503, detail=f"Acceptance run failed. {detail}") from exc
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=503, detail="Fresh acceptance evidence could not be read.") from exc
    return data if full_report else data["evidence"]
