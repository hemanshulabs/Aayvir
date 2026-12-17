"""FastAPI entry point for safety controls and simulated threat analysis."""

from contextlib import asynccontextmanager
import json
from pathlib import Path
from time import monotonic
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
    summarize_learning_insights,
)
from aayvir.adaptive.mtd import AliasMapper
from aayvir.adaptive.scenarios import generate_scenario, validate_scenario, profiles, profile_features
from aayvir.lab.probe import ALLOWED, probe
from aayvir.adaptive.validation import (
    DEFAULT_BENIGN_REGRESSION_SUITE,
    validate_candidate,
    validate_candidate_automated,
)
from aayvir.core.config import load_settings
from aayvir.core.engine import analyze_and_simulate
from aayvir.core.safety import DispatchWindow, EmergencyStopAuditEntry, emergency_stop_manager
from aayvir.dashboard.portal import get_portal_html
from aayvir.defense.policies import load_policies
from aayvir.lab.adapters import HostOnlyLabController
from aayvir.lab.deception import (
    SIMULATION_FLOW_PROFILES,
    SUPPORTED_RESOURCES,
    derive_trusted_clearance_token,
    evaluate_zone_access,
    internal_vault_inventory_summary,
)
from aayvir.ml.bundle import maybe_auto_fetch_model_bundle
from aayvir.ml.registry import ModelRegistry
from aayvir.ml.inference import FamilyModelRouter, load_active_versions
from aayvir.ml.self_learning import AdaptiveModelMemory
from aayvir.reporting import policy_health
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
    if load_settings().safety.emergency_stop and not emergency_stop_manager.is_engaged():
        emergency_stop_manager.engage("Configured startup stop")
    maybe_auto_fetch_model_bundle()
    yield


app = FastAPI(
    title="AAYVIR",
    version="1.0.0",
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
    base_features: dict[str, float] | None = None
    intended_severity: str | None = Field(default=None, pattern="^(low|medium|high|critical)$")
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
    version: int | None = Field(default=None, ge=1)
    operator: str = Field(min_length=3)
    confirmation: str


class CandidateReviseRequest(BaseModel):
    actions: list[str] | None = None
    severities: list[str] | None = None
    rationale: str | None = None
    operator: str = Field(default="operator", min_length=2)


class LearningCycleRequest(BaseModel):
    case_id: str | None = None
    auto_activate: bool = False
    confirmation: str = ""
    operator: str = Field(default="self_learning_engine", min_length=2)


class ModelLearnRequest(BaseModel):
    incident_id: str | None = None
    true_family: str | None = None
    learn_all_gaps: bool = False
    operator: str = Field(default="self_learning_engine", min_length=2)
    reason: str = ""


class ModelRollbackRequest(BaseModel):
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


@lru_cache(maxsize=1)
def get_lifecycle_repository() -> LifecycleRepository:
    settings = load_settings()
    repository = LifecycleRepository(make_engine(settings.storage.database_url))
    repository.initialize()
    return repository


def get_model_router(
    lifecycle: LifecycleRepository = Depends(get_lifecycle_repository),
) -> FamilyModelRouter:
    try:
        versions = load_active_versions()
        threshold = load_settings().models.confidence_threshold
        base = load_model_router(tuple(sorted(versions.items())), threshold)
        repo = lifecycle if isinstance(lifecycle, LifecycleRepository) else get_lifecycle_repository()
        active_samples = repo.list_model_feedback(status="active", limit=500)
        if active_samples:
            return base.with_memory(AdaptiveModelMemory(active_samples))
        return base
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
    repository.initialize()
    return repository


@lru_cache(maxsize=1)
def get_alias_mapper() -> AliasMapper:
    settings = load_settings()
    return AliasMapper(uuid4().hex, alias_prefix=settings.mtd.alias_prefix,
                       engine=get_lifecycle_repository().engine)


@app.get("/api/mtd/status")
def alias_status(mapper: AliasMapper = Depends(get_alias_mapper)):
    return {"alias": mapper.current_alias, "enabled": load_settings().mtd.enabled}


@app.get("/api/mtd/service/{alias}")
def alias_health(alias: str, mapper: AliasMapper = Depends(get_alias_mapper)):
    try:
        mapper.resolve_for_trusted_service(alias)
        return {"available": probe([])["core_reached"]}
    except LookupError as exc:
        raise HTTPException(404, "Unknown or retired alias") from exc
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(503, str(exc)) from exc


def rotate_if_needed(incident, settings, lifecycle, mapper):
    if settings.mtd.enabled:
        audit = mapper.rotate_for_risk(incident.event.severity, trigger=incident.incident_id,
                                       rotate_on=set(settings.mtd.rotate_on_severity))
        if audit:
            return lifecycle.save_mtd_rotation(audit)
    return None


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    return HTMLResponse((Path(__file__).resolve().parents[1] / "dashboard" / "report.html").read_text(encoding="utf-8"))


@app.get("/portal", response_class=HTMLResponse)
def operator_portal() -> HTMLResponse:
    """Interactive testing tools for lab operators."""
    return HTMLResponse(get_portal_html())


@app.api_route("/health", methods=["GET", "HEAD"])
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
    memory = getattr(router, "memory", None)
    return {
        "ready": True,
        "active_versions": versions,
        "loaded_families": sorted(router.models),
        "adaptive_samples": memory.active_count if memory else 0,
        "adaptive_version": memory.version_tag if memory else "",
    }


@lru_cache(maxsize=1)
def evaluation_router():
    """Separate diagnostic scoring from the validated policy decision path."""
    registry = ModelRegistry()
    version = profiles()["version"]
    available = {family: version for family in profiles()["families"]
                 if registry.artifact_path(family, version).is_file()
                 and registry.metadata_path(family, version).is_file()}
    return FamilyModelRouter(available, registry=registry,
                             confidence_threshold=load_settings().models.confidence_threshold) if available else None


@app.post("/api/models/evaluate")
def compare_models(payload: AnalyzeRequest):
    try:
        router = evaluation_router()
        if not router:
            raise HTTPException(503, "No evaluation artifacts installed")
        prediction = router.predict(payload.features)
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"evaluation_only": True, "family": prediction.family,
            "scores": prediction.probabilities, "version": profiles()["version"],
            "active": load_active_versions()}


@app.get("/api/policies/health")
def policy_results(incidents: IncidentRepository = Depends(get_incident_repository),
                   lifecycle: LifecycleRepository = Depends(get_lifecycle_repository)):
    return policy_health.report(incidents, lifecycle)


@app.get("/api/overview")
def overview(incidents: IncidentRepository = Depends(get_incident_repository),
             lifecycle: LifecycleRepository = Depends(get_lifecycle_repository),
             mapper: AliasMapper = Depends(get_alias_mapper)):
    latest = lifecycle.list_mtd_rotations(limit=1)
    return {"counts": incidents.summary(), "safety": emergency_stop_manager.get_status(),
            "alias": mapper.current_alias, "rotation": latest[0] if latest else None,
            "policies": effective_policies(lifecycle),
            "recent": incidents.list(limit=10), "scenarios": lifecycle.list_scenarios(limit=5),
            "cases": lifecycle.list_learning_cases(limit=10)}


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


@app.get("/api/report")
def live_report(request: Request,
                theme: str = Query(default="light", pattern="^(light|dark)$"),
                incidents: IncidentRepository = Depends(get_incident_repository),
                lifecycle: LifecycleRepository = Depends(get_lifecycle_repository),
                mapper: AliasMapper = Depends(get_alias_mapper)):
    from base64 import b64encode
    from hashlib import sha256
    from aayvir.reporting.figures import chart

    data = policy_health.report(incidents, lifecycle)
    data["paused"] = emergency_stop_manager.is_engaged()
    data["alias"] = mapper.current_alias
    data["rotations"] = lifecycle.list_mtd_rotations(limit=5)
    raw_cases = lifecycle.list_learning_cases(limit=20)
    data["cases"] = [{"id": row["case"]["case_id"], "incident": row["case"]["incident_id"],
                      "finding": row["case"]["weakness"], "policy": row["candidate"]["status"],
                      "validation": (row["validation"] or {}).get("status", "pending")}
                     for row in raw_cases]
    data["learning_summary"] = summarize_learning_insights(raw_cases)["summary"]
    data["honeypot_summary"] = lifecycle.summarize_honeypot_events(limit=500)
    data["honeypot_events"] = lifecycle.list_honeypot_events(limit=5)
    try:
        data["models"] = get_model_benchmark()
    except HTTPException:
        data["models"] = []
    signature = '"' + sha256((theme + ":" + json.dumps(data, sort_keys=True)).encode()).hexdigest() + '"'
    headers = {"ETag": signature, "Cache-Control": "private, no-cache"}
    if request.headers.get("if-none-match") == signature:
        return Response(status_code=304, headers=headers)
    data["figures"] = {k: b64encode(chart(k, data["events"], theme=theme)).decode("ascii")
                       for k in ("safety", "activity", "families", "severity", "scores", "flow")}
    return Response(json.dumps(data), media_type="application/json", headers=headers)


@app.get("/api/report/{incident_id}/scores")
def rescore(incident_id: str, incidents: IncidentRepository = Depends(get_incident_repository),
            router: FamilyModelRouter = Depends(get_model_router)):
    """Read-only inference with current models, separate from persisted evidence."""
    incident = incidents.get(incident_id)
    if not incident:
        raise HTTPException(404, "Unknown incident")
    try:
        result = router.predict(incident["features"])
    except ValueError as exc:
        raise HTTPException(422, "Incompatible historical feature schema") from exc
    return {"family": result.family, "scores": result.probabilities, "threshold": router.confidence_threshold,
            "versions": {family: meta["version"] for family, (_, meta) in router.models.items()}}


@app.get("/api/system/schema")
def get_schema_status(
    repository: IncidentRepository = Depends(get_incident_repository),
) -> dict:
    return schema_status(repository.engine)


@app.get("/api/system/status")
def get_system_status(
    repository: IncidentRepository = Depends(get_incident_repository),
    mapper: AliasMapper = Depends(get_alias_mapper),
) -> dict[str, Any]:
    settings = load_settings()
    return {
        "mode": "simulation-only",
        "safety": emergency_stop_manager.get_status(),
        "models": get_models_status(),
        "allowed_targets": settings.safety.allowed_targets,
        "max_scenario_duration_seconds": settings.safety.max_scenario_duration_seconds,
        "max_scenarios_per_batch": settings.safety.max_scenarios_per_batch,
        "confidence_threshold": settings.models.confidence_threshold,
        "schema": schema_status(repository.engine),
        "alias": mapper.current_alias,
    }


@app.post("/api/analyze")
def analyze_event(
    payload: AnalyzeRequest,
    request: Request,
    router: FamilyModelRouter = Depends(get_model_router),
    repository: IncidentRepository = Depends(get_incident_repository),
    lifecycle: LifecycleRepository = Depends(get_lifecycle_repository),
    alias_mapper: AliasMapper = Depends(get_alias_mapper),
) -> dict[str, Any]:
    if emergency_stop_manager.is_engaged():
        raise HTTPException(status_code=423, detail="Emergency stop is engaged; analysis is halted")
    settings = load_settings()
    if payload.force_simulated_bypass:
        reserve_scenarios(settings)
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
    except RuntimeError as exc:
        raise HTTPException(423, str(exc)) from exc
    except (ValueError, LookupError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not incident.observation:
        raise HTTPException(423, "Lab control dispatch was stopped")
    if incident.outcome.value == "bypassed":
        # Route a controlled outage through the same persistence path as a scenario.
        scenario_request = ScenarioRunRequest(
            family=incident.event.family, base_features=payload.features, variation_ratio=0,
            asset_criticality=payload.asset_criticality, behavior_indicators=payload.behavior_indicators,
            force_simulated_bypass=True,
        )
        try:
            scenario = _prepare_scenario(scenario_request, settings)
            result = _execute_prepared_scenario(
                scenario, scenario_request, settings=settings, router=router, incidents=repository,
                lifecycle=lifecycle, alias_mapper=alias_mapper, request=request, incident=incident)
            return dict(result["incident"], learning=result["learning"], mtd_rotation=result["mtd_rotation"])
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
    stored = repository.save(incident)
    stored["mtd_rotation"] = rotate_if_needed(incident, settings, lifecycle, alias_mapper)
    stored["observation"] = incident.observation
    stored["prediction"] = incident.prediction_details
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
            "observation": incident.observation,
            "prediction": incident.prediction_details,
            "control_action_ids": [item["action_id"] for item in stored["control_actions"]],
        },
    )
    return stored


@app.get("/api/scenarios/profiles")
def list_profiles():
    return profiles()


dispatch_window = DispatchWindow()


def reserve_scenarios(settings, count=1):
    if not dispatch_window.admit(count, settings.safety.max_scenarios_per_minute, monotonic()):
        raise HTTPException(429, "Scenario rate limit reached. Try again in one minute.")


def _prepare_scenario(request: ScenarioRunRequest, settings, replay_of=None, lifecycle=None):
    if request.family not in settings.models.families:
        raise ValueError("Unknown configured attack family")
    if request.duration_seconds > settings.safety.max_scenario_duration_seconds:
        raise ValueError("Scenario exceeds configured duration limit")
    base = request.base_features
    profile_version = None
    if base is None:
        current = lifecycle.active_policies() if lifecycle else []
        version = next((p["version"] for p in current if request.family in p["families"]), 1)
        base, profile_version = profile_features(request.family, request.seed, version)
    scenario = generate_scenario(
        request.family,
        base,
        target=request.target,
        duration_seconds=request.duration_seconds,
        variation_ratio=request.variation_ratio,
        seed=request.seed,
        replay_of=replay_of,
        preserve_counts=profile_version is not None,
    )
    scenario.profile_version = profile_version
    scenario.asset_criticality = request.asset_criticality
    scenario.behavior_indicators = request.behavior_indicators
    scenario.intended_severity = request.intended_severity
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
    incident=None,
) -> dict[str, Any]:
    validate_scenario(scenario, set(settings.safety.allowed_targets))
    incident = incident or analyze_and_simulate(
        scenario.simulated_features,
        router=router,
        policies=effective_policies(lifecycle),
        asset_criticality=payload.asset_criticality,
        behavior_indicators=payload.behavior_indicators,
        severity_thresholds=settings.severity.thresholds,
        risk_config_version=settings.severity.version,
        force_bypass=payload.force_simulated_bypass,
        unavailable=tuple(scenario.unavailable),
        target=scenario.target,
        duration_seconds=scenario.duration_seconds,
        allowed_targets=set(settings.safety.allowed_targets),
    )
    if not incident.observation:
        raise RuntimeError("Lab control dispatch was stopped")
    scenario.observation = incident.observation
    scenario.unavailable = incident.observation["unavailable"]
    scenario.predicted_family = incident.event.family
    if scenario.profile_version and (diagnostic := evaluation_router()):
        prediction = diagnostic.predict(scenario.simulated_features)
        scenario.diagnostic_scores = prediction.probabilities
        scenario.diagnostic_family = prediction.family
    stored_incident = incidents.save(incident)
    stored_incident["observation"] = incident.observation
    stored_incident["prediction"] = incident.prediction_details
    stored_incident["control_actions"] = lifecycle.save_control_actions(incident)
    stored_scenario = lifecycle.save_scenario(scenario, incident)
    learning = None
    if incident.outcome.value == "bypassed":
        case = classify_bypass(incident)
        case.evidence["scenario_id"] = scenario.scenario_id
        candidate = recommend_candidate(case, incident.actions)
        learning = lifecycle.save_learning_case(case, candidate)

    rotation = rotate_if_needed(incident, settings, lifecycle, alias_mapper)
    record_audit(
        lifecycle,
        request,
        event_type="scenario_completed",
        entity_type="incident",
        entity_id=incident.incident_id,
        details={
            "scenario_id": scenario.scenario_id,
            "prediction": incident.prediction_details,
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
        "safety_boundary": "feature-level simulation with a fixed lab health probe",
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
        scenario = _prepare_scenario(payload, settings, lifecycle=lifecycle)
        reserve_scenarios(settings)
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
        prepared = [_prepare_scenario(item, settings, lifecycle=lifecycle) for item in payload.scenarios]
        reserve_scenarios(settings, len(prepared))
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


def _collect_learning_insights(
    incidents: IncidentRepository,
    lifecycle: LifecycleRepository,
    *,
    theme: str = "light",
    include_figures: bool = True,
) -> dict:
    from base64 import b64encode
    from collections import defaultdict
    from aayvir.reporting.figures import learning_chart

    cases = lifecycle.list_learning_cases(limit=500)
    incident_rows = incidents.list(limit=500)
    incidents_by_id = {row["incident_id"]: row for row in incident_rows}
    scenario_rows = lifecycle.list_scenarios(limit=500)
    observations_by_id: dict[str, dict] = {}
    for scn in scenario_rows:
        observations_by_id[scn["incident_id"]] = scn.get("observation") or {}
    actions_by_id: dict[str, list[dict]] = defaultdict(list)
    for act in lifecycle.list_control_actions(limit=500):
        actions_by_id[act["incident_id"]].append(act)

    insights = summarize_learning_insights(
        cases,
        incidents_by_id=incidents_by_id,
        observations_by_id=observations_by_id,
        actions_by_id=actions_by_id,
    )

    feedback_rows = lifecycle.list_model_feedback(limit=500)
    active_feedback = [row for row in feedback_rows if row["status"] == "active"]
    learned_incident_ids = {row["incident_id"] for row in active_feedback}
    gaps: list[dict] = []
    seen_gap_incidents: set[str] = set()
    for scn in scenario_rows:
        iid = scn["incident_id"]
        if iid in seen_gap_incidents or iid in learned_incident_ids:
            continue
        inc = incidents_by_id.get(iid) or {}
        predicted = scn.get("predicted_family") or inc.get("family") or "unknown"
        expected = scn.get("family")
        if expected and predicted != expected:
            seen_gap_incidents.add(iid)
            gaps.append({
                "incident_id": iid,
                "scenario_id": scn["scenario_id"],
                "expected_family": expected,
                "predicted_family": predicted,
                "confidence": inc.get("confidence", 0.0),
                "outcome": scn.get("outcome") or inc.get("outcome") or "observed",
                "created_at": scn.get("created_at"),
            })

    insights["model_gaps"] = gaps
    insights["model_feedback"] = feedback_rows
    insights["model_summary"] = {
        "gaps_detected": len(gaps),
        "active_learned": len(active_feedback),
        "rolled_back": sum(1 for row in feedback_rows if row["status"] == "rolled_back"),
        "benign_checks_total": sum(int(row.get("benign_cases_tested") or 0) for row in feedback_rows),
        "benign_false_positives_total": sum(int(row.get("benign_false_positives") or 0) for row in feedback_rows),
        "adapted_families": sorted({row["true_family"] for row in active_feedback}),
    }
    if include_figures:
        insights["figures"] = {
            k: b64encode(learning_chart(k, insights, theme=theme)).decode("ascii")
            for k in ("progress", "impact")
        }
    return insights


@app.get("/api/learning/insights")
def get_learning_insights(
    theme: str = Query(default="light", pattern="^(light|dark)$"),
    incidents: IncidentRepository = Depends(get_incident_repository),
    lifecycle: LifecycleRepository = Depends(get_lifecycle_repository),
) -> dict:
    """Return root-cause failure diagnoses, recurring patterns, and learning progression."""
    return _collect_learning_insights(incidents, lifecycle, theme=theme)


@app.post("/api/learning/run-cycle")
def run_self_learning_cycle(
    payload: LearningCycleRequest,
    request: Request,
    theme: str = Query(default="light", pattern="^(light|dark)$"),
    router: FamilyModelRouter = Depends(get_model_router),
    incidents: IncidentRepository = Depends(get_incident_repository),
    lifecycle: LifecycleRepository = Depends(get_lifecycle_repository),
    alias_mapper: AliasMapper = Depends(get_alias_mapper),
) -> dict[str, Any]:
    """Validate pending bypass cases and optionally promote + verify passing countermeasures."""
    if emergency_stop_manager.is_engaged():
        raise HTTPException(status_code=423, detail="Emergency stop is engaged")
    if payload.auto_activate and payload.confirmation != "ACTIVATE_SIMULATED_POLICY":
        raise HTTPException(
            status_code=422,
            detail="Explicit simulation activation confirmation required when auto_activate is enabled",
        )

    all_cases = lifecycle.list_learning_cases(limit=500)
    if payload.case_id:
        targets = [c for c in all_cases if c["case"]["case_id"] == payload.case_id]
        if not targets:
            raise HTTPException(status_code=404, detail="Learning case not found")
    else:
        targets = [
            c for c in all_cases
            if c["candidate"]["status"] == "inactive_pending_validation"
        ][:10]

    settings = load_settings()
    blocked_suite = lifecycle.list_scenarios(outcome="blocked", limit=10)
    cycle_results: list[dict] = []
    validated_passed = 0
    activated_count = 0
    verified_blocked = 0

    for entry in targets:
        cid = entry["case"]["case_id"]
        candidate = CandidatePolicy.model_validate(entry["candidate"])
        scenario = lifecycle.get_scenario_by_incident(entry["case"]["incident_id"])
        if not scenario:
            cycle_results.append({"case_id": cid, "status": "skipped", "reason": "No linked scenario found"})
            continue

        if candidate.status == "inactive_pending_validation":
            evidence = validate_candidate_automated(
                candidate,
                bypass_features=scenario["simulated_features"],
                router=router,
                baseline_policies=effective_policies(lifecycle),
                unavailable=scenario.get("unavailable", []),
                asset_criticality=scenario.get("asset_criticality", 50),
                behavior_indicators=scenario.get("behavior_indicators", 0),
                target=scenario["target"],
                duration_seconds=scenario["duration_seconds"],
                allowed_targets=set(settings.safety.allowed_targets),
                blocked_suite=blocked_suite,
                severity_thresholds=settings.severity.thresholds,
                risk_config_version=settings.severity.version,
            )
            saved = lifecycle.save_validation(cid, evidence)
        else:
            saved = entry
            evidence = None

        val_obj = saved.get("validation") or {}
        val_status = val_obj.get("status")
        if val_status == "passed":
            validated_passed += 1

        activated_policy = None
        replay_outcome = None
        regressions = (val_obj.get("comparison") or {}).get("regressions") or []
        if (
            payload.auto_activate
            and saved["candidate"]["status"] == "inactive_pending_validation"
            and val_status == "passed"
            and val_obj.get("benign_false_positives", 1) == 0
            and not regressions
        ):
            activated_policy = lifecycle.activate_candidate(cid, payload.operator)
            activated_count += 1
            replay_req = ScenarioRunRequest(
                family=scenario["family"],
                base_features=scenario["simulated_features"],
                target=scenario["target"],
                duration_seconds=scenario["duration_seconds"],
                variation_ratio=0,
                seed=scenario["seed"],
                asset_criticality=scenario.get("asset_criticality", 50),
                behavior_indicators=scenario.get("behavior_indicators", 0),
                force_simulated_bypass=False,
                intended_severity=scenario.get("intended_severity"),
            )
            replay_scn = _prepare_scenario(replay_req, settings, replay_of=scenario["scenario_id"])
            replay_scn.unavailable = scenario.get("unavailable", [])
            replay_scn.profile_version = scenario.get("profile_version")
            replayed = _execute_prepared_scenario(
                replay_scn,
                replay_req,
                settings=settings,
                router=router,
                incidents=incidents,
                lifecycle=lifecycle,
                alias_mapper=alias_mapper,
                request=request,
            )
            replay_outcome = replayed["incident"]["outcome"]
            if replay_outcome == "blocked":
                verified_blocked += 1

        record_audit(
            lifecycle,
            request,
            event_type="self_learning_cycle_completed",
            entity_type="learning_case",
            entity_id=cid,
            details={
                "validation_status": val_status,
                "activated": activated_policy is not None,
                "replay_outcome": replay_outcome,
                "operator": payload.operator,
            },
        )
        cycle_results.append({
            "case_id": cid,
            "incident_id": entry["case"]["incident_id"],
            "validation_status": val_status,
            "activated": activated_policy is not None,
            "activated_policy": activated_policy["id"] if activated_policy else None,
            "replay_outcome": replay_outcome,
        })

    return {
        "processed_count": len(cycle_results),
        "validated_passed": validated_passed,
        "activated_count": activated_count,
        "verified_blocked": verified_blocked,
        "results": cycle_results,
        "insights": _collect_learning_insights(incidents, lifecycle, theme=theme),
    }


def _evaluate_and_save_model_feedback(
    *,
    incident: dict,
    scenario: dict | None,
    true_family: str,
    source: str,
    reason: str,
    operator: str,
    router: FamilyModelRouter,
    lifecycle: LifecycleRepository,
    request: Request,
) -> dict:
    active = lifecycle.list_model_feedback(status="active", limit=500)
    candidate_entry = {
        "true_family": true_family,
        "features": incident["features"],
        "status": "active",
    }
    candidate_memory = AdaptiveModelMemory([*active, candidate_entry])
    if hasattr(router, "with_memory"):
        candidate_router = router.with_memory(candidate_memory)
    else:
        candidate_router = router

    target_pred = candidate_router.predict(incident["features"])
    benign_fps = 0
    for benign_features in DEFAULT_BENIGN_REGRESSION_SUITE:
        bpred = candidate_router.predict(benign_features)
        if bpred.detected:
            benign_fps += 1

    if benign_fps > 0:
        return {
            "incident_id": incident["incident_id"],
            "status": "rejected",
            "reason": f"Rejected: adaptation caused {benign_fps} false positive(s) on benign regression suite",
            "benign_false_positives": benign_fps,
        }
    if target_pred.family != true_family or not target_pred.detected:
        return {
            "incident_id": incident["incident_id"],
            "status": "rejected",
            "reason": (
                f"Rejected: adapted prediction was {target_pred.family} ({target_pred.confidence:.1%}) "
                f"instead of {true_family}"
            ),
            "benign_false_positives": 0,
        }

    saved = lifecycle.save_model_feedback(
        incident_id=incident["incident_id"],
        scenario_id=scenario["scenario_id"] if scenario else None,
        true_family=true_family,
        original_family=incident["family"],
        original_confidence=float(incident["confidence"]),
        adapted_confidence=float(target_pred.confidence),
        benign_cases_tested=len(DEFAULT_BENIGN_REGRESSION_SUITE),
        benign_false_positives=0,
        features=incident["features"],
        source=source,
        reason=reason or f"Learned {true_family} from missed/misclassified incident {incident['incident_id']}",
        operator=operator,
    )
    record_audit(
        lifecycle,
        request,
        event_type="model_feedback_learned",
        entity_type="model_feedback",
        entity_id=saved["sample_id"],
        details={
            "incident_id": incident["incident_id"],
            "true_family": true_family,
            "original_family": incident["family"],
            "original_confidence": incident["confidence"],
            "adapted_confidence": target_pred.confidence,
            "benign_cases_tested": len(DEFAULT_BENIGN_REGRESSION_SUITE),
            "benign_false_positives": 0,
        },
    )
    return {
        "incident_id": incident["incident_id"],
        "status": "learned",
        "sample": saved,
    }


@app.post("/api/learning/model/learn")
def learn_from_model_failures(
    payload: ModelLearnRequest,
    request: Request,
    theme: str = Query(default="light", pattern="^(light|dark)$"),
    router: FamilyModelRouter = Depends(get_model_router),
    incidents: IncidentRepository = Depends(get_incident_repository),
    lifecycle: LifecycleRepository = Depends(get_lifecycle_repository),
) -> dict[str, Any]:
    """Learn from saved detection gaps or misclassified incidents after benign regression gating."""
    if emergency_stop_manager.is_engaged():
        raise HTTPException(status_code=423, detail="Emergency stop is engaged")
    settings = load_settings()
    allowed_families = set(settings.models.families)
    results: list[dict] = []

    if payload.learn_all_gaps:
        insights_now = _collect_learning_insights(incidents, lifecycle, include_figures=False)
        for gap in insights_now["model_gaps"][:10]:
            inc = incidents.get(gap["incident_id"])
            if not inc:
                continue
            scn = lifecycle.get_scenario(gap["scenario_id"])
            results.append(
                _evaluate_and_save_model_feedback(
                    incident=inc,
                    scenario=scn,
                    true_family=gap["expected_family"],
                    source="scenario_mismatch",
                    reason=f"Scenario expected {gap['expected_family']} but active model predicted {gap['predicted_family']}",
                    operator=payload.operator,
                    router=router,
                    lifecycle=lifecycle,
                    request=request,
                )
            )
    else:
        if not payload.incident_id:
            raise HTTPException(status_code=422, detail="Provide incident_id or set learn_all_gaps=true")
        inc = incidents.get(payload.incident_id)
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")
        scn = lifecycle.get_scenario_by_incident(payload.incident_id)
        target_family = payload.true_family or (scn["family"] if scn else None)
        if not target_family or target_family not in allowed_families:
            raise HTTPException(status_code=422, detail="Valid true_family is required")
        source = "scenario_mismatch" if scn and scn.get("family") == target_family else "operator_feedback"
        results.append(
            _evaluate_and_save_model_feedback(
                incident=inc,
                scenario=scn,
                true_family=target_family,
                source=source,
                reason=payload.reason or f"Verified label {target_family} for {inc['incident_id']}",
                operator=payload.operator,
                router=router,
                lifecycle=lifecycle,
                request=request,
            )
        )

    learned_count = sum(1 for r in results if r["status"] == "learned")
    rejected_count = sum(1 for r in results if r["status"] == "rejected")
    return {
        "learned_count": learned_count,
        "rejected_count": rejected_count,
        "results": results,
        "insights": _collect_learning_insights(incidents, lifecycle, theme=theme),
    }


@app.post("/api/learning/model/{sample_id}/rollback")
def rollback_model_feedback_sample(
    sample_id: str,
    payload: ModelRollbackRequest,
    request: Request,
    theme: str = Query(default="light", pattern="^(light|dark)$"),
    incidents: IncidentRepository = Depends(get_incident_repository),
    lifecycle: LifecycleRepository = Depends(get_lifecycle_repository),
) -> dict[str, Any]:
    """Deactivate a learned model sample and restore prior classifier behavior."""
    try:
        rolled = lifecycle.rollback_model_feedback(sample_id, payload.operator)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    record_audit(
        lifecycle,
        request,
        event_type="model_feedback_rolled_back",
        entity_type="model_feedback",
        entity_id=sample_id,
        details={"operator": payload.operator, "incident_id": rolled["incident_id"]},
    )
    return {"sample": rolled, "insights": _collect_learning_insights(incidents, lifecycle, theme=theme)}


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
        asset_criticality=original.get("asset_criticality", payload.asset_criticality),
        behavior_indicators=original.get("behavior_indicators", payload.behavior_indicators),
        force_simulated_bypass=False, intended_severity=original.get("intended_severity"),
    )
    settings = load_settings()
    try:
        scenario = _prepare_scenario(replay_request, settings, replay_of=scenario_id)
        reserve_scenarios(settings)
        scenario.unavailable = original.get("unavailable", [])
        scenario.profile_version = original.get("profile_version")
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
    try:
        result = repository.save_validation(case_id, evidence)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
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
            baseline_policies=effective_policies(repository),
            unavailable=scenario.get("unavailable", []),
            asset_criticality=scenario.get("asset_criticality", 50),
            behavior_indicators=scenario.get("behavior_indicators", 0),
            target=scenario["target"], duration_seconds=scenario["duration_seconds"],
            allowed_targets=set(settings.safety.allowed_targets),
            blocked_suite=repository.list_scenarios(outcome="blocked", limit=10),
            severity_thresholds=settings.severity.thresholds,
            risk_config_version=settings.severity.version,
        )
    except RuntimeError as exc:
        raise HTTPException(423, str(exc)) from exc
    except (LookupError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    try:
        result = repository.save_validation(case_id, evidence)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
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
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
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
        policy = repository.rollback_policy(policy_id, payload.operator, payload.version)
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


class DeceptionAccessRequest(BaseModel):
    alias: str | None = None
    auth_token: str | None = None
    resource: str = "customers"
    payload: str = ""
    features: dict[str, float] | None = None


class DeceptionSimulateRequest(BaseModel):
    mode: str = "hacker_stolen_alias"
    resource: str = "customers"
    payload: str = ""


def _build_deception_learn_callback(
    *,
    router: FamilyModelRouter,
    lifecycle: LifecycleRepository,
    request: Request,
):
    def _callback(
        *,
        trap_id: str,
        true_family: str,
        original_family: str,
        original_confidence: float,
        features: dict[str, float],
        reason: str,
    ) -> dict:
        return _evaluate_and_save_model_feedback(
            incident={
                "incident_id": trap_id,
                "family": original_family,
                "confidence": original_confidence,
                "features": features,
            },
            scenario=None,
            true_family=true_family,
            source="honeypot_trap",
            reason=reason,
            operator="auto_honeypot_learner",
            router=router,
            lifecycle=lifecycle,
            request=request,
        )

    return _callback


@app.get("/api/deception/status")
def deception_status(
    lifecycle: LifecycleRepository = Depends(get_lifecycle_repository),
    mapper: AliasMapper = Depends(get_alias_mapper),
) -> dict[str, Any]:
    settings = load_settings()
    return {
        "paused": emergency_stop_manager.is_engaged(),
        "internal_system": {
            "status": "locked_and_protected",
            "mtd_enabled": settings.mtd.enabled,
            "current_alias": mapper.current_alias,
            "protected_service": "protected-target-service",
            "vault_summary": internal_vault_inventory_summary(),
        },
        "external_honeypot": {
            "status": "armed_and_deceiving",
            "decoy_service": "mtd-decoy-zone",
            "canary_prefix": "CNY-",
            "supported_resources": list(SUPPORTED_RESOURCES),
        },
        "summary": lifecycle.summarize_honeypot_events(limit=500),
        "events": lifecycle.list_honeypot_events(limit=40),
        "rotations": lifecycle.list_mtd_rotations(limit=10),
    }


@app.post("/api/deception/access")
def deception_access_gateway(
    payload: DeceptionAccessRequest,
    request: Request,
    lifecycle: LifecycleRepository = Depends(get_lifecycle_repository),
    mapper: AliasMapper = Depends(get_alias_mapper),
    router: FamilyModelRouter = Depends(get_model_router),
) -> dict[str, Any]:
    settings = load_settings()
    token = payload.auth_token or request.headers.get("X-Lab-Auth-Token")
    try:
        result = evaluate_zone_access(
            mapper=mapper,
            settings=settings,
            lifecycle=lifecycle,
            router=router,
            presented_alias=payload.alias,
            auth_token=token,
            resource=payload.resource,
            payload=payload.payload,
            features=payload.features,
            learn_callback=_build_deception_learn_callback(
                router=router, lifecycle=lifecycle, request=request
            ),
        )
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(503, str(exc)) from exc

    record_audit(
        lifecycle,
        request,
        event_type="deception_zone_access",
        entity_type="honeypot_event",
        entity_id=result["event"]["event_id"],
        details={
            "zone": result["zone"],
            "deception_triggered": result["deception_triggered"],
            "resource": result["resource"],
            "canary_token": result["security_telemetry"].get("canary_token"),
            "internal_protected": result["internal_protected"],
        },
    )
    result["summary"] = lifecycle.summarize_honeypot_events(limit=500)
    return result


@app.post("/api/deception/simulate")
def deception_simulate_scenario(
    payload: DeceptionSimulateRequest,
    request: Request,
    lifecycle: LifecycleRepository = Depends(get_lifecycle_repository),
    mapper: AliasMapper = Depends(get_alias_mapper),
    router: FamilyModelRouter = Depends(get_model_router),
) -> dict[str, Any]:
    settings = load_settings()
    mode = (payload.mode or "hacker_stolen_alias").strip()
    if mode not in SIMULATION_FLOW_PROFILES:
        raise HTTPException(400, f"Unsupported simulation mode: {mode}")

    preset_defaults: dict[str, dict[str, Any]] = {
        "trusted_client": {
            "alias": mapper.current_alias,
            "auth_token": derive_trusted_clearance_token(mapper),
            "resource": payload.resource or "customers",
            "default_payload": "GET /vault/customers?view=summary",
            "expected_family": None,
        },
        "hacker_stolen_alias": {
            "alias": "ext-expired9911aabb",
            "auth_token": None,
            "resource": payload.resource or "customers",
            "default_payload": "GET /vault/customers (replaying stale leaked alias)",
            "expected_family": "reconnaissance_scanning",
        },
        "hacker_sqli_probe": {
            "alias": mapper.current_alias,
            "auth_token": "tok_forged_attacker",
            "resource": payload.resource or "accounts",
            "default_payload": "' OR 1=1 UNION SELECT * FROM accounts--",
            "expected_family": "web_attacks",
        },
        "hacker_secret_exfil": {
            "alias": mapper.current_alias,
            "auth_token": None,
            "resource": "secrets",
            "default_payload": "export_secrets&dump_all=true",
            "expected_family": "infiltration",
        },
        "hacker_recon_scan": {
            "alias": "ext-probe00001111",
            "auth_token": None,
            "resource": payload.resource or "config",
            "default_payload": "enum_endpoints /.env /.git/config",
            "expected_family": "reconnaissance_scanning",
        },
        "hacker_exploitation": {
            "alias": mapper.current_alias,
            "auth_token": None,
            "resource": payload.resource or "config",
            "default_payload": "../../../../etc/passwd; cmd=whoami",
            "expected_family": "exploitation",
        },
        "hacker_brute_force": {
            "alias": "ext-spray223344",
            "auth_token": "invalid_pass_attempt_14",
            "resource": payload.resource or "users",
            "default_payload": "credential_stuffing admin_pass",
            "expected_family": "brute_force",
        },
        "hacker_stealth_zero_day": {
            "alias": mapper.current_alias,
            "auth_token": "tok_bypass_attempt",
            "resource": payload.resource or "secrets",
            "default_payload": "../../internal/vault?cmd=whoami",
            "expected_family": "exploitation",
        },
    }

    spec = preset_defaults[mode]
    effective_payload = payload.payload.strip() or spec["default_payload"]
    try:
        result = evaluate_zone_access(
            mapper=mapper,
            settings=settings,
            lifecycle=lifecycle,
            router=router,
            presented_alias=spec["alias"],
            auth_token=spec["auth_token"],
            resource=spec["resource"],
            payload=effective_payload,
            features=SIMULATION_FLOW_PROFILES[mode],
            expected_family_hint=spec["expected_family"],
            learn_callback=_build_deception_learn_callback(
                router=router, lifecycle=lifecycle, request=request
            ),
        )
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(503, str(exc)) from exc

    record_audit(
        lifecycle,
        request,
        event_type="deception_simulation_run",
        entity_type="honeypot_event",
        entity_id=result["event"]["event_id"],
        details={
            "mode": mode,
            "zone": result["zone"],
            "deception_triggered": result["deception_triggered"],
            "canary_token": result["security_telemetry"].get("canary_token"),
        },
    )
    result["mode"] = mode
    result["summary"] = lifecycle.summarize_honeypot_events(limit=500)
    return result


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
    policy_version: int | None = None,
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
        policy_version=policy_version,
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
    incident["audit"].extend(lifecycle.list_audit(entity_id=f"{incident['policy_id']}:{incident['policy_version']}"))
    if incident["learning"]:
        case_id = incident["learning"]["case"]["case_id"]
        incident["audit"].extend(lifecycle.list_audit(entity_id=case_id))
    if incident["scenario"]:
        incident["observation"] = incident["scenario"].get("observation")
    else:
        incident["observation"] = next((a["details"]["observation"] for a in incident["audit"]
                                        if "observation" in a["details"]), None)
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
    if emergency_stop_manager.is_engaged():
        raise HTTPException(423, "Emergency stop is engaged")
    if payload.action not in ALLOWED:
        raise HTTPException(422, "Unsupported lab action")
    controller = HostOnlyLabController(set(load_settings().safety.allowed_targets))
    outcome, results = controller.execute_controls(
        actions=[payload.action],
        target=payload.target,
        duration_seconds=payload.duration_seconds,
        force_bypass=payload.force_bypass,
    )
    return {
        "outcome": outcome.value,
        "observation": controller.observation,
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
