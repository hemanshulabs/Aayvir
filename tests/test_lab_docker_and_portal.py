"""Tests for Docker isolated lab packaging, traffic bounds, and web portal JS integrity."""

from pathlib import Path
import yaml

from aayvir.dashboard.portal import get_portal_html


def test_docker_lab_compose_enforces_internal_network_and_loopback_ports():
    compose_path = Path("lab/docker-compose.yml")
    assert compose_path.is_file()
    compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))

    network = compose["networks"]["aayvir-isolated-net"]
    assert network["internal"] is True
    assert network["ipam"]["config"][0]["subnet"] == "192.168.100.0/24"

    services = compose["services"]
    assert {"core-runner", "inspection-node", "target-service", "mtd-decoy", "dashboard"} <= set(services)
    for name, svc in services.items():
        for port_mapping in svc.get("ports", []):
            assert str(port_mapping).startswith("127.0.0.1:"), (
                f"Service {name} exposes non-loopback port mapping: {port_mapping}"
            )


def test_portal_html_has_no_broken_learning_cases_reference():
    html = get_portal_html()
    assert "const cases = await requestJson('/api/learning-cases');" in html
    assert "const cases = await res.json();" not in html


def test_isolated_traffic_publication_enforces_safety_bounds():
    import sys
    sys.path.insert(0, str(Path("scripts").resolve()))
    from verify_isolated_traffic import run_bounded_http_traffic
    import pytest

    with pytest.raises(ValueError, match="safety bounds"):
        run_bounded_http_traffic(None, "http://127.0.0.1:18080", count=100)
    with pytest.raises(ValueError, match="safety bounds"):
        run_bounded_http_traffic(None, "http://127.0.0.1:18080", max_seconds=45.0)


def test_active_models_classify_demo_families_and_benign_correctly():
    import pytest
    from aayvir.ml.inference import FamilyModelRouter, load_active_versions

    try:
        versions = load_active_versions()
        router = FamilyModelRouter(versions, confidence_threshold=0.6)
    except (FileNotFoundError, ValueError):
        pytest.skip("Local development model artifacts not installed")

    assert {"ddos", "reconnaissance_scanning", "dos", "exploitation"} <= set(router.models)

    benign = {
        "duration_seconds": 1.0,
        "source_packets": 2.0,
        "destination_packets": 2.0,
        "source_bytes": 120.0,
        "destination_bytes": 100.0,
        "packets_per_second": 4.0,
        "bytes_per_second": 220.0,
    }
    assert router.predict(benign).family == "unknown"

    samples = {
        "ddos": {
            "duration_seconds": 119.893441, "source_packets": 309629.0, "destination_packets": 0.0,
            "source_bytes": 9908128.0, "destination_bytes": 0.0, "packets_per_second": 2582.534936,
            "bytes_per_second": 82641.11796,
        },
        "reconnaissance_scanning": {
            "duration_seconds": 0.674665, "source_packets": 10.0, "destination_packets": 8.0,
            "source_bytes": 564.0, "destination_bytes": 354.0, "packets_per_second": 25.197692,
            "bytes_per_second": 1360.675298,
        },
        "dos": {
            "duration_seconds": 28.213135, "source_packets": 20.0, "destination_packets": 0.0,
            "source_bytes": 1280.0, "destination_bytes": 0.0, "packets_per_second": 0.673445,
            "bytes_per_second": 45.368939,
        },
        "exploitation": {
            "duration_seconds": 0.258515, "source_packets": 10.0, "destination_packets": 6.0,
            "source_bytes": 1064.0, "destination_bytes": 268.0, "packets_per_second": 58.023712,
            "bytes_per_second": 5152.505657,
        },
    }
    for expected_family, features in samples.items():
        pred = router.predict(features)
        assert pred.family == expected_family
        assert pred.detected is True
        assert pred.confidence >= 0.6
