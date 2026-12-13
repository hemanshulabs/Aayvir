import pandas as pd
import pytest
from sklearn.tree import DecisionTreeClassifier

from aayvir.data.contracts import load_data_contracts
from aayvir.ml.inference import FamilyModelRouter
from aayvir.ml.registry import ModelRegistry


@pytest.fixture
def fixture_ddos_router(tmp_path):
    """Exercise routing and persistence with a test-only classifier."""
    contracts = load_data_contracts()
    benign = dict.fromkeys(contracts.feature_names, 0.0)
    high_rate = {**benign, "packets_per_second": 10.0}
    classifier = DecisionTreeClassifier(max_depth=1, random_state=42)
    classifier.fit(pd.DataFrame([benign, high_rate], columns=contracts.feature_names), [0, 1])
    registry = ModelRegistry(tmp_path / "registry")
    registry.save(
        "ddos",
        "fixture",
        classifier,
        {"contract_version": contracts.version, "version": "fixture"},
    )
    return FamilyModelRouter({"ddos": "fixture"}, registry=registry, contracts=contracts)
