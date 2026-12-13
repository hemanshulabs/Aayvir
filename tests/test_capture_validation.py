from pathlib import Path
import runpy

import pandas as pd
import pytest


def test_capture_holdout_excludes_shared_features_even_with_different_labels():
    script = Path(__file__).resolve().parents[1] / "scripts" / "train_capture_candidates.py"
    eligible = runpy.run_path(str(script))["eligible"]
    validation = pd.DataFrame({"feature_hash": [10, 10, 20, 30], "target": [0, 1, 0, 1]})

    filtered = eligible(validation, {10})

    assert filtered["feature_hash"].tolist() == [20, 30]
    with pytest.raises(ValueError, match="Both labels must remain"):
        eligible(validation, {10, 30})
