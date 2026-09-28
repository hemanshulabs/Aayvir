"""Dataset-specific cleanup primitives; map dataset labels before training."""

import numpy as np
import pandas as pd


def clean_frame(frame: pd.DataFrame) -> pd.DataFrame:
    """Remove duplicate rows and rows with invalid numeric values without changing labels."""
    result = frame.replace([np.inf, -np.inf], np.nan).drop_duplicates()
    return result.dropna(axis=0, how="any").reset_index(drop=True)
