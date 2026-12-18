"""Load and prepare network traffic datasets."""

from pathlib import Path

import pandas as pd


def load_data(file_path: str | Path) -> pd.DataFrame:
    """Load a CSV dataset and perform basic cleaning."""

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"Dataset not found: {path}")

    try:
        data = pd.read_csv(path, low_memory=False, encoding="utf-8")
    except UnicodeDecodeError:
        data = pd.read_csv(path, low_memory=False, encoding="latin1")

    if data.empty:
        raise ValueError("The dataset is empty.")

    # Remove unnecessary spaces from column names.
    data.columns = data.columns.astype(str).str.strip()

    # Remove columns created accidentally by CSV exports.
    data = data.loc[
        :, ~data.columns.str.startswith("Unnamed:")
    ]

    return data
