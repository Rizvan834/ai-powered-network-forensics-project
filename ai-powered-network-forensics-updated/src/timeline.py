"""Build a chronological view of network events."""

import pandas as pd


def build_timeline(
    events: pd.DataFrame,
    timestamp_column: str = "Timestamp",
    timestamp_format: str | None = None,
) -> pd.DataFrame:
    """Sort network events by timestamp."""

    if events.empty:
        return events.copy()

    timeline = events.copy()

    # Find the timestamp column if its name differs.
    if timestamp_column not in timeline.columns:
        column_map = {
            str(column).strip().lower(): column
            for column in timeline.columns
        }

        candidates = ["timestamp", "time", "datetime", "date"]

        found_column = next(
            (
                column_map[name]
                for name in candidates
                if name in column_map
            ),
            None,
        )

        if found_column is None:
            raise ValueError(
                "No timestamp column found in the dataset."
            )

        timestamp_column = found_column

    # Parse timestamps into a common timezone.
    parsed_times = pd.to_datetime(
        timeline[timestamp_column],
        errors="coerce",
        utc=True,
        format=timestamp_format,
    )

    if parsed_times.notna().sum() == 0:
        raise ValueError(
            "The timestamp column contains no valid dates."
        )

    # Use a temporary column to sort the events.
    temp_column = "__parsed_timestamp__"

    while temp_column in timeline.columns:
        temp_column += "_"

    timeline[temp_column] = parsed_times

    timeline = timeline.sort_values(
        by=temp_column,
        ascending=True,
        na_position="last",
        kind="stable",
    )

    # Keep the original columns and timestamp values.
    timeline = timeline.drop(columns=[temp_column])

    return timeline.reset_index(drop=True)
