from pathlib import Path

from sentinel.report import schema_json

SCHEMA = Path(__file__).parents[2] / "schemas" / "finding.schema.json"


def test_committed_schema_matches_model() -> None:
    # Regenerate: uv run python -c 'from sentinel.report import schema_json; print(schema_json())'
    assert SCHEMA.read_text() == schema_json() + "\n"
