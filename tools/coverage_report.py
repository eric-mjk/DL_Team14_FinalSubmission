#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


load_dotenv(ROOT / ".env")
os.environ["DEBUG_COVERAGE"] = "1"

from evaluate import DATASET_DIR, LABEL_PATH, load_dataset, load_labels  # noqa: E402
from src.solver import Solver  # noqa: E402


def main() -> None:
    dataset = load_dataset(DATASET_DIR)
    labels = load_labels(LABEL_PATH) if LABEL_PATH.exists() else {}
    solver = Solver()
    predictions = solver.predict(dataset)

    summary = solver.coverage_summary()
    if labels:
        total = len(dataset)
        correct = sum(1 for item in dataset if predictions[item["id"]] == labels[item["id"]].strip().lower())
        summary["score"] = 100.0 * correct / total if total else 0.0
    summary["total_cases"] = len(dataset)
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
