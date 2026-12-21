# Licensed under the Apache License, Version 2.0 (the "License");
# Batch 18 CLI runner for bounded smoke or checkpointed shadow evaluations.

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from packages.runtime_defense import (  # noqa: E402
    OperatingMode,
    RuntimeDefenseCoordinator,
    ShadowEvaluationHarness,
    ShadowScheduleConfig,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run ABBX v1.3.0 Shadow Evaluation Harness")
    parser.add_argument(
        "--config",
        default=str(REPO_ROOT / "configs" / "shadow-eval" / "smoke.json"),
        help="Path to ShadowScheduleConfig JSON file.",
    )
    parser.add_argument("--checkpoint", default="", help="Optional JSON checkpoint file path.")
    parser.add_argument("--output", default="", help="Optional JSON summary report output path.")
    args = parser.parse_args()

    cfg_raw = json.loads(Path(args.config).read_text(encoding="utf-8"))
    cfg = ShadowScheduleConfig.model_validate(cfg_raw)
    coord = RuntimeDefenseCoordinator(mode=OperatingMode.SHADOW)
    harness = ShadowEvaluationHarness(
        coord,
        checkpoint_path=Path(args.checkpoint) if args.checkpoint else None,
    )
    report = harness.run_schedule(cfg)
    rendered = json.dumps(report.model_dump(mode="json"), indent=2, sort_keys=True)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
