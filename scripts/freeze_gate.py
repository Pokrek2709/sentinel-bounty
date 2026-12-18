"""Emergency-stop freeze gate for standalone Python scripts (round 324).

Mirror of scripts/freeze-gate.cjs: while the persistent freeze
(<state-dir>/emergency-stop.json, src/policy/emergency-freeze.js)
is active, print the recorded refusal as JSON and exit 1 before
any work. State dir: SENTINEL_STATE_DIR, else the canonical
default. A corrupt state file fails closed.
"""
import json
import os
import sys


def freeze_gate(script_name):
    # Entry-point only, mirroring freeze-gate.cjs: importing the
    # script as a library is the documented in-process boundary.
    import inspect
    caller = inspect.currentframe().f_back
    if caller is None or caller.f_globals.get("__name__") != "__main__":
        return
    state_dir = os.environ.get("SENTINEL_STATE_DIR") or os.path.join(
        os.path.expanduser("~"), "workspace", "sentinel-bounty", "state")
    path = os.path.join(state_dir, "emergency-stop.json")
    if not os.path.exists(path):
        return
    try:
        if os.path.islink(path):
            raise ValueError("symlink")
        with open(path, encoding="utf-8") as handle:
            state = json.load(handle)
        frozen = state["frozen"]
        if frozen is not None and not (
                isinstance(frozen, dict) and frozen.get("actor")
                and frozen.get("reason") and frozen.get("at")):
            raise ValueError("shape")
    except Exception:
        print(json.dumps({"refused": True,
                          "reason": "EMERGENCY_STOP_STATE_CORRUPT",
                          "route": f"script:{script_name}"}, indent=2))
        sys.exit(1)
    if frozen is not None:
        print(json.dumps({"refused": True,
                          "reason": "EMERGENCY_STOP_FROZEN",
                          "route": f"script:{script_name}",
                          "frozenBy": frozen["actor"],
                          "freezeReason": frozen["reason"],
                          "frozenAt": frozen["at"]}, indent=2))
        sys.exit(1)
