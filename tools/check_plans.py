"""Compare what the policies say about the plans in test/plans with test/plans/expected.json.

Usage: python3 tools/check_plans.py [--write]   (`just plans` and `just plans-write`)

The plans come from Terraform and the real providers: azurerm 4.81.0 and 5.16.0, azapi and msgraph,
planned offline from made-up resources. A unit test takes the input somebody typed, so it cannot see
that an argument has another name, or that the provider plans null where one expects an empty list.

expected.json names the policies that warn about each resource. After a change that is meant to warn
about something else, run it with --write and read the difference before you commit it.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLANS = ROOT / "test" / "plans"
EXPECTED = PLANS / "expected.json"


def warned(plan: Path) -> dict[str, list[str]]:
    """The policies that warn about each resource of a plan."""
    command = ["conftest", "test", str(plan), "--policy", str(ROOT / "policies"), "--all-namespaces", "--output", "json"]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if not result.stdout.strip():
        raise SystemExit(f"{plan.name}: conftest failed\n{result.stderr}")

    messages = [
        (report["namespace"].split(".")[-1], entry["msg"])
        for report in json.loads(result.stdout)
        for kind in ("warnings", "failures")
        for entry in report.get(kind) or []
    ]
    found = defaultdict(set)
    for change in json.loads(plan.read_text(encoding="utf-8"))["resource_changes"]:
        # An address can be the start of another one, so look at what comes after it.
        address = re.compile(re.escape(change["address"]) + r"([:, ]|$)")
        found[change["address"]] |= {policy for policy, message in messages if address.search(message)}
    return {address: sorted(policies) for address, policies in sorted(found.items()) if policies}


def main() -> int:
    """Compare, or write what the policies say now."""
    plans = sorted(path for path in PLANS.glob("*.json") if path != EXPECTED)
    with ThreadPoolExecutor(max_workers=8) as pool:
        got = {plan.stem: warnings for plan, warnings in zip(plans, pool.map(warned, plans))}
    total = sum(len(policies) for plan in got.values() for policies in plan.values())

    if "--write" in sys.argv[1:]:
        EXPECTED.write_text(json.dumps(got, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {EXPECTED.relative_to(ROOT)}: {total} warnings on {len(plans)} plans")
        return 0

    expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
    wrong = []
    for plan in sorted(set(expected) | set(got)):
        before, now = expected.get(plan, {}), got.get(plan, {})
        for address in sorted(set(before) | set(now)):
            missing, extra = set(before.get(address, [])) - set(now.get(address, [])), set(now.get(address, [])) - set(before.get(address, []))
            wrong += [f"{plan}: {policy} no longer warns about {address}" for policy in sorted(missing)]
            wrong += [f"{plan}: {policy} now warns about {address}" for policy in sorted(extra)]
    print("\n".join(wrong) if wrong else f"{total} warnings on {len(plans)} plans, as expected")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
