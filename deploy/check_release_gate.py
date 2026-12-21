"""Fail closed on incomplete Platform checks before protecting main.

This job is a single required GitHub check. It never grants image publication:
the existing exact-image scan remains inside ``postgres-and-container``.
"""

import json
import os
import sys

REQUIRED = (
    "SECURITY_RESULT",
    "POSTGRES_CONTAINER_RESULT",
    "P2_INSTALLED_RESULT",
    "READONLY_SOURCE_RESULT",
)
RESULTS = frozenset({"success", "failure", "cancelled", "skipped"})


def evaluate(environment):
    """Return a bounded public verdict from GitHub's job result context."""
    repository = environment.get("GITHUB_REPOSITORY")
    event = environment.get("GITHUB_EVENT_NAME")
    ref = environment.get("GITHUB_REF")
    base = environment.get("GITHUB_BASE_REF", "")
    statuses = {name: environment.get(name) for name in (*REQUIRED, "P1G_HEADLESS_RESULT")}
    if repository != "pamolive/PamOlive-Platform" or event not in {
        "push", "pull_request", "workflow_dispatch"
    } or any(value not in RESULTS for value in statuses.values()):
        return {"passed": False, "reason": "invalid_context"}
    main_target = (event == "push" and ref == "refs/heads/main") or (
        event == "pull_request" and base == "main"
    )
    if not main_target:
        return {"passed": False, "reason": "not_main_candidate"}
    if any(statuses[name] != "success" for name in REQUIRED):
        return {"passed": False, "reason": "required_job_incomplete"}
    browser = statuses["P1G_HEADLESS_RESULT"]
    if browser != "success":
        return {"passed": False, "reason": "main_browser_incomplete"}
    return {"passed": True, "reason": "all_required_jobs_succeeded"}


def main():
    verdict = evaluate(os.environ)
    print(json.dumps({"schema": "pamolive.platform-release-gate/1", **verdict},
                     sort_keys=True))
    return 0 if verdict["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
