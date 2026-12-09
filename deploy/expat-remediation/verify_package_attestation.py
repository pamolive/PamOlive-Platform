"""Check the signed Expat package statement after `gh attestation verify` succeeds.

This checks policy fields in gh's cryptographically verified JSON output. It is
not a signature verifier by itself and never authorizes image publication.
"""

import json
import re
import sys
from pathlib import Path

# Keep the verifier callable with -I while resolving only tracked sibling modules.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from attest_package_subjects import PINS, PREDICATE_TYPE, REPOSITORY, WORKFLOW
from verify_package_export import require

MAX_JSON = 1024**2


def parse(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_JSON, "attestation_json_budget")

    def pairs(rows):
        value = {}
        for key, item in rows:
            require(key not in value, "attestation_duplicate_key")
            value[key] = item
        return value

    def forbidden_number(_value):
        raise ValueError("attestation_noninteger_or_nonfinite_number")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                      parse_float=forbidden_number, parse_constant=forbidden_number)


def check(raw, predicate, *, package_name):
    require(type(predicate) is dict and predicate.get("schema") ==
            "pamolive.expat-package-byte-observation/1" and
            predicate.get("repository") == REPOSITORY and
            predicate.get("workflow") == WORKFLOW and
            predicate.get("ref") == "refs/heads/main" and
            predicate.get("event") == "workflow_dispatch" and
            predicate.get("scope") == "two byte-equal observed packages under recorded CI" and
            predicate.get("byte_equal") is True and
            type(predicate.get("compare_json_sha256")) is str and
            re.fullmatch(r"[a-f0-9]{64}", predicate["compare_json_sha256"]) and
            type(predicate.get("run_id")) is int and predicate["run_id"] > 0 and
            type(predicate.get("run_attempt")) is int and predicate["run_attempt"] > 0 and
            type(predicate.get("revision")) is str and
            re.fullmatch(r"[a-f0-9]{40}", predicate["revision"]) and
            package_name in PINS and all(predicate.get(name) is False for name in (
                "reproducible_under_recorded_tcb", "source_to_binary_proved",
                "product_qualified", "fixed4_admitted", "authorizes_exception",
                "publication_authorized",
            )), "predicate_scope")
    subjects = predicate.get("subjects")
    require(type(subjects) is list and len(subjects) == len(PINS) and
            all(type(row) is dict and row.get("name") in PINS and
                row.get("bytes") == PINS[row["name"]][0] and
                row.get("sha256") == PINS[row["name"]][1] for row in subjects) and
            {row["name"] for row in subjects} == set(PINS),
            "predicate_subjects")
    artifacts = predicate.get("artifacts")
    require(type(artifacts) is list and len(artifacts) == 3 and
            [row.get("job") for row in artifacts] == [
                "expat4-linux", "expat4-independent", "expat4-compare"] and
            len({row.get("id") for row in artifacts}) == 3 and
            all(type(row.get("id")) is int and row["id"] > 0 and
                type(row.get("zip_sha256")) is str and
                re.fullmatch(r"sha256:[a-f0-9]{64}", row["zip_sha256"])
                for row in artifacts), "predicate_artifacts")
    rows = parse(raw)
    require(type(rows) is list and 1 <= len(rows) <= 16, "verified_attestation_count")
    matches = []
    for row in rows:
        result = row.get("verificationResult") if type(row) is dict else None
        if type(result) is not dict:
            continue
        statement = result.get("statement")
        signature = result.get("signature")
        certificate = signature.get("certificate") if type(signature) is dict else None
        if type(statement) is not dict or type(certificate) is not dict:
            continue
        if statement.get("predicateType") != PREDICATE_TYPE:
            continue
        signed_subjects = statement.get("subject")
        expected_subjects = {item["name"]: item["sha256"] for item in subjects}
        exact_subjects = (
            type(signed_subjects) is list and len(signed_subjects) == len(expected_subjects)
            and all(type(item) is dict and set(item) == {"name", "digest"}
                    and item.get("name") in expected_subjects
                    and item.get("digest") == {"sha256": expected_subjects[item["name"]]}
                    for item in signed_subjects)
            and {item["name"] for item in signed_subjects} == set(expected_subjects)
        )
        if (exact_subjects and
                statement.get("predicate") == predicate and
                certificate.get("githubWorkflowRepository") == REPOSITORY and
                certificate.get("githubWorkflowRef") == "refs/heads/main" and
                certificate.get("githubWorkflowTrigger") == "workflow_dispatch" and
                certificate.get("githubWorkflowSHA") == predicate["revision"] and
                certificate.get("sourceRepositoryDigest") == predicate["revision"] and
                certificate.get("sourceRepositoryRef") == "refs/heads/main" and
                certificate.get("runInvocationURI") == (
                    f"https://github.com/{REPOSITORY}/actions/runs/"
                    f"{predicate['run_id']}/attempts/{predicate['run_attempt']}") and
                certificate.get("buildConfigURI") ==
                f"https://github.com/{REPOSITORY}/{WORKFLOW}@refs/heads/main"):
            matches.append(row)
    require(len(matches) == 1, "attestation_identity_or_predicate")
    return {"verified": True, "package": package_name,
            "run_id": predicate["run_id"], "run_attempt": predicate["run_attempt"],
            "product_qualified": False, "publication_authorized": False}


if __name__ == "__main__":
    require(len(sys.argv) == 4, "usage_verified_json_predicate_package")
    body = Path(sys.argv[1]).read_bytes()
    predicate = parse(Path(sys.argv[2]).read_bytes())
    print(json.dumps(check(body, predicate, package_name=sys.argv[3]), sort_keys=True))
