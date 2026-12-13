"""Require the pip-audit application SBOM to cover the active exact lock pins."""

import argparse
import json
from pathlib import Path

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name


class ApplicationSbomError(ValueError):
    """The SBOM cannot be used as evidence for the application lock."""


def active_lock_components(lock_path, *, platform_system=None):
    environment = default_environment()
    if platform_system is not None:
        environment["platform_system"] = platform_system
    components = set()
    for line in Path(lock_path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            requirement = Requirement(line)
            pins = list(requirement.specifier)
        except ValueError as exc:
            raise ApplicationSbomError("invalid_lock") from exc
        if (requirement.url or requirement.extras or len(pins) != 1
                or pins[0].operator != "==" or "*" in pins[0].version):
            raise ApplicationSbomError("non_exact_lock_pin")
        if requirement.marker and not requirement.marker.evaluate(environment):
            continue
        component = (canonicalize_name(requirement.name), pins[0].version)
        if component in components:
            raise ApplicationSbomError("duplicate_lock_pin")
        components.add(component)
    if not components:
        raise ApplicationSbomError("empty_active_lock")
    return components


def check_application_sbom(lock_path, sbom_path, *, platform_system=None):
    expected = active_lock_components(lock_path, platform_system=platform_system)
    path = Path(sbom_path)
    if path.stat().st_size > 4 * 1024 * 1024:
        raise ApplicationSbomError("sbom_size_limit")
    try:
        sbom = json.loads(path.read_text(encoding="utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise ApplicationSbomError("invalid_sbom") from exc
    if (not isinstance(sbom, dict) or sbom.get("bomFormat") != "CycloneDX"
            or sbom.get("specVersion") not in ("1.4", "1.5", "1.6")):
        raise ApplicationSbomError("invalid_sbom_format")
    components = sbom.get("components")
    if not isinstance(components, list):
        raise ApplicationSbomError("missing_components")
    observed = set()
    for component in components:
        if not isinstance(component, dict) or component.get("type") != "library":
            raise ApplicationSbomError("invalid_component")
        name, version = component.get("name"), component.get("version")
        if not isinstance(name, str) or not name or not isinstance(version, str) or not version:
            raise ApplicationSbomError("invalid_component")
        identity = (canonicalize_name(name), version)
        if identity in observed:
            raise ApplicationSbomError("duplicate_component")
        observed.add(identity)
    if observed != expected:
        raise ApplicationSbomError("component_set_mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", required=True)
    parser.add_argument("--sbom", required=True)
    parser.add_argument("--platform-system", help="Platform used for marker evaluation")
    args = parser.parse_args()
    try:
        check_application_sbom(args.lock, args.sbom, platform_system=args.platform_system)
    except (ApplicationSbomError, OSError) as exc:
        parser.exit(1, f"application_sbom_rejected: {type(exc).__name__}\n")


if __name__ == "__main__":
    main()
