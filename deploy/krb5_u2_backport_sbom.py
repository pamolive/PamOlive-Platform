"""CycloneDX inventory for the qualified local Kerberos Trixie u2 backport."""

import argparse
import json
import os
import re
import uuid
from urllib.parse import quote

try:
    from deploy import krb5_u2_backport as inventory
    from deploy import native_sbom as standard
except ModuleNotFoundError:
    import krb5_u2_backport as inventory
    import native_sbom as standard

PREFIX = "urn:pamolive:krb5-u2-backport:"
PATCHES = (
    "62196e2b269159a5465f5b8d0ed7cf6f29c3282a",
    "cfe13f2edd6af0e88b6f300d3cd87e4f73bc1962",
    "944dcae733df88f6941ca9f24085b9bd51c15a18",
    "589c93eb50087520f8533cd3c2b6b05395e954db",
    "eddd55a5a49a4c543e584770695a847b16333e4e",
)


def need(condition, code):
    if not condition:
        raise standard.SbomError(code)


def properties(values):
    return [{"name": "pamolive:krb5-u2-backport:" + key, "value": str(value)}
            for key, value in sorted(values.items())]


def export(manifest, report, *, image_digest, image_digest_kind, input_hashes):
    inventory.validate_manifest(manifest)
    need(isinstance(report, dict) and report.get("schema") == inventory.REPORT_SCHEMA and
         report.get("verified") is True and report.get("inventory") == manifest and
         report.get("qualification_verified") is True and
         report.get("product_admission") is False, "verification_required")
    need(image_digest_kind == "image_config" and isinstance(image_digest, str) and
         re.fullmatch(r"sha256:[0-9a-f]{64}", image_digest), "image_digest")
    need(set(input_hashes) == {"manifest", "report"} and all(
        re.fullmatch(r"[0-9a-f]{64}", value) for value in input_hashes.values()),
        "input_hashes")
    source_ref = PREFIX + "source:debian-krb5:" + inventory.BASELINE
    source = {
        "type": "library", "group": "debian", "name": "krb5",
        "version": inventory.VERSION, "publisher": "PamOlive local build",
        "bom-ref": source_ref,
        "purl": "pkg:deb/debian/krb5@" + quote(inventory.VERSION, safe="")
        + "?distro=debian-13",
        "description": "Local rebuild of Debian Trixie u2 with five MIT security patches; "
                       "not an official Debian binary revision.",
        "pedigree": {"patches": [{"type": "backport", "diff": {
            "url": "https://github.com/krb5/krb5/commit/" + commit + ".patch"}}
            for commit in PATCHES]},
        "properties": properties({"base-debian-version": inventory.BASELINE,
                                  "qualification-sha256": manifest["qualification_sha256"],
                                  "local-backport": "true"}),
    }
    components, dependencies, roots = [source], [{"ref": source_ref, "dependsOn": []}], []
    for row in manifest["libraries"]:
        name = row["package"]
        package_ref, file_ref = PREFIX + "package:" + name, PREFIX + "elf:" + name
        roots.append(package_ref)
        components.extend([
            {"type": "library", "group": "debian", "name": name,
             "version": inventory.VERSION, "publisher": "PamOlive local build",
             "bom-ref": package_ref,
             "purl": "pkg:deb/debian/" + name + "@" + quote(inventory.VERSION, safe="")
             + "?arch=amd64&distro=debian-13",
             "properties": properties({"source-component": source_ref,
                                       "abi-sha256": row["abi_sha256"],
                                       "soname": row["soname"],
                                       "package-sha256": inventory.PACKAGE_SHA256[name]})},
            {"type": "file", "name": row["path"], "bom-ref": file_ref,
             "hashes": [{"alg": "SHA-256", "content": row["sha256"]}],
             "properties": properties({"package": name, "elf-class": "64"})},
        ])
        dependencies.extend([{"ref": package_ref, "dependsOn": [source_ref, file_ref]},
                             {"ref": file_ref, "dependsOn": []}])
    image_ref = PREFIX + image_digest_kind + ":" + image_digest
    image = {"type": "container", "name": "pamolive-platform",
             "version": image_digest_kind + ":" + image_digest, "bom-ref": image_ref,
             "properties": properties({"image-digest": image_digest,
                                       "image-digest-kind": image_digest_kind})}
    dependencies.append({"ref": image_ref, "dependsOn": sorted(roots)})
    identity = {"manifest-canonical-sha256": standard.digest(manifest),
                "manifest-input-sha256": input_hashes["manifest"],
                "report-input-sha256": input_hashes["report"],
                "image-digest": image_digest,
                "qualification-sha256": manifest["qualification_sha256"],
                "coverage": "four local Kerberos runtime libraries",
                "product-admission": "false"}
    result = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
              "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
              "serialNumber": "urn:uuid:" + str(uuid.uuid5(
                  uuid.NAMESPACE_URL, "pamolive-krb5-u2-backport:" + standard.digest(identity))),
              "metadata": {"component": image, "properties": properties(identity)},
              "components": components, "dependencies": dependencies}
    standard.references(result)
    standard.validate_schema(result)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("manifest", "report", "image-digest", "image-digest-kind", "output"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    fd = None
    try:
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        manifest, manifest_sha = standard.load(args.manifest)
        report, report_sha = standard.load(args.report)
        result = export(manifest, report, image_digest=args.image_digest,
                        image_digest_kind=args.image_digest_kind,
                        input_hashes={"manifest": manifest_sha, "report": report_sha})
        raw = standard.canonical(result)
        need(len(raw.encode()) <= standard.MAX_INPUT, "output_budget")
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            fd = None
            stream.write(raw + "\n")
    except Exception as error:
        if fd is not None:
            os.close(fd)
        code = str(error) if isinstance(error, standard.SbomError) else "krb5_sbom_failed"
        print(json.dumps({"verified": False, "error": code}))
        return 1
    print(json.dumps({"verified": True, "coverage": "local-krb5-u2-backport",
                      "components": len(result["components"])}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
