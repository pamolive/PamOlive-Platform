"""Compare two observed Linux builds from distinct wheel build directories."""

import hashlib
import json
import sys
from pathlib import Path, PurePosixPath

FILES = {"compiler-observations.json", "derived-manifest.json", "qualification.json"}
MAX_FILE = 5 * 1024**2


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def input_digest(records, cwd):
    values = []
    for record in records:
        path = PurePosixPath(record["path"])
        name = path.relative_to(cwd).as_posix() if path.is_relative_to(cwd) else path.as_posix()
        values.append((name, record["sha256"], record["size"]))
    return digest(json.dumps(values, separators=(",", ":")).encode())


def read_report(directory, side):
    paths = {path.name: path for path in directory.iterdir()}
    require(set(paths) == FILES, "unexpected compiler evidence files")
    payloads = {}
    for name, path in paths.items():
        require(not path.is_symlink() and path.is_file(), "unexpected compiler evidence type")
        with path.open("rb") as stream:
            payload = stream.read(MAX_FILE + 1)
        require(0 < len(payload) <= MAX_FILE, "compiler evidence size")
        payloads[name] = payload

    qualification = json.loads(payloads["qualification.json"])
    require(
        qualification["schema"] == "pamolive.python-native-provenance-lab/1"
        and qualification["product_image_measured"] is False
        and qualification["policy_disposition"] is None,
        "unexpected native build scope",
    )
    for key, name in (
        ("observations_sha256", "compiler-observations.json"),
        ("derived_manifest_sha256", "derived-manifest.json"),
    ):
        require(qualification[key] == digest(payloads[name]), "compiler evidence digest mismatch")
    derived = json.loads(payloads["derived-manifest.json"])
    rows = [item["record"] for item in json.loads(payloads["compiler-observations.json"])]
    require(len(rows) == qualification["compiler_calls"] == 15, "unexpected compiler call count")
    root = PurePosixPath(f"/tmp/pamolive-native-{side}")
    tool = rows[0]["tool"]
    objects = {}
    links = {}
    for row in rows:
        cwd = PurePosixPath(row["cwd"])
        require(cwd.is_relative_to(root) and cwd != root, "build root did not vary")
        require(row["tool"] == tool, "unexpected compiler toolchain change")
        mappings = [arg for arg in row["argv"] if "prefix-map=" in arg]
        if row["kind"] == "link":
            require(not mappings, "unexpected link path mapping")
            name = PurePosixPath(row["output"]["path"]).relative_to(cwd).as_posix()
            require(name not in links, "duplicate link")
            links[name] = input_digest(row["load"], cwd)
            continue
        require(row["kind"] == "compile", "unexpected compiler call type")
        require(mappings == [f"-ffile-prefix-map={cwd}=."], "unexpected compile path mapping")
        source = row["source"]
        relative = PurePosixPath(source["path"]).relative_to(cwd).as_posix()
        require(relative not in objects, "duplicate compilation")
        objects[relative] = {
            "source_sha256": source["sha256"],
            "output_sha256": row["output"]["sha256"],
            "headers_sha256": input_digest(row["headers"], cwd),
        }
    require(len(objects) == 12 and len(links) == 3, "unexpected native build coverage")
    extensions = qualification["extensions"]
    require(len(extensions) == 3, "unexpected native extension count")
    return {
        "compiler": tool,
        "sdk_versions": qualification["sdk_versions"],
        "input_manifest_sha256": derived["input_manifest_sha256"],
        "objects": objects,
        "link_inputs": links,
        "extensions": {
            path: {key: record[key] for key in ("sha256", "size", "sources", "needed")}
            for path, record in extensions.items()
        },
        "qualification_sha256": digest(payloads["qualification.json"]),
    }


def compare(first, second, revision):
    reports = [read_report(path, side) for side, path in (("first", first), ("second", second))]
    left, right = reports
    for key in (
        "compiler",
        "sdk_versions",
        "input_manifest_sha256",
        "objects",
        "link_inputs",
        "extensions",
    ):
        require(left[key] == right[key], f"native build mismatch in {key}")
    return {
        "schema": "pamolive.python-native-reproducibility-lab/1",
        "revision": revision,
        "objects": left["objects"],
        "link_inputs": left["link_inputs"],
        "extensions": left["extensions"],
        "qualification_sha256": [report["qualification_sha256"] for report in reports],
        "product_image_measured": False,
        "policy_disposition": None,
    }


if __name__ == "__main__":
    first, second, revision = sys.argv[1:]
    print(json.dumps(compare(Path(first), Path(second), revision), sort_keys=True))
