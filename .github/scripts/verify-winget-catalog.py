"""Independently enumerate the pinned Git tree and check declared package identities."""
import argparse
import collections
import sys
import gzip
import json
import pathlib
import tarfile
import time
import yaml

args = argparse.ArgumentParser()
args.add_argument("tree", type=pathlib.Path, help="gzip of git ls-tree -rz --name-only SHA -- manifests")
args.add_argument("tar", type=pathlib.Path)
args.add_argument("output", type=pathlib.Path)
args.add_argument("--catalog", type=pathlib.Path, help="compare with an activated HubProxy snapshot")
a = args.parse_args()
start = time.monotonic()
with gzip.open(a.tree, "rb") as f:
    paths = {x.decode() for x in f.read().split(b"\0") if x}
members = collections.defaultdict(set)
for name in paths:
    if name.lower().endswith((".yaml", ".yml")):
        parent, filename = name.rsplit("/", 1)
        members[parent].add(filename)
anchors = {}
for parent, files in members.items():
    identifier = ".".join(parent.split("/")[2:-1])
    matched = [f for f in files if f.casefold() == (identifier + ".yaml").casefold()]
    if len(matched) == 1:
        anchors[parent + "/" + matched[0]] = parent
    else:
        # Some upstream directory names are escaped for Windows. Inspect all
        # documents in an ambiguous directory and use ManifestType from YAML.
        for f in files:
            anchors[parent + "/" + f] = parent
found = {}
archive_count = 0
loader = getattr(yaml, "CBaseLoader", yaml.BaseLoader)
with tarfile.open(a.tar, mode="r|gz") as tar:
    for m in tar:
        if m.isfile():
            _, _, name = m.name.partition("/")
            if name.startswith("manifests/"):
                paths.remove(name)
                archive_count += 1
            if name in anchors:
                obj = yaml.load(tar.extractfile(m).read(), Loader=loader)
                if obj.get("ManifestType", "").lower() in ("version", "singleton") or "ManifestType" not in obj:
                    assert anchors[name] not in found, name
                    found[anchors[name]] = (obj["PackageIdentifier"], obj["PackageVersion"])
        tar.members.clear()
assert not paths, sorted(paths)[:10]
assert set(found) == set(members), list(set(members) - set(found))[:10]
keys = sorted(found.values())
assert len(set(keys)) == len(keys)
a.output.write_text("".join(json.dumps(k, ensure_ascii=False) + "\n" for k in keys), encoding="utf-8")
print(json.dumps(dict(files=archive_count, packages=len({x[0] for x in keys}), versions=len(keys), elapsed=time.monotonic()-start)))
if a.catalog:
    commit = (a.catalog / "current").read_text().strip()
    snapshot = a.catalog / ("snap-" + commit)
    actual = collections.Counter()
    with gzip.open(snapshot / "index.jsonl.gz", "rt", encoding="utf-8") as index:
        for line in index:
            row = json.loads(line)
            actual[row["id"], row["version"]] += 1
    expected = collections.Counter(keys)
    missing, extra = expected - actual, actual - expected
    print(json.dumps(dict(commit=commit, missing=missing.total(), extra=extra.total(),
                          snapshotBytes=sum(f.stat().st_size for f in snapshot.iterdir()),
                          missingExamples=list(missing)[:10], extraExamples=list(extra)[:10])))
    if missing or extra:
        sys.exit(1)
