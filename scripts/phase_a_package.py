"""Build from committed Git blobs, or verify a fresh Phase A extraction offline."""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
from zipfile import ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
BASE = "25575d76ebfe1f0b23aa9b91366900dbf469d959"
LIST = "docs/phase-a/FILES.txt"
META = "REVISION.json"
SUMS = "SHA256SUMS"
# These three administrative files track delivery progress after the code review.
ADMIN = {"docs/AUDIT_SCOPE.md", "docs/AUDIT_SCOPE.zh-CN.md", "docs/PRE_AUDIT_MEMO.zh-CN.md"}
ADDITIONS = {"PHASE_A.md", "PHASE_A.zh-CN.md", "scripts/phase_a_package.py"} | {
    "docs/phase-a/" + name for name in (
        "FILES.txt", "CI.json", "OVERVIEW.pdf", "REDUCTION.md", "REDUCTION.zh-CN.md",
        "REVIEW.md", "REVIEW.zh-CN.md")
}


def check(ok, message):
    if not ok:
        raise SystemExit(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inventory(raw):
    names = raw.decode("ascii").splitlines()
    check(names == sorted(set(names)), "unsorted or duplicate file list")
    for name in names:
        parts = PurePosixPath(name).parts
        check(re.fullmatch(r"[a-zA-Z0-9_./-]+", name) and parts and not name.startswith("/")
              and "/".join(parts) == name and ".." not in parts
              and not {"opus-review", "opus-review.zip", "reviews", "superpowers", ".git"}
              .intersection(p.lower() for p in parts), f"excluded or invalid path: {name}")
    check(ADMIN | ADDITIONS <= set(names), "required delivery materials missing")
    return set(names)


def checksums(files):
    return "".join(f"{digest(files[p])}  {p}\n" for p in sorted(files)).encode("ascii")


def validate(files):
    names = inventory(files[LIST])
    check(set(files) == names | {META, SUMS}, "files differ from allowlist")
    meta = json.loads(files[META])
    check(meta["implementation"] == BASE and re.fullmatch(r"[0-9a-f]{40}", meta["materials"])
          and meta["source_count"] == len(names), "wrong revision record")
    ci = json.loads(files["docs/phase-a/CI.json"])
    check(ci["run"]["head_sha"] == BASE and ci["run"]["id"] == 49086283303
          and ci["run"]["conclusion"] == "success"
          and {j["name"] for j in ci["jobs"]} == {"test", "race", "race (mldsa_testing)"}
          and all(j["head_sha"] == BASE and j["conclusion"] == "success" for j in ci["jobs"]),
          "CI snapshot does not match implementation")
    expected = checksums({p: b for p, b in files.items() if p != SUMS})
    check(files[SUMS] == expected, "SHA256SUMS mismatch")
    print(f"OK: {len(names)} Git files + {META}, materials {meta['materials']}")
    print(f"{digest(expected)}  {SUMS}")


def git(*args, data=None):
    return subprocess.run(["git", *args], cwd=ROOT, input=data, stdout=subprocess.PIPE,
                          check=True).stdout


def tree(rev):
    blobs = {}
    for entry in git("ls-tree", "-rz", rev).split(b"\0"):
        if entry:
            info, path = entry.split(b"\t", 1)
            mode, kind, oid = info.split()
            check(mode in (b"100644", b"100755") and kind == b"blob", "non-regular Git entry")
            blobs[path.decode("utf-8")] = oid
    return blobs


def build(out):
    rev = git("rev-parse", "--verify", "HEAD").decode().strip()
    base, source = tree(BASE), tree(rev)
    names = inventory(git("cat-file", "blob", rev + ":" + LIST))
    check(names == set(base) | ADDITIONS == set(source), "unexpected commit inventory")
    for name in set(base) - ADMIN:
        check(source[name] == base[name], f"implementation baseline drift: {name}")
    order = sorted(names)
    stream = io.BytesIO(git("cat-file", "--batch", data=b"".join(source[n]+b"\n" for n in order)))
    files = {}
    for name in order:
        oid, kind, size = stream.readline().split()
        check(oid == source[name] and kind == b"blob", "unexpected batch response")
        files[name] = stream.read(int(size))
        check(stream.read(1) == b"\n", "incomplete blob")
    meta = dict(implementation=BASE, materials=rev, source_count=len(names),
                inputs="Committed blobs only, working tree ignored", phase="A")
    files[META] = (json.dumps(meta, sort_keys=True, indent=2) + "\n").encode()
    files[SUMS] = checksums(files)
    validate(files)

    # No compression, platform timestamps or executable metadata in this snapshot.
    out.mkdir(parents=True, exist_ok=True)
    archive = out / f"threshold-mldsa-phase-a-{rev[:12]}.zip"
    sidecar = archive.with_suffix(".zip.sha256")
    check(not sidecar.exists(), f"choose a new directory: {sidecar} exists")
    with ZipFile(archive, "x") as z:
        for name in sorted(files):
            info = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            z.writestr(info, files[name])
    line = f"{digest(archive.read_bytes())}  {archive.name}\n"
    with sidecar.open("xb") as f:
        f.write(line.encode("ascii"))
    print(line, end="")


def verify():
    names = inventory((ROOT / LIST).read_bytes()) | {META, SUMS}
    actual = set()
    for path in ROOT.rglob("*"):
        check(not path.is_symlink(), f"unexpected link: {path}")
        if not path.is_dir():
            actual.add(path.relative_to(ROOT).as_posix())
    check(actual == names, f"unexpected or missing files: {sorted(actual ^ names)}")
    validate({name: (ROOT / name).read_bytes() for name in names})


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="command", required=True)
    sub.add_parser("build").add_argument("output", type=Path)
    sub.add_parser("verify")
    args = cli.parse_args()
    if args.command == "build":
        build(args.output)
    else:
        verify()
