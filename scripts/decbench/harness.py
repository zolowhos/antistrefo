# harness.py - common DecBench target identities and pinned input artifacts.
# Module: tool (Python 3).
# Owns: input integrity, the benign development split, and score joins.
# Depends: the frozen DecBench sample set. Does not extract or execute binaries.
from __future__ import annotations

import hashlib
import http.client
import json
import re
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = HERE / "out"
KIT_ZIP = OUT / "kit.zip"
RUN = OUT / "run"
TREE = OUT / "score-tree"
REPO = "noelo-lab/decbench-dataset"
DATASET = "dde8aaec66446f09d1e873e49c0a9df674398490"
CACHE = OUT / "reference-cache" / DATASET
KIT_SHA = "d304a010e0b2527ccf723dd374f9328b1b3aa8c4ba9eb993420502a43a7ff799"
KIT_MANIFEST_SHA = "1e8d3a28810bd05ee40d1f30aa4ee159a425d00094214fe0847860d78239a7ba"
MANIFEST_SHA = "cbed97a68bbec9f5604e9e174edb5ffbeb133bd277a2e213f79be8bceb4d45f1"
SCORES_SHA = "ec175f28f9a0ed61f49c2b4d04b515ea0c02cd51846d3217ef77650f78193a20"
EVALUATOR = "991098685262a7577a9547bc5c102c583346bcdb"
EVALUATOR_TREE = "6d67482ff9fe1c34993dfd74bde274b6eefd1945"
JOERN = "a8a22a970fc54931812b8b7d74239d3e4374f224"
JOERN_TREE = "e6688474a8ba53490c2574d12ef8e5af1754d78f"
EVALUATOR_ARCHIVE_SHA = "a15ab733cda06c566325c28c0497512e68e729ff08f799e9a5e2446a39c12be7"
JOERN_ARCHIVE_SHA = "e51f1f4ef391b85854e1007d0e29b90b55a60cf1685c1898fcf61173647f7cc8"
GCC_VERSION = "11.4.0"
GCC_BUILD = "Ubuntu 11.4.0-1ubuntu1~22.04.3"
KIT_PREFIX = "decbench-evalkit-sample-set/"
BENIGN = frozenset(
    "base-passwd bash betaflight bzip2 chibios cleanflight coreutils crazyflie cronie "
    "diffutils dpkg e2fsprogs findutils freertos gnutls grep gzip iproute2 kmod libacl "
    "libbsd libedit libexpat libopencm3 libselinux nuttx openssh-portable riot-os "
    "rsyslog shadow sysvinit tar u-boot zlib".split()
)
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z_0-9]*\Z")
ANON = re.compile(r"bin_\d+\.(elf|so|exe|dll)\Z")


def parse_addr(value: object) -> int | None:
    if type(value) is int:
        addr = value
    elif isinstance(value, str) and re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]+", value):
        addr = int(value, 16)
    else:
        return None
    return addr if 0 <= addr < 2**64 else None


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def load_held() -> set[str]:
    lines = (HERE / "split.json").read_text(encoding="utf-8").splitlines()
    return set(json.loads("\n".join(line for line in lines if not line.startswith("#")))["held_out"])


def sha256(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def verify(path: Path, digest: str) -> Path:
    actual = sha256(path)
    if actual != digest:
        raise ValueError(f"{path}: SHA-256 {actual}, expected {digest}")
    return path


def fetch(url: str, tmp: Path) -> None:
    for attempt in range(4):
        try:
            with urllib.request.urlopen(url, timeout=90) as response, tmp.open("wb") as out:
                while buf := response.read(1024 * 1024):
                    out.write(buf)
            return
        except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.IncompleteRead) as e:
            if attempt == 3 or (isinstance(e, urllib.error.HTTPError)
                                and e.code not in {408, 429, 500, 502, 503, 504}):
                raise
            time.sleep(2**attempt)


def download(rel: str, cache: Path, digest: str | None = None) -> Path:
    path = cache / rel
    if not path.is_file():
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            tmp = Path(f.name)
        try:
            url = f"https://huggingface.co/datasets/{REPO}/resolve/{DATASET}/{rel}"
            fetch(url, tmp)
            if digest:
                verify(tmp, digest)
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)
    return verify(path, digest) if digest else path


def binary_key(row: dict) -> tuple[str, str, str]:
    return row["project"], row["opt"], row["binary"]


def target_key(row: dict) -> tuple[str, str, str, int]:
    va = parse_addr(row["va"])
    if va is None:
        raise ValueError(f"invalid target VA: {row}")
    return (*binary_key(row), va)


def label(row: dict) -> str:
    return f"{row['opt']}/{row['project']}/{row['binary']}:{row['va']}"


def fresh_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if any(path.iterdir()):
        raise ValueError(f"output directory is not empty: {path}")


def selected_targets(kit: dict, split: str, limit: int) -> list[dict]:
    held, rows, selected = load_held(), [], 0
    if kit.get("dataset") != "sample-set" or kit.get("manifest_sha256") != KIT_MANIFEST_SHA:
        raise ValueError("unexpected kit metadata")
    if set(kit["public"]) != set(kit["private"]):
        raise ValueError("kit public/private binary IDs differ")
    for anon, addrs in sorted(kit["public"].items()):
        info, seen = kit["private"][anon], set()
        if not ANON.fullmatch(anon):
            raise ValueError(f"invalid kit binary ID: {anon}")
        policy = "selected"
        if info["project"] not in BENIGN:
            policy = "excluded_project"
        elif info["format"] != "ELF64-x86-64":
            policy = "excluded_arch"
        elif (info["project"] in held) != (split == "held-out"):
            policy = "excluded_split"
        for value in addrs:
            va = parse_addr(value)
            if va is None or va in seen:
                raise ValueError(f"invalid or duplicate VA in {anon}: {value!r}")
            seen.add(va)
            status = "excluded_limit" if policy == "selected" and limit and selected >= limit else policy
            selected += status == "selected"
            row = {k: info[k] for k in ("project", "opt", "binary", "format", "sha256_stripped")}
            rows.append(dict(row, anon=anon, va=hex(va), selection=status))
    if len({target_key(r) for r in rows}) != len(rows):
        raise ValueError("duplicate dataset binary/VA identity")
    return rows
