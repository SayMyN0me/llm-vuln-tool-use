"""Download hash-pinned public model/runtime files into this workspace only."""
from pathlib import Path
import hashlib
import json
import time
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parent
MODEL_REVISION = "13fb94bfda8c8cf22497dc57b78f391a9acb426a"
MODEL_FILE = "qwen2.5-coder-7b-instruct-q4_k_m.gguf"
RUNTIME = "b11756"
FILES = [
    {
        "url": f"https://github.com/ggml-org/llama.cpp/releases/download/{RUNTIME}/llama-{RUNTIME}-bin-win-cuda-12.4-x64.zip",
        "path": f"tools/downloads/llama-{RUNTIME}-bin-win-cuda-12.4-x64.zip",
        "size": 271945043,
        "sha256": "bfb275464b8ef633a12d96f454e5fcf2efc642d926043208ce95d33449dad0e0",
    },
    {
        "url": f"https://github.com/ggml-org/llama.cpp/releases/download/{RUNTIME}/cudart-llama-bin-win-cuda-12.4-x64.zip",
        "path": "tools/downloads/cudart-llama-bin-win-cuda-12.4-x64.zip",
        "size": 391443627,
        "sha256": "8c79a9b226de4b3cacfd1f83d24f962d0773be79f1e7b75c6af4ded7e32ae1d6",
    },
    {
        "url": f"https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct-GGUF/resolve/{MODEL_REVISION}/{MODEL_FILE}",
        "path": f"models/qwen2.5-coder-7b-instruct-q4_k_m/{MODEL_FILE}",
        "size": 4683073536,
        "sha256": "509287f78cb4d4cf6b3843734733b914b2c158e43e22a7f4bf5e963800894d3c",
    },
]


def sha256(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def download(spec):
    path = ROOT / spec["path"]
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.stat().st_size == spec["size"] and sha256(path) == spec["sha256"]:
            print(f"Verified existing: {path.name}", flush=True)
            return path
        raise RuntimeError(f"Existing file failed verification: {path}")
    partial = path.with_suffix(path.suffix + ".partial")
    offset = partial.stat().st_size if partial.exists() else 0
    headers = {"User-Agent": "security-course-local-pilot"}
    if offset:
        headers["Range"] = f"bytes={offset}-"
    req = urllib.request.Request(spec["url"], headers=headers)
    start = time.perf_counter()
    with urllib.request.urlopen(req, timeout=60) as response:
        if offset and response.status != 206:
            raise RuntimeError("Server did not honor partial download; retained partial file")
        last_log = 0
        received = offset
        with partial.open("ab" if offset else "wb") as out:
            while chunk := response.read(8 * 1024 * 1024):
                out.write(chunk)
                received += len(chunk)
                elapsed = time.perf_counter() - start
                if elapsed - last_log >= 15:
                    print(f"{path.name}: {received / spec['size']:.1%}, "
                          f"{(received-offset)/max(elapsed,1)/1e6:.1f} MB/s", flush=True)
                    last_log = elapsed
    if partial.stat().st_size != spec["size"] or sha256(partial) != spec["sha256"]:
        raise RuntimeError(f"Downloaded file failed verification: {partial}")
    partial.replace(path)
    print(f"Downloaded and SHA-256 verified: {path.name}", flush=True)
    return path


def main():
    destination = ROOT / f"tools/llama-{RUNTIME}"
    destination.mkdir(parents=True, exist_ok=True)
    for spec in FILES:
        path = download(spec)
        if path.suffix == ".zip":
            with zipfile.ZipFile(path) as z:
                for member in z.infolist():
                    resolved = (destination / member.filename).resolve()
                    if not resolved.is_relative_to(destination.resolve()):
                        raise RuntimeError("Unsafe archive path")
                z.extractall(destination)
            print(f"Extracted: {path.name}", flush=True)
    metadata = dict(model_repo="Qwen/Qwen2.5-Coder-7B-Instruct-GGUF",
                    model_revision=MODEL_REVISION, quantization="Q4_K_M",
                    runtime=RUNTIME, files=FILES)
    (destination / "download_manifest.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print("Local runtime and model ready.", flush=True)


if __name__ == "__main__":
    main()
