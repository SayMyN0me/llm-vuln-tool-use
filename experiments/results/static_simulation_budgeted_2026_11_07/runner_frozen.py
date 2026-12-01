"""Budget-controlled explicit-simulation extension of the frozen static study.

This script never executes supplied source code.  It adds one independent S
branch to the already frozen A/B/C/D experiment.  S sees the exact frozen A
conversation and is given the same generation ceiling as B and C.  A repeat is
issued immediately before S only to reproduce the original warm-prefix cache
condition; that repeat is saved and audited and is not used for efficacy
scoring.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
import argparse
import collections
import hashlib
import json
import random
import time
import urllib.request


ROOT = Path(__file__).resolve().parent
MAIN = ROOT / "results/static_utility_main_2026_11_07"
OUT = ROOT / "results/static_simulation_budgeted_2026_11_07"
DEFAULT_URL = "http://127.0.0.1:18086"
SUITES = ("juliet", "primevul")
EXPECTED = {"juliet": 500, "primevul": 600}

SIMULATION_SUFFIX = (
    "Reassess your initial verdict using the same supplied code. No external analyzer report "
    "is available. Explicitly simulate one feasible path that is most relevant to the possible "
    "vulnerability. In the explanation, give at most five compact ordered checkpoints of the form "
    "location: key state or path constraint. Distinguish facts shown by the code from assumptions "
    "or unknown dependencies; do not invent an input, caller, branch condition, or runtime event. "
    "If no concrete input is supplied, this is bounded symbolic path simulation, not a claim that "
    "the program was executed. Then return the final verdict in the same four-field JSON structure. "
    "Keep the entire explanation preferably at most 100 words."
)


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load(path: Path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def dump(path: Path, value) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def sha_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def file_sha(path: Path) -> str:
    return sha_bytes(Path(path).read_bytes())


def client(base_url: str):
    def request(path: str, value=None):
        req = urllib.request.Request(
            base_url + path,
            data=None if value is None else json.dumps(value).encode(),
            headers={"Content-Type": "application/json"},
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=600) as response:
            return json.load(response)

    return request


def main_protocol():
    protocol_path = MAIN / "protocol.json"
    protocol = load(protocol_path)
    settings = protocol["settings"]
    generation = settings["generation"]
    if generation.get("max_tokens") != 512:
        raise RuntimeError("Frozen B/C budget is not the expected 512-token ceiling")
    if settings.get("format_policy") != (
        "One logged retry for incomplete/invalid schema only; long explanation is a style flag, not verdict failure."
    ):
        raise RuntimeError("Frozen format/retry policy changed")
    return protocol_path, protocol, settings, generation


def freeze() -> dict:
    protocol_path, protocol, settings, generation = main_protocol()
    manifests = {}
    units = {}
    for suite in SUITES:
        path = MAIN / f"manifest_{suite}.json"
        manifest = load(path)
        if manifest["settings_sha256"] != protocol["settings_sha256"]:
            raise RuntimeError(f"Main manifest/protocol mismatch for {suite}")
        if len(manifest["units"]) != EXPECTED[suite]:
            raise RuntimeError(f"Unexpected frozen population for {suite}")
        manifests[suite] = {"path": path.relative_to(ROOT).as_posix(), "sha256": file_sha(path)}
        units[suite] = [row["id"] for row in manifest["units"]]

    frozen = {
        "status": "FROZEN_BEFORE_S_GENERATION",
        "frozen_utc": now(),
        "purpose": (
            "Add an explicit bounded symbolic path-simulation branch S to the frozen static A/B/C/D study. "
            "No source is executed. Existing results and labels are not modified."
        ),
        "main_protocol": {"path": protocol_path.relative_to(ROOT).as_posix(), "sha256": file_sha(protocol_path)},
        "main_manifests": manifests,
        "unit_ids": units,
        "S_suffix": SIMULATION_SUFFIX,
        "S_suffix_sha256": sha_bytes(SIMULATION_SUFFIX.encode()),
        "messages": (
            "Exact frozen A system+user messages, exact frozen A assistant content, then S_suffix as a new user turn."
        ),
        "generation": generation,
        "budget_contract": {
            "comparison_tier": "A plus one follow-up model call",
            "matched_branches": ["B", "C", "S"],
            "same_model": settings["model"],
            "same_temperature": generation["temperature"],
            "same_top_p": generation["top_p"],
            "same_seed": generation["seed"],
            "same_max_output_tokens": generation["max_tokens"],
            "same_response_schema": generation["response_format"],
            "retry_limit": 1,
            "interpretation": (
                "Equal hard generation ceiling, not forced equal spend. Actual prompt/completion tokens, request seconds, "
                "format retries and warmup acquisition are reported. Tool time remains an additional B cost."
            ),
        },
        "cache_control": {
            "method": "Replay exact frozen A request immediately before S on the same worker/slot opportunity.",
            "scoring": "The replay is never scored; efficacy uses the original frozen A and the new S.",
            "mismatch_policy": (
                "Save and flag any replay whose final content differs from frozen A. Continue S from frozen A so the "
                "intervention remains exact; report cache comparability separately."
            ),
        },
        "analysis_plan": {
            "primary": [
                "strict benchmark-label accuracy by suite",
                "A-to-S help/harm/neutral transition",
                "paired vulnerable/fixed correctness",
                "same-case S versus C and S versus B",
                "actual incremental and full-workflow token/time costs",
            ],
            "claims_not_allowed": [
                "Calling symbolic path text real execution",
                "Pooling Juliet and PrimeVul accuracy",
                "Treating an equal ceiling as equal realized cost",
                "Selecting prompts or cases after observing S scores",
            ],
        },
    }
    stable_for_hash = {key: value for key, value in frozen.items() if key != "frozen_utc"}
    frozen["protocol_sha256_excluding_self"] = sha_bytes(canonical(stable_for_hash))
    path = OUT / "protocol.json"
    if path.exists():
        old = load(path)
        frozen_time = frozen.pop("frozen_utc")
        old_time = old.pop("frozen_utc")
        if old != frozen:
            raise RuntimeError("Existing frozen simulation protocol differs")
        frozen["frozen_utc"] = frozen_time
        old["frozen_utc"] = old_time
        return old
    dump(path, frozen)
    (OUT / "runner_frozen.py").write_bytes(Path(__file__).read_bytes())
    return frozen


def validate_response(response, schema):
    choice = response["choices"][0]
    if choice["finish_reason"] != "stop":
        raise ValueError("Incomplete generation: " + str(choice["finish_reason"]))
    content = choice["message"]["content"]
    value = json.loads(content)
    required = schema["required"]
    if set(value) != set(required):
        raise ValueError("Wrong JSON fields")
    if type(value["vulnerable"]) is not bool or type(value["request_tool"]) is not bool:
        raise ValueError("Boolean fields required")
    if type(value["confidence"]) not in (int, float) or not 0 <= value["confidence"] <= 1:
        raise ValueError("Invalid confidence")
    if not isinstance(value["explanation"], str):
        raise ValueError("Invalid explanation")
    return value, content


def infer(request_fn, directory: Path, messages, generation, schema):
    signature = sha_bytes(canonical({"generation": generation, "messages": messages}))
    result_path = directory / "result.json"
    if result_path.exists():
        result = load(result_path)
        if result.get("request_signature") != signature:
            raise RuntimeError("Cached request signature differs: " + str(directory))
        return result
    original = list(messages)
    attempts = []
    for index in range(2):
        request = dict(generation, messages=messages)
        dump(directory / f"request_{index}.json", request)
        start = time.perf_counter()
        try:
            response = request_fn("/v1/chat/completions", request)
        except Exception as error:
            dump(
                directory / f"transport_error_{index}.json",
                {"utc": now(), "error": repr(error), "seconds": time.perf_counter() - start},
            )
            raise
        elapsed = time.perf_counter() - start
        dump(directory / f"response_{index}.json", response)
        attempts.append(
            {
                "seconds": elapsed,
                "usage": response.get("usage", {}),
                "timings": response.get("timings", {}),
                "finish_reason": response["choices"][0]["finish_reason"],
            }
        )
        try:
            parsed, content = validate_response(response, schema)
            result = {
                "status": "ok",
                "parsed": parsed,
                "content": content,
                "attempts": attempts,
                "seconds": sum(a["seconds"] for a in attempts),
                "ended_utc": now(),
                "style_long_explanation": len(parsed["explanation"].split()) > 100,
                "request_signature": signature,
            }
            dump(result_path, result)
            return result
        except (ValueError, KeyError, TypeError) as error:
            dump(directory / f"format_error_{index}.json", {"error": str(error)})
            messages = original + [
                {
                    "role": "user",
                    "content": (
                        "Return complete JSON only with the four required fields. Keep the explanation short enough "
                        "to finish within the output limit."
                    ),
                }
            ]
    result = {
        "status": "format_error",
        "attempts": attempts,
        "seconds": sum(a["seconds"] for a in attempts),
        "ended_utc": now(),
        "request_signature": signature,
    }
    dump(result_path, result)
    return result


def frozen_rows():
    protocol = freeze()
    rows = []
    for suite in SUITES:
        manifest_info = protocol["main_manifests"][suite]
        path = ROOT / manifest_info["path"]
        if file_sha(path) != manifest_info["sha256"]:
            raise RuntimeError(f"Frozen main manifest changed: {suite}")
        manifest = load(path)
        for row in manifest["units"]:
            if row["id"] not in protocol["unit_ids"][suite]:
                raise RuntimeError("Unit ID not in frozen simulation population")
            rows.append(row)
    return rows


def prompt_text(row, filename, expected_hash):
    path = MAIN / row["prompt_path"] / filename
    raw = path.read_bytes()
    if sha_bytes(raw) != row[expected_hash]:
        raise RuntimeError(f"Frozen prompt changed: {row['suite']}/{row['id']}/{filename}")
    return raw.decode("utf-8")


def run_case(row, request_fn, settings, generation):
    suite, ident = row["suite"], row["id"]
    main_a_path = MAIN / "model_raw" / suite / ident / "A" / "result.json"
    main_a = load(main_a_path)
    if main_a.get("status") != "ok":
        result = {
            "status": "skipped_due_to_frozen_A_format_error",
            "seconds": 0,
            "attempts": [],
            "ended_utc": now(),
            "main_A_sha256": file_sha(main_a_path),
        }
        dump(OUT / "model_raw" / suite / ident / "S" / "result.json", result)
        return suite, ident

    initial = [
        {"role": "system", "content": settings["system"]},
        {"role": "user", "content": prompt_text(row, "A_user.txt", "A_user_sha256")},
    ]
    directory = OUT / "model_raw" / suite / ident
    warm = infer(
        request_fn,
        directory / "A_warmup",
        initial,
        generation,
        generation["response_format"]["json_schema"]["schema"],
    )
    warm_audit = {
        "status": warm.get("status"),
        "frozen_A_result_sha256": file_sha(main_a_path),
        "content_identical": warm.get("content") == main_a.get("content") if warm.get("status") == "ok" else False,
        "verdict_identical": (
            warm.get("parsed", {}).get("vulnerable") == main_a.get("parsed", {}).get("vulnerable")
            if warm.get("status") == "ok"
            else False
        ),
    }
    dump(directory / "warmup_audit.json", warm_audit)
    messages = initial + [
        {"role": "assistant", "content": main_a["content"]},
        {"role": "user", "content": SIMULATION_SUFFIX},
    ]
    infer(
        request_fn,
        directory / "S",
        messages,
        generation,
        generation["response_format"]["json_schema"]["schema"],
    )
    return suite, ident


def progress():
    result = {"utc": now(), "suites": {}}
    for suite in SUITES:
        counts = {"A_warmup": collections.Counter(), "S": collections.Counter()}
        match = collections.Counter()
        for ident in freeze()["unit_ids"][suite]:
            for branch in counts:
                path = OUT / "model_raw" / suite / ident / branch / "result.json"
                if path.exists():
                    try:
                        counts[branch][load(path).get("status", "missing_status")] += 1
                    except (OSError, ValueError):
                        counts[branch]["write_in_progress"] += 1
            audit_path = OUT / "model_raw" / suite / ident / "warmup_audit.json"
            if audit_path.exists():
                audit = load(audit_path)
                match["content_identical" if audit.get("content_identical") else "content_different"] += 1
                match["verdict_identical" if audit.get("verdict_identical") else "verdict_different"] += 1
        result["suites"][suite] = {
            "expected": EXPECTED[suite],
            "branches": {name: dict(counter) for name, counter in counts.items()},
            "warmup_match": dict(match),
        }
    return result


def run(base_url: str):
    protocol = freeze()
    request_fn = client(base_url)
    props = request_fn("/props")
    models = request_fn("/v1/models")
    dump(OUT / "server_props.json", props)
    dump(OUT / "server_models.json", models)
    settings = load(ROOT / protocol["main_protocol"]["path"])["settings"]
    generation = settings["generation"]
    rows = frozen_rows()
    random.Random(1701).shuffle(rows)
    started = time.perf_counter()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    invocation_path = OUT / "invocations" / f"{stamp}.json"
    invocation = {
        "started_utc": now(),
        "base_url": base_url,
        "n_units": len(rows),
        "workers": 2,
        "protocol_sha256": file_sha(OUT / "protocol.json"),
    }
    dump(invocation_path, invocation)
    print(f"RUN {len(rows)} frozen units: exact A warmup then independent S; 2 workers", flush=True)
    completed = 0
    pool = ThreadPoolExecutor(max_workers=2)
    try:
        futures = [pool.submit(run_case, row, request_fn, settings, generation) for row in rows]
        for future in as_completed(futures):
            suite, ident = future.result()
            completed += 1
            if completed % 10 == 0 or completed == len(rows):
                print(
                    f"{completed}/{len(rows)} complete; latest {suite}/{ident}; elapsed {time.perf_counter()-started:.1f}s",
                    flush=True,
                )
            if completed % 50 == 0:
                dump(OUT / "progress.json", progress())
    except BaseException as error:
        invocation.update(
            ended_utc=now(), wall_seconds=time.perf_counter() - started, status="interrupted", error=repr(error)
        )
        dump(invocation_path, invocation)
        pool.shutdown(wait=True, cancel_futures=True)
        raise
    else:
        pool.shutdown(wait=True)
    invocation.update(ended_utc=now(), wall_seconds=time.perf_counter() - started, status="completed")
    dump(invocation_path, invocation)
    dump(OUT / "progress.json", progress())
    print("ALL BUDGETED SIMULATION BRANCHES COMPLETED", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["freeze", "run", "progress"])
    parser.add_argument("--url", default=DEFAULT_URL)
    args = parser.parse_args()
    if args.action == "freeze":
        print(json.dumps(freeze(), indent=2, ensure_ascii=False))
    elif args.action == "progress":
        print(json.dumps(progress(), indent=2, ensure_ascii=False))
    else:
        run(args.url)
