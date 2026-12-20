#!/usr/bin/env python3
"""Fetch public, permissively licensed WAF evaluation payloads into backend/tests/eval_external/.

Pins upstream raw GitHub URLs to immutable commit SHAs, verifies SHA-256 checksums when
provided, normalizes entries to the JSON schema consumed by scripts/eval_detector.py, and
avoids committing third-party datasets directly into the repository.

Usage:
    python3 scripts/fetch_external_corpus.py
    python3 scripts/fetch_external_corpus.py --out backend/tests/eval_external --timeout 20
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_OUT = REPO_ROOT / "backend" / "tests" / "eval_external"


@dataclass(frozen=True)
class SourceSpec:
    name: str
    attack_type: str
    license: str
    repo: str
    commit: str
    url: str
    sha256: str | None = None
    max_lines: int = 120


# Pinned public SecLists (MIT License) payload subsets.
# Commit and SHA-256 digests verified against github.com/danielmiessler/SecLists.
SOURCES: tuple[SourceSpec, ...] = (
    SourceSpec(
        name="seclists_sqli_generic",
        attack_type="SQLi",
        license="MIT",
        repo="danielmiessler/SecLists",
        commit="e43bcbec4a09ceb4ddadc5e689993d3f5e5fbba9",
        url="https://raw.githubusercontent.com/danielmiessler/SecLists/e43bcbec4a09ceb4ddadc5e689993d3f5e5fbba9/Fuzzing/Databases/SQLi/Generic-SQLi.txt",
        sha256="09e5930609e4ce0663505168432796881f493ec0e63643300166d36ed57d40ec",
        max_lines=100,
    ),
    SourceSpec(
        name="seclists_xss_rsnake",
        attack_type="XSS",
        license="MIT",
        repo="danielmiessler/SecLists",
        commit="e43bcbec4a09ceb4ddadc5e689993d3f5e5fbba9",
        url="https://raw.githubusercontent.com/danielmiessler/SecLists/e43bcbec4a09ceb4ddadc5e689993d3f5e5fbba9/Fuzzing/XSS/robot-friendly/XSS-RSNAKE.txt",
        sha256="bb601e32bb9cace19db8a3676a6255dc04283b7e07c35969bf66a7caf7d82e50",
        max_lines=100,
    ),
    SourceSpec(
        name="seclists_lfi_jhaddix",
        attack_type="Path Traversal",
        license="MIT",
        repo="danielmiessler/SecLists",
        commit="e43bcbec4a09ceb4ddadc5e689993d3f5e5fbba9",
        url="https://raw.githubusercontent.com/danielmiessler/SecLists/e43bcbec4a09ceb4ddadc5e689993d3f5e5fbba9/Fuzzing/LFI/LFI-Jhaddix.txt",
        sha256="2fe4a8e45cb25ced4cd21344744c7821acdf050ce07bf3299d7ef3529cacf1a3",
        max_lines=100,
    ),
    SourceSpec(
        name="seclists_command_injection",
        attack_type="CMDi",
        license="MIT",
        repo="danielmiessler/SecLists",
        commit="e43bcbec4a09ceb4ddadc5e689993d3f5e5fbba9",
        url="https://raw.githubusercontent.com/danielmiessler/SecLists/e43bcbec4a09ceb4ddadc5e689993d3f5e5fbba9/Fuzzing/command-injection-commix.txt",
        sha256="e8a3d8e9251ecea011d58994856fb7aae8c9ef9c074d97b3868afbe1240769af",
        max_lines=80,
    ),
)

# Pinned public SecLists (MIT License) benign web parameter & API endpoint lists
# used to synthesize 250+ realistic HTTP requests for FPR evaluation (NOT real production traffic).
BENIGN_PARAMS_SPEC = SourceSpec(
    name="seclists_burp_parameter_names",
    attack_type="Benign",
    license="MIT",
    repo="danielmiessler/SecLists",
    commit="e43bcbec4a09ceb4ddadc5e689993d3f5e5fbba9",
    url="https://raw.githubusercontent.com/danielmiessler/SecLists/e43bcbec4a09ceb4ddadc5e689993d3f5e5fbba9/Discovery/Web-Content/burp-parameter-names.txt",
    sha256="91f7e457415ffd0e4278d13887804036b62240a135a022a6fd6e831a7151899f",
    max_lines=300,
)
BENIGN_ENDPOINTS_SPEC = SourceSpec(
    name="seclists_common_api_endpoints",
    attack_type="Benign",
    license="MIT",
    repo="danielmiessler/SecLists",
    commit="e43bcbec4a09ceb4ddadc5e689993d3f5e5fbba9",
    url="https://raw.githubusercontent.com/danielmiessler/SecLists/e43bcbec4a09ceb4ddadc5e689993d3f5e5fbba9/Discovery/Web-Content/common-api-endpoints-mazen160.txt",
    sha256="cd774e12b54e075ac7c34b95b9f2ad908461e0ae43c57fc82976020575adb059",
    max_lines=174,
)

# Synthetic benign baseline (8 handcrafted samples — NOT real production traffic) combined with public param/endpoint lists.
BENIGN_BASELINE: list[dict[str, str]] = [
    {"category": "web_synthetic", "method": "GET", "endpoint": "/api/v1/products", "payload": "category=electronics&page=2&sort=price_asc"},
    {"category": "web_synthetic", "method": "GET", "endpoint": "/articles/guide", "payload": "q=how to select a good book for summer"},
    {"category": "web_synthetic", "method": "POST", "endpoint": "/api/v1/notes", "payload": '{"title":"Meeting notes","body":"Please drop by at 3pm"}'},
    {"category": "web_synthetic", "method": "GET", "endpoint": "/assets/docs/manual.pdf", "payload": "download=1&lang=vi"},
    {"category": "web_synthetic", "method": "POST", "endpoint": "/api/v1/webhook", "payload": '{"callback":"https://status.example.org/hooks/notify"}'},
    {"category": "web_synthetic", "method": "GET", "endpoint": "/search", "payload": "term=union station schedules and express train times"},
    {"category": "web_synthetic", "method": "POST", "endpoint": "/api/v1/profile", "payload": '{"name":"Minh Nguyen","bio":"Senior Python & TypeScript engineer"}'},
    {"category": "web_synthetic", "method": "GET", "endpoint": "/api/v1/health", "payload": ""},
]

_SAFE_PARAM_VALUES: tuple[str, ...] = (
    "active",
    "42",
    "2026-12-20",
    "price_asc",
    "en-US",
    "electronics",
    "page_2",
    "standard",
)


def _classify_weak_label(attack_type: str, payload: str) -> str:
    """Flag incomplete/ambiguous lines inside SecLists files (kept in corpus, reported separately)."""
    import re

    text = payload.strip()
    if not text:
        return "empty_line"
    if attack_type == "SQLi":
        if re.fullmatch(r"[A-Za-z0-9_\s%]+", text):
            # Single SQL words ("update", "delete", "like", "insert"), bare numbers ("0", "21 %"), or unquoted keywords
            return "bare_keyword_or_token"
        if text.startswith("*|") or text.startswith("*(|"):
            return "ldap_filter_in_sqli_list"
    if attack_type == "XSS":
        if re.fullmatch(r'[A-Za-z0-9_=";\s]+', text) and len(text) <= 16:
            return "truncated_fragment"
    if attack_type == "Path Traversal":
        if text.startswith("=3D") or ("“" in text and "”" in text):
            return "corrupted_encoding_fragment"
    if len(text) <= 2:
        return "too_short_token"
    return ""


def _build_public_benign(params: list[str], endpoints: list[str], count: int = 240) -> list[dict[str, str]]:
    """Deterministically combine public SecLists parameter names and API paths into benign HTTP requests."""
    import re

    clean_params = [p for p in params if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{1,24}", p)]
    clean_endpoints = [e for e in endpoints if re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{1,24}", e)]
    if not clean_params or not clean_endpoints:
        return []

    rows: list[dict[str, str]] = []
    # Spread deterministically across the full parameter list instead of only leading entries.
    step = max(1, len(clean_params) // count)
    picked_params = [clean_params[(i * step) % len(clean_params)] for i in range(count)]
    for idx, param in enumerate(picked_params):
        ep = clean_endpoints[idx % len(clean_endpoints)]
        val = _SAFE_PARAM_VALUES[idx % len(_SAFE_PARAM_VALUES)]
        if idx % 3 == 0:
            rows.append(
                {
                    "category": "public_api_json_benign",
                    "method": "POST",
                    "endpoint": f"/api/v1/{ep}",
                    "payload": json.dumps({param: val, "page": (idx % 5) + 1}),
                }
            )
        else:
            rows.append(
                {
                    "category": "public_param_query_benign",
                    "method": "GET",
                    "endpoint": f"/api/v1/{ep}",
                    "payload": f"{param}={val}&limit=20",
                }
            )
    return rows


def _download(url: str, timeout: float) -> bytes:
    if not url.startswith("https://"):
        raise ValueError(f"Refusing non-HTTPS URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "AppSec-Sentinel-EvalFetcher/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - HTTPS pinned URLs only
        return resp.read()


def _fetch_verified_lines(spec: SourceSpec, timeout: float) -> tuple[list[str], str]:
    raw = _download(spec.url, timeout=timeout)
    digest = hashlib.sha256(raw).hexdigest()
    if spec.sha256 and digest.lower() != spec.sha256.lower():
        raise ValueError(f"SHA-256 mismatch for {spec.name}: expected {spec.sha256}, got {digest}")
    lines = [
        ln.strip()
        for ln in raw.decode("utf-8", errors="ignore").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    return lines, digest


def main() -> int:
    parser = argparse.ArgumentParser(description="Download pinned public payload & benign parameter lists for external detector eval.")
    parser.add_argument("--out", type=pathlib.Path, default=DEFAULT_OUT)
    parser.add_argument("--timeout", type=float, default=20.0)
    args = parser.parse_args()

    out_dir: pathlib.Path = args.out
    out_dir.mkdir(parents=True, exist_ok=True)

    attacks: list[dict[str, str | bool]] = []
    manifest: list[dict[str, str | int]] = []
    weak_total = 0

    for spec in SOURCES:
        try:
            lines, digest = _fetch_verified_lines(spec, timeout=args.timeout)
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            print(f"ERROR: failed to download {spec.name} ({spec.url}): {exc}", file=sys.stderr)
            return 1

        selected = lines[: spec.max_lines]
        weak_count = 0
        for line in selected:
            weak_reason = _classify_weak_label(spec.attack_type, line)
            is_weak = bool(weak_reason)
            if is_weak:
                weak_count += 1
            attacks.append(
                {
                    "attack_type": spec.attack_type,
                    "variant": spec.name,
                    "method": "GET",
                    "endpoint": "/search",
                    "payload": line,
                    "weak_label": is_weak,
                    "weak_reason": weak_reason,
                }
            )
        weak_total += weak_count
        manifest.append(
            {
                "name": spec.name,
                "role": "attack",
                "repo": spec.repo,
                "license": spec.license,
                "commit": spec.commit,
                "sha256": digest,
                "count": len(selected),
                "weak_label_count": weak_count,
            }
        )
        print(f"Fetched {spec.name}: {len(selected)} samples ({weak_count} weak_label, sha256={digest[:16]}...)")

    benign: list[dict[str, str]] = list(BENIGN_BASELINE)
    try:
        param_lines, param_sha = _fetch_verified_lines(BENIGN_PARAMS_SPEC, timeout=args.timeout)
        ep_lines, ep_sha = _fetch_verified_lines(BENIGN_ENDPOINTS_SPEC, timeout=args.timeout)
        synthesized_benign = _build_public_benign(param_lines, ep_lines, count=240)
        benign.extend(synthesized_benign)
        manifest.append(
            {
                "name": BENIGN_PARAMS_SPEC.name,
                "role": "benign_param_names",
                "repo": BENIGN_PARAMS_SPEC.repo,
                "license": BENIGN_PARAMS_SPEC.license,
                "commit": BENIGN_PARAMS_SPEC.commit,
                "sha256": param_sha,
                "count": len(synthesized_benign),
                "note": "Public parameter names synthesized into GET/POST requests; NOT real production traffic.",
            }
        )
        manifest.append(
            {
                "name": BENIGN_ENDPOINTS_SPEC.name,
                "role": "benign_api_endpoints",
                "repo": BENIGN_ENDPOINTS_SPEC.repo,
                "license": BENIGN_ENDPOINTS_SPEC.license,
                "commit": BENIGN_ENDPOINTS_SPEC.commit,
                "sha256": ep_sha,
                "count": len(ep_lines),
                "note": "Public API path names synthesized into GET/POST requests; NOT real production traffic.",
            }
        )
        print(
            f"Fetched benign lists: {len(synthesized_benign)} synthesized public-param requests "
            f"+ {len(BENIGN_BASELINE)} handcrafted baseline (NOT real production traffic)"
        )
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        print(f"ERROR: failed to download public benign lists: {exc}", file=sys.stderr)
        return 1

    (out_dir / "attacks.json").write_text(json.dumps(attacks, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out_dir / "benign.json").write_text(
        json.dumps(benign, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"Wrote {len(attacks)} attacks ({len(attacks) - weak_total} strong / {weak_total} weak_label) "
        f"and {len(benign)} benign samples to {out_dir}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
