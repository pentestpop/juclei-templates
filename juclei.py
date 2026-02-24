#!/usr/bin/env python3
"""
Generate individual Nuclei templates from Julius-style probe YAML files.

Usage (from repo root):

  # simplest: probes -> ./nuclei-templates
  python3 scripts/julius_to_nuclei.py -o nuclei-templates

  # custom input / output:
  python3 scripts/julius_to_nuclei.py -i path/to/probes -o path/to/out
"""

import argparse
import glob
import os
import sys
from typing import Any, Dict, List

import yaml


def julius_match_to_nuclei(m: Dict[str, Any]) -> Dict[str, Any]:
    """
    Convert a single Julius match rule into a Nuclei matcher.

    Julius rule types (from CLAUDE.md):
      - status
      - body.contains
      - body.prefix
      - header.contains
      - header.prefix
      - content-type
    """
    rule_type = m.get("type")
    value = m.get("value")
    if value is None:
        value = ""
    value = str(value)
    negative = bool(m.get("not", False))

    # Status code matcher
    if rule_type == "status":
        return {
            "type": "status",
            "status": [int(value)],
        }

    # Body contains / prefix (both map to word match on body)
    if rule_type in ("body.contains", "body.prefix"):
        return {
            "type": "word",
            "part": "body",
            "words": [value],
            "negative": negative or None,
        }

    # Content-Type header
    if rule_type == "content-type":
        return {
            "type": "word",
            "part": "header",
            "words": [value],
            "negative": negative or None,
        }

    # Generic header contains / prefix.
    # Nuclei doesn't directly match on a specific header key in simple templates,
    # so we just look for the value in the headers section.
    if rule_type in ("header.contains", "header.prefix"):
        header_val = value
        return {
            "type": "word",
            "part": "header",
            "words": [header_val],
            "negative": negative or None,
        }

    # Fallback: treat as body word matcher.
    return {
        "type": "word",
        "part": "body",
        "words": [value],
        "negative": negative or None,
    }


def clean_matcher(m: Dict[str, Any]) -> Dict[str, Any]:
    """Remove keys with None values from a matcher."""
    return {k: v for k, v in m.items() if v is not None}


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate Nuclei templates from Julius-style probe YAML files."
    )
    parser.add_argument(
        "-i",
        "--input",
        dest="input_dir",
        default="probes",
        help="Directory containing Julius probe YAML files (default: probes)",
    )
    parser.add_argument(
        "-o",
        "--output",
        dest="output_dir",
        required=True,
        help="Output directory for generated Nuclei templates (required)",
    )
    args = parser.parse_args()

    probes_dir = args.input_dir
    output_dir = args.output_dir

    probe_glob = os.path.join(probes_dir, "*.yaml")
    probe_paths = sorted(glob.glob(probe_glob))

    if not probe_paths:
        print(f"No probes found matching {probe_glob}", file=sys.stderr)
        sys.exit(1)

    os.makedirs(output_dir, exist_ok=True)

    for probe_path in probe_paths:
        with open(probe_path, "r", encoding="utf-8") as f:
            try:
                data = yaml.safe_load(f)
            except yaml.YAMLError as e:
                print(f"Failed to parse YAML in {probe_path}: {e}", file=sys.stderr)
                continue

        if not isinstance(data, dict):
            continue

        probe_name = data.get("name") or os.path.splitext(os.path.basename(probe_path))[0]
        requests: List[Dict[str, Any]] = data.get("requests") or []

        template: Dict[str, Any] = {
            "id": probe_name,
            "info": {
                "name": probe_name,
                "author": "julius-project",
                "severity": "info",
                "description": data.get("description", f"Nuclei template generated from Julius probe {probe_name}."),
                "reference": [
                    "https://github.com/projectdiscovery/nuclei-templates",
                ],
                "tags": "tech,llm,fingerprint,julius",
            },
            "http": [],
        }

        for idx, req in enumerate(requests):
            if not isinstance(req, dict):
                continue

            if req.get("type") != "http":
                # Only HTTP probes are supported for Nuclei templates.
                continue

            name = f"{probe_name}-{idx}"
            method = str(req.get("method", "GET")).upper()
            path_val = req.get("path", "/")

            if isinstance(path_val, list):
                paths = [str(p) for p in path_val]
            else:
                paths = [str(path_val)]

            headers = req.get("headers") or None
            body = req.get("body") or None

            match_rules = req.get("match") or []
            if not isinstance(match_rules, list):
                match_rules = []

            matchers: List[Dict[str, Any]] = [
                clean_matcher(julius_match_to_nuclei(m)) for m in match_rules if isinstance(m, dict)
            ]

            http_entry: Dict[str, Any] = {
                "name": name,
                "method": method,
                "path": [f"{{{{BaseURL}}}}{p}" for p in paths],
            }

            if headers:
                http_entry["headers"] = headers
            if body:
                http_entry["body"] = body
            if matchers:
                http_entry["matchers"] = matchers
                http_entry["matchers-condition"] = "and"

            template["http"].append(http_entry)

        if not template["http"]:
            # No HTTP requests -> nothing to write.
            continue

        out_name = f"{probe_name}.yaml"
        out_path = os.path.join(output_dir, out_name)
        with open(out_path, "w", encoding="utf-8") as out_f:
            yaml.safe_dump(template, out_f, sort_keys=False)
        print(f"Wrote {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()

