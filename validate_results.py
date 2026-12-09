#!/usr/bin/env python3
"""Offline validation of one explicit evaluation directory; never runs lab commands."""
import argparse
import csv
import hashlib
import inspect
import io
import json
import math
import pathlib
import re
import sys
from types import SimpleNamespace

import evaluation as ev

REL_TOL = 1e-9
ABS_TOL = 1e-12
METRICS = ev.FIELDS[ev.FIELDS.index("http_version"):ev.FIELDS.index("error")]
RAW_FIELDS = ("timestamp_utc", "finished_utc", "exit_code", "host_timeout",
              "wall_time_s", "raw_log")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def equal(left, right):
    if isinstance(right, bool):
        return type(left) is bool and left == right
    if isinstance(right, (int, float)):
        return (type(left) in (int, float) and math.isfinite(left) and math.isfinite(right)
                and math.isclose(left, right, rel_tol=REL_TOL, abs_tol=ABS_TOL))
    return type(left) is type(right) and left == right


def csv_equal(text, value):
    if value is None:
        return text == ""
    if type(value) in (int, float):
        try:
            return equal(float(text), value)
        except (ValueError, TypeError):
            return False
    return text == str(value)


def validate(directory):
    """Write validation.json only. Return report, including failures on incomplete runs."""
    directory = pathlib.Path(directory).resolve()
    source_path = pathlib.Path(ev.__file__).resolve()
    source_bytes = source_path.read_bytes()
    report = {
        "validated_utc": ev.now(), "directory": str(directory),
        "evaluation_source_sha256": sha(source_bytes),
        "classifier_source_sha256": sha(inspect.getsource(ev.classify).encode("utf-8")),
        "validator_source_sha256": sha(pathlib.Path(__file__).read_bytes()),
        "source_note": "current offline classifier; not a claim about source loaded by the original run",
        "numeric_tolerance": {"relative": REL_TOL, "absolute": ABS_TOL},
        "csv_sha256": None, "results_sha256": None, "metadata_sha256": None,
        "raw_hashes": {}, "raw_count": 0, "reclassified_count": 0,
        "expected_trial_count": None, "failed_records": [], "errors": [],
    }
    errors = report["errors"]

    def load(name, hash_key=None):
        data = (directory / name).read_bytes()
        if hash_key:
            report[hash_key] = sha(data)
        return json.loads(data)

    try:
        # Hash all raw command records, including counters, versions and restoration.
        raw_records = {}
        for path in sorted(directory.glob("[0-9]*-*.json")):
            data = path.read_bytes()
            report["raw_hashes"][path.name] = sha(data)
            try:
                record = json.loads(data)
                if not isinstance(record, dict):
                    raise ValueError("not an object")
                raw_records[path.name] = record
            except (ValueError, TypeError) as error:
                errors.append(f"{path.name}: invalid raw JSON: {error}")
        report["raw_count"] = len(report["raw_hashes"])
        metadata = load("metadata.json", "metadata_sha256")
        csv_bytes = (directory / "results.csv").read_bytes()
        report["csv_sha256"] = sha(csv_bytes)
        summary = load("results.json", "results_sha256")
        reader = csv.DictReader(io.StringIO(csv_bytes.decode("utf-8"), newline=""))
        csv_rows = list(reader)
        if reader.fieldnames != list(ev.FIELDS):
            errors.append("CSV header does not match evaluation.FIELDS")
        rows = summary["results"]
        if not isinstance(rows, list):
            raise ValueError("results must be a list")
        if len(csv_rows) != len(rows):
            errors.append(f"JSON/CSV row count mismatch: {len(rows)} / {len(csv_rows)}")
        if type(summary.get("completed_trials")) is not int or summary["completed_trials"] != len(rows):
            errors.append("completed_trials differs from JSON row count")
        if summary.get("passed") is not True or summary.get("failures") != []:
            errors.append(f"original evaluation reports failure: {summary.get('failures')}")
        if not summary.get("finished_utc"):
            errors.append("missing evaluation completion timestamp")
        for key, expected in (("policies", ev.POLICIES), ("clients", ev.CLIENTS),
                              ("protocols", ev.PROTOCOLS)):
            if metadata.get(key) != list(expected):
                raise ValueError(f"metadata {key} does not describe the full supported matrix")
        config = metadata["configuration"]
        for key in ("allowed_trials", "denied_trials", "fixture_bytes"):
            if type(config.get(key)) is not int or config[key] < 1:
                raise ValueError(f"invalid metadata configuration.{key}")
        args = SimpleNamespace(**config)
        expected_trials = {}
        for policy in metadata["policies"]:
            for client in metadata["clients"]:
                for protocol in metadata["protocols"]:
                    allowed = ev.expected_allowed(policy, client, protocol)
                    count = config["allowed_trials"] if allowed else config["denied_trials"]
                    for trial in range(1, count + 1):
                        expected_trials[(policy, client, protocol, trial)] = (allowed, count)
        report["expected_trial_count"] = len(expected_trials)
        seen, referenced = set(), set()
        for index, row in enumerate(rows):
            label = f"row {index + 1}"
            try:
                if not isinstance(row, dict):
                    raise ValueError("row is not an object")
                label = str(row.get("raw_log", label))
                unknown = set(row) - set(ev.FIELDS)
                if unknown:
                    errors.append(f"{label}: unknown JSON fields {sorted(unknown)}")
                if index < len(csv_rows):
                    csv_row = csv_rows[index]
                    for field in ev.FIELDS:
                        if not csv_equal(csv_row.get(field), row.get(field)):
                            errors.append(f"{label}: CSV/JSON mismatch in {field}")
                    if None in csv_row:
                        errors.append(f"{label}: extra CSV columns")
                if type(row.get("trial")) is not int:
                    raise ValueError("trial ID is not an integer")
                key = (row["policy"], row["source"], row["protocol"], row["trial"])
                if key in seen:
                    errors.append(f"{label}: duplicate trial {key}")
                seen.add(key)
                if key not in expected_trials:
                    raise ValueError(f"unexpected matrix trial {key}")
                allowed, count = expected_trials[key]
                if type(row.get("trial_count")) is not int or row["trial_count"] != count:
                    errors.append(f"{label}: wrong trial_count")
                if row.get("expected") != ("allow" if allowed else "deny"):
                    errors.append(f"{label}: wrong policy expectation")
                name = row["raw_log"]
                if not isinstance(name, str) or pathlib.Path(name).name != name:
                    raise ValueError("raw_log must be a local basename")
                if name in referenced:
                    errors.append(f"{label}: raw record reused across trials")
                referenced.add(name)
                raw = raw_records[name]
                for field in RAW_FIELDS:
                    if not equal(row.get(field), raw.get(field)):
                        errors.append(f"{label}: raw/JSON mismatch in {field}")
                command, endpoint = ev.command_for(row["protocol"], args)
                expected_command = ["docker", "compose", "-f", "compose.yaml", "exec", "-T",
                                    row["source"], *command]
                if raw.get("command") != expected_command:
                    errors.append(f"{label}: command does not match metadata/protocol/source")
                if row.get("endpoint") != endpoint:
                    errors.append(f"{label}: wrong endpoint")
                outcome, passed, metrics, error = ev.classify(
                    raw, row["protocol"], allowed, config["fixture_bytes"])
                report["reclassified_count"] += 1
                for field, value in (("outcome", outcome), ("passed", passed), ("error", error)):
                    if not equal(row.get(field), value):
                        errors.append(f"{label}: classifier mismatch in {field}: "
                                      f"saved={row.get(field)!r}, current={value!r}")
                for field in METRICS:
                    if not equal(row.get(field), metrics.get(field)):
                        errors.append(f"{label}: classifier metric mismatch in {field}")
                if not passed:
                    report["failed_records"].append({"raw_log": name, "outcome": outcome, "error": error})
                    errors.append(f"{label}: current classifier failed ({outcome})")
            except (KeyError, ValueError, TypeError, AttributeError) as error:
                errors.append(f"{label}: {type(error).__name__}: {error}")
        for missing in sorted(set(expected_trials) - seen):
            errors.append(f"missing trial: {missing}")
        # Detect orphan trial logs even if both CSV and aggregate JSON omit them.
        trial_pattern = re.compile(
            r"^\d+-(?:" + "|".join(map(re.escape, ev.POLICIES)) + r")-(?:"
            + "|".join(map(re.escape, ev.CLIENTS)) + r")-(?:"
            + "|".join(map(re.escape, ev.PROTOCOLS)) + r")-\d+\.json$")
        for name in raw_records:
            if trial_pattern.fullmatch(name) and name not in referenced:
                errors.append(f"unreferenced raw trial: {name}")
        if source_path.read_bytes() != source_bytes:
            errors.append("evaluation source changed during validation")
        # Detect concurrent modification; all recorded hashes refer to the bytes validated.
        for name, digest in {**report["raw_hashes"], "results.csv": report["csv_sha256"],
                             "results.json": report["results_sha256"],
                             "metadata.json": report["metadata_sha256"]}.items():
            if sha((directory / name).read_bytes()) != digest:
                errors.append(f"{name}: changed during validation")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, csv.Error) as error:
        errors.append(f"validation input failure: {type(error).__name__}: {error}")
    report["passed"] = not errors
    (directory / "validation.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evaluation_directory", type=pathlib.Path)
    args = parser.parse_args()
    if not args.evaluation_directory.is_dir():
        parser.error("evaluation_directory must be an existing directory")
    report = validate(args.evaluation_directory)
    print(f"{'PASS' if report['passed'] else 'FAIL'}: "
          f"{report['reclassified_count']}/{report['expected_trial_count']} trials reclassified; "
          f"{report['raw_count']} raw files hashed")
    for error in report["errors"]:
        print(error, file=sys.stderr)
    print(args.evaluation_directory / "validation.json")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
