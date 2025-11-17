#!/usr/bin/env python3
"""
Batch-execute an RTR CloudFile against a CSV-provided list of AIDs and parse JSON output.

CSV format:
  aid
  <device_aid_1>
  <device_aid_2>
  ...

Examples:
  # Run a cloudfile with no args on AIDs in hosts.csv
  python rtr_cloudfile_batch_csv.py --csv hosts.csv --cloudfile ShellCracker

  # Pass command-line args to the cloudfile and increase timeout
  python rtr_cloudfile_batch_csv.py --csv hosts.csv --cloudfile AnyScript \
      --script-args "--mode quick --limit 50" --timeout 120

  # Queue for offline hosts
  python rtr_cloudfile_batch_csv.py --csv hosts.csv --cloudfile Parse-LnkFiles --queue-offline

Auth:
  Set environment variables FALCON_CLIENT_ID and FALCON_CLIENT_SECRET
  or pass -k / -s.

Required API scopes:
  Hosts: READ
  Real Time Response: READ, WRITE
  Real Time Response Admin: READ, WRITE
"""

import csv
import json
import os
import sys
from argparse import ArgumentParser, RawTextHelpFormatter, REMAINDER
from typing import List, Tuple

try:
    from falconpy import Hosts, RealTimeResponse, RealTimeResponseAdmin
except ImportError:
    print("This script requires 'crowdstrike-falconpy'. Install: pip install crowdstrike-falconpy")
    sys.exit(1)


# ---------- CLI ----------

def parse_args():
    p = ArgumentParser(description=__doc__, formatter_class=RawTextHelpFormatter)
    p.add_argument("-k", "--falcon_client_id", help="CrowdStrike Falcon API Client ID")
    p.add_argument("-s", "--falcon_client_secret", help="CrowdStrike Falcon API Client Secret")
    p.add_argument("--csv", required=True, help="Path to CSV file with header 'aid' and device AID rows.")
    p.add_argument("-t", "--timeout", type=int, default=60,
                   help="Overall RTR command timeout in seconds (max 300). Default: 60")
    p.add_argument("--queue-offline", action="store_true",
                   help="Queue execution for offline hosts (persist_all=true).")
    p.add_argument("--cloudfile", required=True, help="Cloudfile (script) name to execute.")
    # capture everything after `--` as script args
    p.add_argument("--script_args", default=None, nargs=REMAINDER,
                   help="Arguments passed to the cloudfile via -CommandLine (unquoted string).")
    p = p.parse_args()
    
    script_args = p.script_args or []
    if script_args and script_args[0] == "--":
        script_args = script_args[1:]
    p.script_args = script_args
    
    return p


# ---------- Helpers ----------

def read_aids_from_csv(path: str) -> List[str]:
    """
    Build a list of AID targets frp, the provided CSV file.
    """   
    aids: List[str] = []
    with open(path, newline="", encoding="utf-8") as f:
        r = csv.DictReader(f)
        if "aid" not in r.fieldnames:
            raise ValueError("CSV is missing required header 'aid'.")
        for row in r:
            val = (row.get("aid") or "").strip()
            if val:
                aids.append(val)
    # Remove duplicates while preserving order
    seen = set()
    uniq = []
    for a in aids:
        if a not in seen:
            seen.add(a)
            uniq.append(a)
    return uniq


def build_runscript_command(cloudfile: str, script_args: str | None) -> str:
    """
    Build the RTR runscript command string for a CloudFile.
    Example -> runscript -CloudFile="MyScript" -CommandLine="--flag value"
    """
    cmd = fr'runscript -CloudFile="{cloudfile}"'
    if script_args:
        cmd += fr' -CommandLine="{script_args}"'
    else:
        cmd += fr' -CommandLine=""'
    return cmd


def safe_json_extract(stdout: str) -> Tuple[object | None, str | None]:
    """
    Try to parse JSON from stdout robustly.
    1) json.loads(stdout)
    2) Fallback: extract first '{'..last '}' block and attempt to parse.
    Returns: (parsed_obj or None, error_text or None)
    """
    if not stdout:
        return None, "No stdout received."
    txt = stdout.strip()
    try:
        return json.loads(txt), None
    except Exception:
        start = txt.find("{")
        end = txt.rfind("}")
        if start != -1 and end != -1 and end > start:
            snippet = txt[start:end+1]
            try:
                return json.loads(snippet), None
            except Exception as e2:
                return None, f"Failed to parse JSON from detected block: {e2}"
        return None, "Failed to parse JSON (no JSON object detected)."


# ---------- Main ----------

def main():
    args = parse_args()

    client_id = args.falcon_client_id or os.getenv("FALCON_CLIENT_ID")
    client_secret = args.falcon_client_secret or os.getenv("FALCON_CLIENT_SECRET")
    if not client_id or not client_secret:
        print("ERROR: Missing Falcon API credentials. Set FALCON_CLIENT_ID / FALCON_CLIENT_SECRET or pass -k/-s.")
        sys.exit(2)

    # Enforce API timeout bounds (~5 minutes max for batch calls)
    timeout = max(10, min(args.timeout, 300))

    try:
        aids = read_aids_from_csv(args.csv)
        print(f"A total of {len(aids)} identified.")
    except Exception as e:
        print(f"ERROR reading CSV: {e}")
        sys.exit(3)
    if not aids:
        print("No AIDs found in CSV; nothing to do.")
        sys.exit(0)

    cloudfile = args.cloudfile
    script_args = ' '.join(args.script_args)

    # Connect to CrowdStrike service collections
    hosts = Hosts(client_id=client_id, client_secret=client_secret)
    rtr = RealTimeResponse(auth_object=hosts.auth_object)
    rtr_admin = RealTimeResponseAdmin(auth_object=hosts.auth_object)

    # Optional: fetch hostnames for prettier output (not required for execution)
    # If any fail to resolve, we will fall back to AID.
    aid_to_name = {}
    try:
        detail = hosts.get_device_details(ids=aids)["body"]["resources"]
        aid_to_name = {d.get("device_id"): d.get("hostname", d.get("device_id")) for d in detail}
    except Exception:
        aid_to_name = {a: a for a in aids}

    # Start a batch session for all provided AIDs
    session_init = rtr.batch_init_sessions(host_ids=aids)
    if session_init.get("status_code") != 201:
        print("ERROR: Failed to initialize RTR batch session. Check scopes and AIDs.")
        sys.exit(4)

    batch_id = session_init["body"]["batch_id"]
    sessions = session_init["body"]["resources"]
    session_ids = [sessions[aid]["session_id"] for aid in sessions if "session_id" in sessions[aid]]

    # Execute the cloudfile with optional CommandLine
    command_string = build_runscript_command(cloudfile, script_args)
    cloud_request = rtr_admin.batch_admin_command(
        base_command="runscript",
        batch_id=batch_id,
        timeout_duration=f"{timeout}s",
        command_string=command_string,
        persist_all=bool(args.queue_offline),
    )

    # Close sessions (best-effort)
    for sid in session_ids:
        try:
            rtr.delete_session(session_id=sid)
        except Exception:
            pass

    # Build final JSON report
    report = {
        "cloudfile": cloudfile,
        "script_args": script_args,
        "timeout_seconds": timeout,
        "queued_for_offline": bool(args.queue_offline),
        "targets": len(aids),
        "results": {}
    }

    if cloud_request.get("status_code") == 201:
        combined = cloud_request["body"]["combined"]["resources"]
        for aid, payload in combined.items():
            host_display = aid_to_name.get(aid, aid)
            stdout = payload.get("stdout") or ""
            stderr = payload.get("stderr") or ""
            errors = payload.get("errors") or []

            parsed, parse_err = safe_json_extract(stdout)

            report["results"][host_display] = {
                "aid": aid,
                "parsed_json": parsed,
                "parse_error": parse_err,
                "raw_stdout": stdout if parsed is None else None,  # raw only when parse failed
                "stderr": stderr or None,
                "rtr_errors": errors or None
            }
    else:
        report["api_error"] = cloud_request.get("body", {}).get("errors", [{"message": "Unknown RTR error"}])

    # Emit a single JSON document to stdout
    with open("output.json", "w") as f:
        f.write(json.dumps(report, indent=4))
    
    print(f"Finished")


if __name__ == "__main__":
    main()