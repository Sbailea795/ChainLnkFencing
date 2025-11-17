#!/usr/bin/env python3
"""
Bulk RTR file retrieval from CrowdStrike Falcon devices using falconpy.

Reads a CSV (no headers) with rows containing:
    AID, file_path

Establishes a Real Time Response (RTR) session per host, runs an RTR `get` command,
waits for cloud upload completion, resolves the SHA for the uploaded file,
and downloads the content as a local .7z archive per host.

Exit codes:
  0 = success (some individual rows may still have failed; see log)
  2 = missing credentials
  3 = CSV read/parse error
  4 = RTR session or command error
  5 = download/write error
"""

from __future__ import annotations

import argparse
import csv
import logging
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

from falconpy import RealTimeResponse  # type: ignore

# ---------- Constants ----------
MAX_TIMEOUT_SECONDS = 300
MIN_TIMEOUT_SECONDS = 10
DEFAULT_TIMEOUT_SECONDS = 60
DEFAULT_POLL_INTERVAL = 2  # seconds
DEFAULT_WRITE_RETRIES = 3

# ---------- Models ----------

@dataclass(frozen=True)
class Target:
    aid: str
    file_path: str


# ---------- CLI ----------

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--csv", required=True,
        help="Path to CSV file (no headers). Expects two columns per row: AID, file_path")
    parser.add_argument("-k", "--falcon_client_id",
        help="CrowdStrike Falcon API Client ID (or set FALCON_CLIENT_ID env var)")
    parser.add_argument("-s", "--falcon_client_secret",
        help="CrowdStrike Falcon API Client Secret (or set FALCON_CLIENT_SECRET env var)")
    parser.add_argument("-t", "--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS,
        help=f"RTR command timeout in seconds (min {MIN_TIMEOUT_SECONDS}, max {MAX_TIMEOUT_SECONDS}). Default: {DEFAULT_TIMEOUT_SECONDS}")
    parser.add_argument("--output-dir", default=".",
        help="Directory to write the downloaded .7z files. Default: current directory")
    parser.add_argument("--poll-interval", type=int, default=DEFAULT_POLL_INTERVAL,
        help=f"Seconds between status polls for cloud upload completion. Default: {DEFAULT_POLL_INTERVAL}")
    parser.add_argument( "--debug", action="store_true", 
        help="Enable debug logging")
    
    return parser.parse_args()


# ---------- Helpers ----------

def clamp_timeout(seconds: int) -> int:
    return max(MIN_TIMEOUT_SECONDS, min(seconds, MAX_TIMEOUT_SECONDS))


def setup_logging(debug: bool) -> None:
    level = logging.DEBUG if debug else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)-8s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )


def load_targets_from_csv(path: str) -> List[Target]:
    targets: List[Target] = []
    csv_path = Path(path)

    if not csv_path.is_file():
        raise FileNotFoundError(f"CSV not found: {csv_path}")

    with csv_path.open(mode="r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.reader(fh)
        for idx, row in enumerate(reader, start=1):
            # Skip empty or malformed rows but log them
            if not row or len(row) < 2:
                logging.warning("Skipping row %d: expected 2 columns (aid,file_path), got: %s", idx, row)
                continue

            aid = (row[0] or "").strip()
            file_path = (row[1] or "").strip()

            if not aid or not file_path:
                logging.warning("Skipping row %d: blank AID or file_path", idx)
                continue

            targets.append(Target(aid=aid, file_path=file_path))

    return targets


def ensure_output_dir(path: str) -> Path:
    out = Path(path).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)
    return out


def safe_basename(path: str) -> str:
    """Return the basename for a path as it would appear on the endpoint."""
    # We don't know remote OS; this handles both / and \ separators.
    return Path(path.replace("\\", "/")).name


def rtr_start_session(rtr: RealTimeResponse, device_id: str) -> str:
    resp = rtr.init_session(device_id=device_id)
    status = resp.get("status_code")
    if status not in (200, 201):
        raise RuntimeError(f"Failed to start session for {device_id}; status={status}, body={resp}")
    resources = resp.get("body", {}).get("resources") or []
    if not resources:
        raise RuntimeError(f"No session resources returned for {device_id}: {resp}")
    session_id = resources[0].get("session_id")
    if not session_id:
        raise RuntimeError(f"Missing session_id in response for {device_id}: {resp}")
    return session_id


def rtr_execute_get(rtr: RealTimeResponse, device_id: str, session_id: str, file_path: str, timeout_seconds: int) -> str:
    cmd = f'get "{file_path}"'
    resp = rtr.execute_active_responder_command(
        base_command="get",
        device_id=device_id,
        session_id=session_id,
        timeout_duration=f"{timeout_seconds}s",
        command_string=cmd
    )
    resources = resp.get("body", {}).get("resources") or []
    if not resources or "cloud_request_id" not in resources[0]:
        raise RuntimeError(f"Failed to issue get command for {device_id} {file_path}: {resp}")
    return resources[0]["cloud_request_id"]


def rtr_wait_for_completion(rtr: RealTimeResponse, cloud_request_id: str, poll_interval: float, overall_deadline_epoch: float) -> dict:
    """Poll until `complete` and we have stdout/stderr, or we hit the overall deadline."""
    while True:
        now = time.time()
        if now >= overall_deadline_epoch:
            raise TimeoutError(f"Timed out waiting for cloud request {cloud_request_id} to complete")

        resp = rtr.check_active_responder_command_status(cloud_request_id=cloud_request_id)
        resources = resp.get("body", {}).get("resources") or [{}]
        status_obj = resources[0]

        complete = bool(status_obj.get("complete"))
        stdout = status_obj.get("stdout")
        stderr = status_obj.get("stderr")

        if complete and (stdout or stderr):
            return status_obj

        time.sleep(poll_interval)


def rtr_resolve_sha_for_request(rtr: RealTimeResponse, session_id: str, cloud_request_id: str) -> Optional[str]:
    resp = rtr.list_files_v2(session_id)
    files = resp.get("body", {}).get("resources") or []
    for entry in files:
        if entry.get("cloud_request_id") == cloud_request_id:
            return entry.get("sha256")
    return None


def rtr_download_to_7z(rtr: RealTimeResponse, session_id: str, sha256: str, endpoint_file_name: str, output_path: Path, write_retries: int = DEFAULT_WRITE_RETRIES) -> Path:
    """
    Downloads the extracted file contents and writes them to a .7z archive
    (Falcon returns the data wrapped in a 7z). Retries on transient write failures.
    """
    attempt = 0
    last_exc: Optional[Exception] = None

    # Make a stable filename with AID + timestamp outside this function.
    # Here we just write the bytes we receive.
    for attempt in range(1, write_retries + 1):
        try:
            content = rtr.get_extracted_file_contents(
                session_id=session_id,
                sha256=sha256,
                filename=endpoint_file_name
            )
            # content is expected to be bytes
            if not isinstance(content, (bytes, bytearray)):
                raise ValueError("RTR returned non-bytes content")

            with output_path.open("wb") as fh:
                fh.write(content)

            return output_path

        except Exception as exc:
            last_exc = exc
            logging.warning(
                "Write attempt %d/%d failed for %s (%s). Retrying...",
                attempt, write_retries, output_path.name, exc
            )
            time.sleep(1.0)

    # Exhausted retries
    assert last_exc is not None
    raise last_exc


def process_target(rtr: RealTimeResponse, target: Target, timeout_seconds: int, poll_interval: float, out_dir: Path) -> Tuple[bool, str]:
    """
    Process a single (AID, file_path) target:
      - start session
      - issue get
      - wait for completion
      - resolve sha
      - download file to .7z
      - delete session
    Returns (success, message)
    """
    session_id: Optional[str] = None
    started_at = time.time()
    overall_deadline = started_at + timeout_seconds

    try:
        logging.info("Starting session for AID=%s", target.aid)
        session_id = rtr_start_session(rtr, target.aid)
        logging.debug("Session started: %s (AID=%s)", session_id, target.aid)

        cloud_request_id = rtr_execute_get(
            rtr=rtr,
            device_id=target.aid,
            session_id=session_id,
            file_path=target.file_path,
            timeout_seconds=timeout_seconds
        )
        logging.info("Requested get for '%s' (request_id=%s)", target.file_path, cloud_request_id)

        status_obj = rtr_wait_for_completion(
            rtr=rtr,
            cloud_request_id=cloud_request_id,
            poll_interval=poll_interval,
            overall_deadline_epoch=overall_deadline
        )

        stderr = (status_obj.get("stderr") or "").strip()
        if stderr:
            logging.warning("RTR stderr for AID=%s path='%s': %s", target.aid, target.file_path, stderr)

        # Resolve SHA for the uploaded file
        sha256 = rtr_resolve_sha_for_request(rtr, session_id, cloud_request_id)
        if not sha256:
            return False, f"Could not resolve SHA for request_id={cloud_request_id} (AID={target.aid})"

        # Build output filename: <aid>-<epoch>.7z
        nonce = int(time.time())
        out_name = f"{target.aid}-{nonce}.7z"
        out_path = out_dir / out_name
        endpoint_name = safe_basename(target.file_path)

        logging.info("Downloading (sha=%s) to %s", sha256, out_path)
        rtr_download_to_7z(
            rtr=rtr,
            session_id=session_id,
            sha256=sha256,
            endpoint_file_name=endpoint_name,
            output_path=out_path
        )

        return True, f"Saved {out_path.name}"

    except TimeoutError as te:
        return False, f"Timeout for AID={target.aid} path='{target.file_path}': {te}"
    except Exception as exc:
        return False, f"Error for AID={target.aid} path='{target.file_path}': {exc}"
    finally:
        if session_id:
            try:
                rtr.delete_session(session_id)
                logging.debug("Deleted session %s (AID=%s)", session_id, target.aid)
            except Exception as exc:
                logging.warning("Failed to delete session %s (AID=%s): %s", session_id, target.aid, exc)


# ---------- Main ----------

def main() -> int:
    args = parse_args()
    setup_logging(args.debug)

    client_id = args.falcon_client_id or os.getenv("FALCON_CLIENT_ID")
    client_secret = args.falcon_client_secret or os.getenv("FALCON_CLIENT_SECRET")

    if not client_id or not client_secret:
        logging.error("Missing Falcon API credentials. Set env vars or pass -k/-s.")
        return 2

    timeout_seconds = clamp_timeout(args.timeout)
    out_dir = ensure_output_dir(args.output_dir)

    try:
        targets = load_targets_from_csv(args.csv)
    except Exception as e:
        logging.error("Error reading CSV: %s", e)
        return 3

    if not targets:
        logging.info("No valid rows in CSV; nothing to do.")
        return 0

    # Initialize RTR client
    rtr = RealTimeResponse(
        client_id=client_id,
        client_secret=client_secret,
        debug=args.debug  # Enables falconpy debug if requested
    )

    successes = 0
    failures = 0

    for t in targets:
        logging.info("Processing AID=%s path='%s'", t.aid, t.file_path)
        ok, msg = process_target( rtr=rtr, target=t, timeout_seconds=timeout_seconds, poll_interval=args.poll_interval, out_dir=out_dir)
        if ok:
            successes += 1
            logging.info("[OK] %s", msg)
        else:
            failures += 1
            logging.error("[FAIL] %s", msg)

    logging.info("DONE. Successes=%d Failures=%d", successes, failures)

    # If any failed, return a non-zero but not "fatal" code
    if failures > 0 and successes == 0:
        # Everything failed -> more severe
        return 4
    if failures > 0:
        return 5
    return 0


if __name__ == "__main__":
    sys.exit(main())
