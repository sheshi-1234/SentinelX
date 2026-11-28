#!/usr/bin/env python3
import json
import os
import signal
import sys
import time
import urllib.error
import urllib.request

SENTINELX_URL = os.environ.get("SENTINELX_URL", "http://192.168.118.1:8000/api/ingest/wazuh")
SENTINELX_API_KEY = os.environ.get("SENTINELX_API_KEY", "").strip()
ALERTS_FILE = os.environ.get("ALERTS_FILE", "/var/ossec/logs/alerts/alerts.json")
STATE_FILE = os.environ.get("STATE_FILE", "/var/lib/sentinelx-forwarder/state.json")
MIN_LEVEL = int(os.environ.get("MIN_LEVEL", "7"))
POLL_INTERVAL = float(os.environ.get("POLL_INTERVAL", "2.0"))

running = True

def handle_signal(signum, _frame):
    global running
    print(f"[sentinelx-forwarder] Received signal {signum}, shutting down.", flush=True)
    running = False

signal.signal(signal.SIGTERM, handle_signal)
signal.signal(signal.SIGINT, handle_signal)

def load_state() -> dict:
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return {"inode": int(data.get("inode", 0)), "offset": int(data.get("offset", 0))}
    except (FileNotFoundError, ValueError, KeyError):
        return {"inode": 0, "offset": 0}

def save_state(inode: int, offset: int) -> None:
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    tmp = f"{STATE_FILE}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"inode": inode, "offset": offset}, f)
    os.replace(tmp, STATE_FILE)

def should_forward(event: dict) -> bool:
    rule = event.get("rule") or {}
    try:
        rule_id = int(rule.get("id", 0))
    except (TypeError, ValueError):
        rule_id = 0
    try:
        level = int(rule.get("level", 0))
    except (TypeError, ValueError):
        level = 0
    return rule_id >= 100000 or level >= MIN_LEVEL

def post_alert(event: dict) -> tuple[bool, str]:
    payload = json.dumps(event).encode("utf-8")
    req = urllib.request.Request(
        SENTINELX_URL,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-API-Key": SENTINELX_API_KEY,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return True, f"HTTP {resp.status}: {body[:160]}"
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")[:160]
        return False, f"HTTP {e.code}: {detail}"
    except Exception as e:
        return False, f"Network error: {e}"

def main() -> int:
    if not SENTINELX_API_KEY:
        print("[sentinelx-forwarder] ERROR: SENTINELX_API_KEY is not set.", file=sys.stderr, flush=True)
        return 1

    state = load_state()
    print(
        f"[sentinelx-forwarder] Started. Target={SENTINELX_URL} File={ALERTS_FILE} "
        f"MinLevel={MIN_LEVEL} State={state}",
        flush=True,
    )

    while running:
        try:
            st = os.stat(ALERTS_FILE)
        except FileNotFoundError:
            time.sleep(POLL_INTERVAL)
            continue

        if state["inode"] != st.st_ino or st.st_size < state["offset"]:
            print(
                f"[sentinelx-forwarder] File initialized/rotated "
                f"(inode {state['inode']} -> {st.st_ino}, offset {state['offset']} -> 0).",
                flush=True,
            )
            state = {"inode": st.st_ino, "offset": 0}
            save_state(state["inode"], state["offset"])

        dirty = False
        try:
            with open(ALERTS_FILE, "rb") as f:
                f.seek(state["offset"])
                while running:
                    line = f.readline()
                    if not line:
                        break
                    if not line.endswith(b"\n"):
                        # Partial line still being flushed by Wazuh; wait for next poll.
                        break

                    next_offset = f.tell()
                    text = line.decode("utf-8", errors="replace").strip()
                    if not text:
                        state["offset"] = next_offset
                        dirty = True
                        continue

                    try:
                        event = json.loads(text)
                    except json.JSONDecodeError:
                        print(f"[sentinelx-forwarder] Skipping malformed JSON at offset {state['offset']}", flush=True)
                        state["offset"] = next_offset
                        dirty = True
                        continue

                    if should_forward(event):
                        rule = event.get("rule") or {}
                        ok, info = post_alert(event)
                        if not ok:
                            print(
                                f"[sentinelx-forwarder] Delivery failed for rule {rule.get('id')} "
                                f"({info}); retrying after backoff.",
                                flush=True,
                            )
                            if dirty:
                                save_state(state["inode"], state["offset"])
                                dirty = False
                            time.sleep(5.0)
                            break
                        print(
                            f"[sentinelx-forwarder] Forwarded rule {rule.get('id')} "
                            f"(id={event.get('id')}) -> {info}",
                            flush=True,
                        )
                        state["offset"] = next_offset
                        save_state(state["inode"], state["offset"])
                        dirty = False
                    else:
                        state["offset"] = next_offset
                        dirty = True
        except FileNotFoundError:
            pass

        if dirty:
            save_state(state["inode"], state["offset"])

        time.sleep(POLL_INTERVAL)

    return 0

if __name__ == "__main__":
    sys.exit(main())
