# /// script
# requires-python = ">=3.10"
# dependencies = ["alibabacloud-sls20201230==5.16.1"]
# ///
"""Preview or apply the Outpost audit policy to a dedicated SLS Logstore."""

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KEYS = json.loads((ROOT / "docs/sls-audit-keys.json").read_text())
INDEX = {"keys": KEYS, "scan_index": False}
BILLING = {"meteringMode": "ChargeByFunction"}
HOT_DAYS = 7


def sls_api(region, project):
    key_id = os.getenv("ALIBABA_CLOUD_ACCESS_KEY_ID")
    secret = os.getenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET")
    if not key_id or not secret:
        raise RuntimeError("Set ALIBABA_CLOUD_ACCESS_KEY_ID and ALIBABA_CLOUD_ACCESS_KEY_SECRET")

    from alibabacloud_sls20201230.client import Client
    from alibabacloud_tea_openapi import utils_models as api
    from darabonba.exceptions import ResponseException, UnretryableException
    from darabonba.runtime import RuntimeOptions

    client = Client(
        api.Config(
            region_id=region,
            endpoint=f"{region}.log.aliyuncs.com",
            access_key_id=key_id,
            access_key_secret=secret,
            security_token=os.getenv("ALIBABA_CLOUD_SECURITY_TOKEN"),
            connect_timeout=5000,
            read_timeout=15000,
        )
    )

    def call(action, method, path, body=None):
        # Keep the raw index metadata. The SDK's GetIndex model drops scan_index.
        params = api.Params(
            action=action,
            version="2020-12-30",
            protocol="HTTPS",
            pathname=path,
            method=method,
            auth_type="AK",
            style="ROA",
            req_body_type="json",
            body_type="json" if method == "GET" else "none",
        )
        request = api.OpenApiRequest(host_map={"project": project}, headers={}, body=body)
        try:
            result = client.execute(params, request, RuntimeOptions())
        except (ResponseException, UnretryableException) as exc:
            code = getattr(exc, "code", None)
            if (action, code) in {
                ("GetLogStore", "LogStoreNotExist"),
                ("GetIndex", "IndexConfigNotExist"),
            }:
                return None
            # SDK exceptions may include signed request data.
            raise RuntimeError(f"{action} failed ({code or type(exc).__name__})") from None
        if method == "GET" and not isinstance(result.get("body"), dict):
            raise RuntimeError(f"{action} returned an invalid response")
        return result.get("body")

    return call


def read_state(call, name):
    path = f"/logstores/{name}"
    store = call("GetLogStore", "GET", path)
    if store is None:
        return None
    if store.get("logstoreName") != name or not isinstance(store.get("ttl"), int):
        raise RuntimeError("Unexpected Logstore name or retention")
    return {
        "store": store,
        "billing": call("GetLogStoreMeteringMode", "GET", path + "/meteringmode"),
        "index": call("GetIndex", "GET", path + "/index"),
    }


def matches_index(index):
    if not index or index.get("line") is not None or index.get("scan_index"):
        return False
    keys = index.get("keys") or {}
    return keys.keys() == KEYS.keys() and all(
        keys[name].get(key) == value
        for name, config in KEYS.items()
        for key, value in config.items()
    )


def plan(name, state, create_days):
    path = f"/logstores/{name}"
    if state is None:
        if create_days is None:
            raise RuntimeError("Logstore missing. Set --create-days to create one.")
        store = {"logstoreName": name, "shardCount": 1, "mode": "standard", "ttl": create_days}
        if create_days > HOT_DAYS:
            store["hot_ttl"] = HOT_DAYS
        return [
            ("CreateLogStore", "POST", "/logstores", store),
            ("CreateIndex", "POST", path + "/index", INDEX),
        ]

    store = state["store"]
    changes = []
    hot = store.get("hot_ttl", store["ttl"])
    # Preserve existing IA/archive boundaries, retention and sharding.
    if hot == store["ttl"] and hot > HOT_DAYS and not store.get("infrequentAccessTTL"):
        keep = (
            "logstoreName",
            "ttl",
            "autoSplit",
            "maxSplitShard",
            "mode",
            "enable_tracking",
            "appendMeta",
            "encrypt_conf",
            "shardingPolicy",
            "telemetryType",
        )
        settings = {k: store[k] for k in keep if k in store}
        changes.append(("UpdateLogStore", "PUT", path, {**settings, "hot_ttl": HOT_DAYS}))
    if not matches_index(state["index"]):
        if state["index"] is None:
            changes.append(("CreateIndex", "POST", path + "/index", INDEX))
        else:
            changes.append(("UpdateIndex", "PUT", path + "/index", INDEX))
    if state["billing"].get("meteringMode") != BILLING["meteringMode"]:
        if state["billing"].get("meteringMode") != "ChargeByDataIngest":
            raise RuntimeError("Unknown Logstore metering mode")
        changes.append(("UpdateLogStoreMeteringMode", "PUT", path + "/meteringmode", BILLING))
    return changes


def configure(call, name, create_days, apply):
    state = read_state(call, name) if call is not None else None
    changes = plan(name, state, create_days)
    if state:
        store = state["store"]
        index = state["index"] or {}
        print(
            f"Current {state['billing']['meteringMode']} TTL={store['ttl']} "
            f"hot={store.get('hot_ttl', store['ttl'])} shards={store.get('shardCount')}"
        )
        print(
            f"Current fields={sorted(index.get('keys') or {})} "
            f"full_text={index.get('line') is not None} scan={bool(index.get('scan_index'))}"
        )
    else:
        print("New standard Logstore with ChargeByFunction billing")
    for action, _, _, body in changes:
        print(action, json.dumps({k: v for k, v in body.items() if k != "encrypt_conf"}))
    if not changes:
        print("No changes")
        return
    if not apply:
        print("Preview only")
        return
    if state:
        directory = ROOT / "target"
        directory.mkdir(exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", dir=directory, prefix="sls-before-", suffix=".json", delete=False
        ) as backup:
            json.dump(state, backup, indent=2)
            print("Original settings:", backup.name)
        if state != read_state(call, name):
            raise RuntimeError("Settings changed during preview. Run again.")
    for action, method, path, body in changes:
        call(action, method, path, body)
    current = read_state(call, name)
    ttl = state["store"]["ttl"] if state else create_days
    expected_hot = next((body["hot_ttl"] for _, _, _, body in changes if "hot_ttl" in body), None)
    if (
        not current
        or current["store"]["ttl"] != ttl
        or plan(name, current, None)
        or (expected_hot and current["store"].get("hot_ttl") != expected_hot)
        or (not state and current["store"].get("shardCount") != 1)
    ):
        raise RuntimeError("Read-back differs from plan. Check the Logstore and rerun preview.")
    print("Verified")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--region", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--logstore", required=True)
    parser.add_argument(
        "--create-days", type=int, help="Create only if missing, with this retention"
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--offline", action="store_true", help="Preview a new store without SLS access"
    )
    mode.add_argument(
        "--apply", action="store_true", help="Apply changes, replacing any existing index"
    )
    args = parser.parse_args()
    if not all(re.fullmatch(r"[a-z0-9][a-z0-9-]*", value) for value in (args.region, args.project)):
        parser.error("Invalid region or project")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", args.logstore):
        parser.error("Invalid Logstore name")
    if args.create_days is not None and not 1 <= args.create_days <= 3650:
        parser.error("--create-days must be between 1 and 3650")
    print(args.region, args.project, args.logstore)
    if args.offline:
        if args.create_days is None:
            parser.error("--offline requires --create-days")
        configure(None, args.logstore, args.create_days, False)
    else:
        configure(sls_api(args.region, args.project), args.logstore, args.create_days, args.apply)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        sys.exit(str(exc))
