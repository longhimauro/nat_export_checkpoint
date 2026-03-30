#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import csv
import json
import re
import ipaddress
import requests
import urllib3
from typing import Any, Dict, List, Optional, Tuple

urllib3.disable_warnings()

# -------------------------
# Optional: dotenv + openpyxl
# -------------------------
def try_load_dotenv():
    try:
        from dotenv import load_dotenv  # type: ignore
        load_dotenv()
    except Exception:
        pass

def try_openpyxl():
    try:
        import openpyxl  # type: ignore
        from openpyxl.utils import get_column_letter  # type: ignore
        return openpyxl, get_column_letter
    except Exception:
        return None, None

try_load_dotenv()

# -------------------------
# ENV / CONFIG
# -------------------------
CP_MGMT_URL = os.getenv("CP_MGMT_URL", "").rstrip("/")         # es: https://192.168.10.9/web_api
CP_USERNAME = os.getenv("CP_USERNAME", "")
CP_PASSWORD = os.getenv("CP_PASSWORD", "")
CP_DOMAIN   = os.getenv("CP_DOMAIN", "")                      # opzionale (MDM)
CP_PACKAGE  = os.getenv("CP_PACKAGE", "")                     # opzionale
OUTPUT_BASENAME = os.getenv("CP_OUTPUT_BASENAME", "checkpoint_nat_export")
VERIFY_TLS = os.getenv("CP_VERIFY_TLS", "false").lower() in ("1","true","yes","y")
PAGE_LIMIT = int(os.getenv("CP_LIMIT", "500"))
INCLUDE_OBJECT_NAT = os.getenv("CP_INCLUDE_OBJECT_NAT", "true").lower() in ("1","true","yes","y")

if not CP_MGMT_URL or not CP_USERNAME or not CP_PASSWORD:
    print("❌ Mancano variabili .env / env: CP_MGMT_URL, CP_USERNAME, CP_PASSWORD")
    print("   Esempio .env:")
    print("   CP_MGMT_URL=https://<mgmt-ip>/web_api")
    print("   CP_USERNAME=api_user")
    print("   CP_PASSWORD=api_password")
    print("   # opzionali: CP_DOMAIN, CP_PACKAGE, CP_OUTPUT_BASENAME, CP_VERIFY_TLS, CP_LIMIT, CP_INCLUDE_OBJECT_NAT")
    sys.exit(1)

# Normalize MGMT URL
MGMT = CP_MGMT_URL if CP_MGMT_URL.endswith("/web_api") else (CP_MGMT_URL + "/web_api")

CSV_OUT  = f"{OUTPUT_BASENAME}.csv"
XLSX_OUT = f"{OUTPUT_BASENAME}.xlsx"

HEADERS: Dict[str, str] = {}

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

# -------------------------
# HTTP helpers
# -------------------------
def post(endpoint: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    url = f"{MGMT}/{endpoint.lstrip('/')}"
    r = requests.post(url, json=payload, headers=HEADERS, verify=VERIFY_TLS)
    if not r.ok:
        print(f"❌ API ERROR on {endpoint} (HTTP {r.status_code})")
        try:
            print(json.dumps(r.json(), indent=2, ensure_ascii=False))
        except Exception:
            print(r.text)
        sys.exit(1)
    return r.json()

def login() -> None:
    payload = {"user": CP_USERNAME, "password": CP_PASSWORD}
    if CP_DOMAIN:
        payload["domain"] = CP_DOMAIN
    r = requests.post(f"{MGMT}/login", json=payload, verify=VERIFY_TLS).json()
    if "sid" not in r:
        print("❌ Login fallito:")
        print(json.dumps(r, indent=2, ensure_ascii=False))
        sys.exit(1)
    global HEADERS
    HEADERS = {"X-chkp-sid": r["sid"]}
    print("✅ Login OK")

def logout() -> None:
    try:
        post("logout", {})
        print("✅ Logout OK")
    except Exception:
        pass

# -------------------------
# Utils
# -------------------------
def safe_str(x: Any) -> str:
    if x is None:
        return ""
    if isinstance(x, (str, int, float, bool)):
        return str(x)
    return json.dumps(x, ensure_ascii=False)

def is_uuid(s: str) -> bool:
    return bool(UUID_RE.match(s.strip()))

def extract_uid_name(ref: Any) -> Tuple[str, str]:
    """
    Returns (uid, name) where possible.
    - If ref is UUID string => (uid, "")
    - If ref is normal string => ("", name)
    - If ref is dict => (uid, name)
    """
    if ref is None:
        return ("", "")
    if isinstance(ref, str):
        s = ref.strip()
        if is_uuid(s):
            return (s, "")
        return ("", s)
    if isinstance(ref, dict):
        uid = ref.get("uid", "")
        name = ref.get("name", "")
        return (uid if isinstance(uid, str) else safe_str(uid),
                name if isinstance(name, str) else safe_str(name))
    return ("", safe_str(ref))

def obj_to_addr(obj: Dict[str, Any]) -> str:
    """
    Best-effort conversion object -> IP/CIDR/range.
    """
    if not isinstance(obj, dict):
        return ""

    # Host
    ip = obj.get("ipv4-address") or obj.get("ip-address")
    if isinstance(ip, str) and ip:
        return ip

    # Network
    subnet = obj.get("subnet4")
    masklen = obj.get("mask-length4") or obj.get("mask-length")
    if isinstance(subnet, str) and subnet:
        if isinstance(masklen, int) and 0 <= masklen <= 32:
            return f"{subnet}/{masklen}"
        sm = obj.get("subnet-mask") or obj.get("subnet-mask4")
        if isinstance(sm, str) and sm:
            try:
                net = ipaddress.IPv4Network(f"{subnet}/{sm}", strict=False)
                return str(net)
            except Exception:
                return f"{subnet}/{sm}"
        return subnet

    # Address range
    first = obj.get("ipv4-address-first") or obj.get("ip-address-first")
    last  = obj.get("ipv4-address-last")  or obj.get("ip-address-last")
    if isinstance(first, str) and isinstance(last, str) and first and last:
        return f"{first}-{last}"

    return ""

def flatten_rulebase(rulebase: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Flatten nat-sections to list of nat-rule items.
    """
    flat: List[Dict[str, Any]] = []
    for item in rulebase or []:
        if not isinstance(item, dict):
            continue
        t = item.get("type", "")
        if t == "nat-rule":
            flat.append(item)
        elif "rulebase" in item and isinstance(item["rulebase"], list):
            flat.extend(flatten_rulebase(item["rulebase"]))
    return flat

def classify_method(rule_or_obj: Dict[str, Any]) -> str:
    m = rule_or_obj.get("method")
    if isinstance(m, str) and m:
        return m.lower()
    ns = rule_or_obj.get("nat-settings", {})
    if isinstance(ns, dict):
        m2 = ns.get("method")
        if isinstance(m2, str) and m2:
            return m2.lower()
    return ""

def nat_direction(orig_src, trans_src, orig_dst, trans_dst) -> str:
    def norm(v: Any) -> str:
        if v is None:
            return ""
        if isinstance(v, str):
            return v.strip()
        if isinstance(v, dict):
            n = v.get("name")
            if isinstance(n, str):
                return n.strip()
            u = v.get("uid")
            if isinstance(u, str):
                return u.strip()
            return safe_str(v)
        return safe_str(v)

    osrc = norm(orig_src)
    tsrc = norm(trans_src)
    odst = norm(orig_dst)
    tdst = norm(trans_dst)

    src_changed = tsrc not in ("", "Original", osrc)
    dst_changed = tdst not in ("", "Original", odst)

    if src_changed and dst_changed:
        return "BOTH"
    if src_changed:
        return "SOURCE"
    if dst_changed:
        return "DESTINATION"
    return "NONE"

# -------------------------
# Object resolving with cache (UID -> object)
# -------------------------
SHOW_OBJECT_CACHE: Dict[str, Dict[str, Any]] = {}

def show_object(uid: str) -> Dict[str, Any]:
    """
    Fallback API call to resolve an object by UID.
    Cached to minimize API calls.
    """
    if uid in SHOW_OBJECT_CACHE:
        return SHOW_OBJECT_CACHE[uid]
    r = post("show-object", {"uid": uid, "details-level": "full"})
    obj = r.get("object", {})
    if isinstance(obj, dict):
        SHOW_OBJECT_CACHE[uid] = obj
        return obj
    SHOW_OBJECT_CACHE[uid] = {}
    return {}

def resolve_ref_to_name_ip(ref: Any, obj_dict: Dict[str, Any]) -> Tuple[str, str]:
    """
    Resolve ref -> (name, ip/cidr/range).
    Works with:
      - dict objects
      - strings "Any"/"Original"/etc.
      - UID strings (UUID)
    """
    uid, name = extract_uid_name(ref)
    addr = ""

    # if dict already has address details
    if isinstance(ref, dict):
        addr = obj_to_addr(ref)

    # if uid found in objects-dictionary
    if uid and isinstance(obj_dict, dict) and uid in obj_dict:
        od = obj_dict.get(uid, {})
        if isinstance(od, dict):
            if not name:
                n = od.get("name")
                if isinstance(n, str):
                    name = n
            if not addr:
                addr = obj_to_addr(od)

    # fallback show-object if still missing (name or addr)
    if uid and (not name or not addr):
        o = show_object(uid)
        if isinstance(o, dict) and o:
            if not name:
                n = o.get("name")
                if isinstance(n, str):
                    name = n
            if not addr:
                addr = obj_to_addr(o)

    # if string like "Any" => name already set, addr remains blank
    return (name, addr)

# -------------------------
# Packages + gateways
# -------------------------
def get_packages_first() -> str:
    r = post("show-packages", {"limit": 50, "offset": 0})
    pkgs = r.get("packages", []) or []
    if not pkgs:
        print("❌ Nessun policy package trovato")
        sys.exit(1)
    return pkgs[0].get("name", "")

def fetch_gateways_dict() -> Dict[str, Dict[str, Any]]:
    """
    name -> gateway/cluster object (best effort for gateway main IP)
    """
    gateways: Dict[str, Dict[str, Any]] = {}
    offset = 0
    while True:
        r = post("show-gateways-and-servers", {"limit": PAGE_LIMIT, "offset": offset, "details-level": "full"})
        batch = r.get("objects", []) or []
        if not isinstance(batch, list):
            batch = []
        for g in batch:
            if isinstance(g, dict):
                n = g.get("name")
                if isinstance(n, str) and n:
                    gateways[n] = g
        if len(batch) < PAGE_LIMIT:
            break
        offset += PAGE_LIMIT
    return gateways

# -------------------------
# NAT rulebase fetch (paged)
# -------------------------
def fetch_nat_rulebase(package_name: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    all_rules: List[Dict[str, Any]] = []
    objects_dictionary: Dict[str, Any] = {}
    offset = 0

    while True:
        payload = {
            "package": package_name,
            "offset": offset,
            "limit": PAGE_LIMIT,
            "details-level": "full",
            "use-object-dictionary": True
        }
        r = post("show-nat-rulebase", payload)

        od = r.get("objects-dictionary", {})
        if isinstance(od, dict):
            objects_dictionary.update(od)

        rb = r.get("rulebase", []) or []
        flat = flatten_rulebase(rb)
        all_rules.extend(flat)

        if len(flat) < PAGE_LIMIT:
            break
        offset += PAGE_LIMIT

    return all_rules, objects_dictionary

# -------------------------
# Object NAT fetch (optional)
# -------------------------
def fetch_objects(endpoint: str) -> List[Dict[str, Any]]:
    objs: List[Dict[str, Any]] = []
    offset = 0
    while True:
        r = post(endpoint, {"limit": PAGE_LIMIT, "offset": offset, "details-level": "full"})
        batch = r.get("objects", []) or []
        if not isinstance(batch, list):
            batch = []
        objs.extend([o for o in batch if isinstance(o, dict)])
        if len(batch) < PAGE_LIMIT:
            break
        offset += PAGE_LIMIT
    return objs

# -------------------------
# Build rows (NO UID columns)
# -------------------------
def build_rows_manual(package_name: str, rules: List[Dict[str, Any]], obj_dict: Dict[str, Any], gw_dict: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []

    for rule in rules:
        orig_src = rule.get("original-source")
        orig_dst = rule.get("original-destination")
        trans_src = rule.get("translated-source")
        trans_dst = rule.get("translated-destination")

        direction = nat_direction(orig_src, trans_src, orig_dst, trans_dst)
        method = classify_method(rule)

        os_name, os_ip = resolve_ref_to_name_ip(orig_src, obj_dict)
        od_name, od_ip = resolve_ref_to_name_ip(orig_dst, obj_dict)
        ts_name, ts_ip = resolve_ref_to_name_ip(trans_src, obj_dict)
        td_name, td_ip = resolve_ref_to_name_ip(trans_dst, obj_dict)

        # Best effort: if translated source is a gateway/cluster by NAME, add main IP
        gw_main_ip = ""
        if ts_name and ts_name in gw_dict:
            gw_main_ip = safe_str(gw_dict[ts_name].get("ipv4-address") or gw_dict[ts_name].get("ip-address") or "")
            if not ts_ip and gw_main_ip:
                ts_ip = gw_main_ip

        rule_name = safe_str(rule.get("name"))
        rule_number = safe_str(rule.get("rule-number") or rule.get("number") or "")

        out.append({
            "Policy_Package": package_name,
            "Source": "MANUAL_RULEBASE",

            "Rule_Name": rule_name,
            "Rule_Number": rule_number,

            "Auto_Generated": safe_str(rule.get("auto-generated", False)),
            "Method": method,
            "Direction": direction,

            "Original_Source_Name": os_name,
            "Original_Source_IP": os_ip,
            "Original_Destination_Name": od_name,
            "Original_Destination_IP": od_ip,

            "Translated_Source_Name": ts_name,
            "Translated_Source_IP": ts_ip,
            "Translated_Destination_Name": td_name,
            "Translated_Destination_IP": td_ip,

            "Translated_Source_Gateway_MainIP": gw_main_ip
        })

    return out

def build_rows_object_nat(package_name: str, hosts: List[Dict[str, Any]], nets: List[Dict[str, Any]], gw_dict: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []

    def add_obj(o: Dict[str, Any], otype: str):
        nat = o.get("nat-settings", {})
        if not isinstance(nat, dict) or not nat.get("auto-rule"):
            return

        method = classify_method({"nat-settings": nat})
        obj_name = safe_str(o.get("name"))
        obj_ip = obj_to_addr(o)

        # translated address can be in ip-address or translated-address depending on versions
        trans = nat.get("ip-address") or nat.get("translated-address")
        ts_name, ts_ip = resolve_ref_to_name_ip(trans, {})  # show-object fallback works if trans is UID

        gw_main_ip = ""
        if ts_name and ts_name in gw_dict:
            gw_main_ip = safe_str(gw_dict[ts_name].get("ipv4-address") or gw_dict[ts_name].get("ip-address") or "")
            if not ts_ip and gw_main_ip:
                ts_ip = gw_main_ip

        install_on = nat.get("install-on")
        if isinstance(install_on, dict):
            install_on = install_on.get("name") or install_on.get("uid") or ""
        elif isinstance(install_on, list):
            install_on = ",".join([x.get("name") if isinstance(x, dict) else str(x) for x in install_on])

        out.append({
            "Policy_Package": package_name,
            "Source": f"AUTOMATIC_OBJECT_{otype}",

            # Per object NAT non esiste un vero "numero regola" nel NAT rulebase manuale
            "Rule_Name": obj_name,
            "Rule_Number": "",

            "Auto_Generated": "true",
            "Method": method,
            "Direction": "SOURCE",

            "Original_Source_Name": obj_name,
            "Original_Source_IP": obj_ip,
            "Original_Destination_Name": "",
            "Original_Destination_IP": "",

            "Translated_Source_Name": ts_name,
            "Translated_Source_IP": ts_ip,
            "Translated_Destination_Name": "",
            "Translated_Destination_IP": "",

            "Translated_Source_Gateway_MainIP": gw_main_ip,
            "Install_On": safe_str(install_on)
        })

    for h in hosts:
        add_obj(h, "HOST")
    for n in nets:
        add_obj(n, "NETWORK")

    return out

# -------------------------
# Export CSV + XLSX
# -------------------------
def write_csv(rows: List[Dict[str, Any]], path: str) -> None:
    if not rows:
        print("⚠️ Nessuna riga da esportare (CSV).")
        return
    fieldnames = sorted(set().union(*[r.keys() for r in rows]))
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            w.writerow(r)
    print(f"✅ CSV generato: {path}")

def autosize_columns(ws, get_column_letter):
    for col in range(1, ws.max_column + 1):
        letter = get_column_letter(col)
        max_len = 0
        for cell in ws[letter]:
            if cell.value is None:
                continue
            max_len = max(max_len, len(str(cell.value)))
        ws.column_dimensions[letter].width = min(max(10, max_len + 2), 60)

def write_xlsx(manual_rows: List[Dict[str, Any]], auto_rows: List[Dict[str, Any]], all_rows: List[Dict[str, Any]], path: str) -> None:
    openpyxl, get_column_letter = try_openpyxl()
    if openpyxl is None:
        print("⚠️ openpyxl non disponibile: salto XLSX. Installa con: sudo apt install python3-openpyxl")
        return

    wb = openpyxl.Workbook()
    wb.remove(wb.active)

    def add_sheet(name: str, rows: List[Dict[str, Any]]):
        ws = wb.create_sheet(title=name)
        if not rows:
            ws.append(["(empty)"])
            return
        fieldnames = sorted(set().union(*[r.keys() for r in rows]))
        ws.append(fieldnames)
        for r in rows:
            ws.append([r.get(fn, "") for fn in fieldnames])
        autosize_columns(ws, get_column_letter)

    add_sheet("Manual_NAT", manual_rows)
    add_sheet("Automatic_NAT", auto_rows)

    # Summary
    summary: Dict[Tuple[str, str, str, str], int] = {}
    for r in all_rows:
        key = (r.get("Policy_Package",""), r.get("Source",""), r.get("Method",""), r.get("Direction",""))
        summary[key] = summary.get(key, 0) + 1
    sum_rows = [{"Policy_Package": k[0], "Source": k[1], "Method": k[2], "Direction": k[3], "Count": v}
                for k, v in sorted(summary.items())]
    add_sheet("Summary", sum_rows)

    wb.save(path)
    print(f"✅ XLSX generato: {path}")

# -------------------------
# MAIN
# -------------------------
def main():
    login()
    try:
        package = CP_PACKAGE.strip() if CP_PACKAGE else ""
        if not package:
            package = get_packages_first()
        print(f"📦 Policy package: {package}")

        print("🔍 Carico gateways/clusters (best effort)...")
        gw_dict = fetch_gateways_dict()

        print("🔍 Estrazione Manual NAT (show-nat-rulebase)...")
        rules, obj_dict = fetch_nat_rulebase(package)
        manual_rows = build_rows_manual(package, rules, obj_dict, gw_dict)

        auto_rows: List[Dict[str, Any]] = []
        if INCLUDE_OBJECT_NAT:
            print("🔍 Estrazione Automatic Object NAT (hosts + networks)...")
            hosts = fetch_objects("show-hosts")
            nets  = fetch_objects("show-networks")
            auto_rows = build_rows_object_nat(package, hosts, nets, gw_dict)

        all_rows = manual_rows + auto_rows

        write_csv(all_rows, CSV_OUT)
        write_xlsx(manual_rows, auto_rows, all_rows, XLSX_OUT)

        print("✅ Completato.")
        print("ℹ️ UID: usati solo internamente per risolvere name/IP, ma NON esportati.")
        print("ℹ️ Hide NAT: spesso è many-to-one; per 'hide behind gateway' riportiamo anche l'IP principale del gateway se presente in management.")

    finally:
        logout()

if __name__ == "__main__":
    main()
