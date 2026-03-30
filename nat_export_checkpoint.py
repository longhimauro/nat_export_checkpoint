#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import csv
import json
import time
import ipaddress
import requests
import urllib3
from typing import Any, Dict, List, Optional, Tuple

urllib3.disable_warnings()

# -------------------------
# Optional imports
# -------------------------
def try_load_dotenv():
    try:
        from dotenv import load_dotenv  # type: ignore
        load_dotenv()
    except Exception:
        # dotenv not installed; fallback to OS env vars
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

if not CP_MGMT_URL or not CP_USERNAME or not CP_PASSWORD:
    print("❌ Mancano variabili .env / env: CP_MGMT_URL, CP_USERNAME, CP_PASSWORD")
    print("   Esempio .env:")
    print("   CP_MGMT_URL=https://<mgmt-ip>/web_api")
    print("   CP_USERNAME=api_user")
    print("   CP_PASSWORD=api_password")
    print("   # opzionali: CP_DOMAIN, CP_PACKAGE")
    sys.exit(1)

# Normalize MGMT URL: allow passing base host like https://x.y.z.w and auto append /web_api
if CP_MGMT_URL.endswith("/web_api"):
    MGMT = CP_MGMT_URL
else:
    MGMT = CP_MGMT_URL + "/web_api"

CSV_OUT  = f"{OUTPUT_BASENAME}.csv"
XLSX_OUT = f"{OUTPUT_BASENAME}.xlsx"

# -------------------------
# HTTP helpers
# -------------------------
HEADERS = {}

def post(endpoint: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    url = f"{MGMT}/{endpoint.lstrip('/')}"
    r = requests.post(url, json=payload, headers=HEADERS, verify=VERIFY_TLS)
    if not r.ok:
        # Stampa errore dettagliato e termina
        print(f"❌ API ERROR on {endpoint} (HTTP {r.status_code})")
        try:
            print(r.json())
        except Exception:
            print(r.text)
        sys.exit(1)
    return r.json()

def login() -> None:
    payload = {"user": CP_USERNAME, "password": CP_PASSWORD}
    if CP_DOMAIN:
        payload["domain"] = CP_DOMAIN  # per MDM
    r = requests.post(f"{MGMT}/login", json=payload, verify=VERIFY_TLS).json()
    if "sid" not in r:
        print("❌ Login fallito:")
        print(r)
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
# Data normalization helpers
# -------------------------
def is_dict(x: Any) -> bool:
    return isinstance(x, dict)

def is_list(x: Any) -> bool:
    return isinstance(x, list)

def safe_str(x: Any) -> str:
    if x is None:
        return ""
    if isinstance(x, (str, int, float, bool)):
        return str(x)
    return json.dumps(x, ensure_ascii=False)

def name_or_uid(x: Any) -> Tuple[str, str]:
    """
    Returns (name, uid) when possible.
    x can be: string ("Any"), dict({"name":..., "uid":...}), dict({"uid":...}), None
    """
    if x is None:
        return ("", "")
    if isinstance(x, str):
        return (x, "")
    if isinstance(x, dict):
        n = x.get("name", "") if isinstance(x.get("name", ""), str) else safe_str(x.get("name"))
        u = x.get("uid", "") if isinstance(x.get("uid", ""), str) else safe_str(x.get("uid"))
        # sometimes API returns {"uid": "..."} only
        return (n, u)
    return (safe_str(x), "")

def flatten_rulebase(rulebase: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    NAT rulebase can include sections that contain another "rulebase".
    This flattens them into a single list of nat-rule objects (keeps sections as metadata if needed).
    """
    flat = []
    for item in rulebase or []:
        if not isinstance(item, dict):
            continue
        t = item.get("type", "")
        if t == "nat-rule":
            flat.append(item)
        elif "rulebase" in item and isinstance(item["rulebase"], list):
            flat.extend(flatten_rulebase(item["rulebase"]))
        # else ignore (headers / placeholders)
    return flat

def get_packages_first() -> str:
    r = post("show-packages", {"limit": 50, "offset": 0})
    pkgs = r.get("packages", []) or []
    if not pkgs:
        print("❌ Nessun policy package trovato")
        sys.exit(1)
    return pkgs[0].get("name", "")

def obj_to_addr(obj: Dict[str, Any]) -> str:
    """
    Try to derive an address representation from an object dictionary entry.
    Returns:
      - host: ipv4-address
      - network: subnet4/mask-length4 (or subnet4 + subnet-mask)
      - address-range: start-end
      - gateway/cluster: ipv4-address if present
      - else: ""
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
        # fallback using subnet-mask if present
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

def resolve_ref(ref: Any, obj_dict: Dict[str, Any]) -> Tuple[str, str]:
    """
    Resolve a reference (string/dict) into:
      (display_name, address_or_cidr_if_known)
    """
    name, uid = name_or_uid(ref)
    addr = ""

    # If dict includes address details directly
    if isinstance(ref, dict):
        addr = obj_to_addr(ref)

    # If we have UID and object dictionary, try lookup
    if not addr and uid and isinstance(obj_dict, dict) and uid in obj_dict:
        addr = obj_to_addr(obj_dict.get(uid, {}))
        if not name:
            # sometimes dictionary has name
            n = obj_dict.get(uid, {}).get("name")
            if isinstance(n, str):
                name = n

    # For raw strings like "Original" / "Any", addr remains ""
    return (name, addr)

def nat_direction(orig_src, trans_src, orig_dst, trans_dst) -> str:
    """
    Determine direction based on whether translated differs from original.
    Considers 'Original' as "no change".
    """
    def norm(v: Any) -> str:
        if v is None:
            return ""
        if isinstance(v, str):
            return v.strip()
        if isinstance(v, dict):
            n = v.get("name")
            if isinstance(n, str):
                return n.strip()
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

def classify_method(rule_or_obj: Dict[str, Any]) -> str:
    """
    NAT method: hide/static/manual/etc.
    For nat rules, API usually provides "method".
    For nat-settings, it provides nat-settings.method
    """
    m = rule_or_obj.get("method")
    if isinstance(m, str) and m:
        return m.lower()
    # fallback nested nat-settings
    ns = rule_or_obj.get("nat-settings", {})
    if isinstance(ns, dict):
        m2 = ns.get("method")
        if isinstance(m2, str) and m2:
            return m2.lower()
    return ""

# -------------------------
# Fetch NAT rulebase (paged)
# -------------------------
def fetch_nat_rulebase(package_name: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Returns (flat_rules, objects_dictionary)
    Uses details-level full + use-object-dictionary to improve address resolution.
    """
    all_rules = []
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

        # merge objects dictionary
        od = r.get("objects-dictionary", {})
        if isinstance(od, dict):
            objects_dictionary.update(od)

        rb = r.get("rulebase", []) or []
        flat = flatten_rulebase(rb)
        all_rules.extend(flat)

        # stop condition: if fewer than limit returned
        if len(flat) < PAGE_LIMIT:
            break
        offset += PAGE_LIMIT

    return all_rules, objects_dictionary

# -------------------------
# Fetch objects with automatic NAT
# -------------------------
def fetch_objects(endpoint: str) -> List[Dict[str, Any]]:
    """
    Generic paged fetch for endpoints like show-hosts, show-networks.
    """
    objs = []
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
# Gateways/Clusters lookup (for "hide behind gateway" display)
# -------------------------
def fetch_gateways_dict() -> Dict[str, Dict[str, Any]]:
    """
    Returns mapping by name -> object details (includes ipv4-address when available)
    """
    gateways = {}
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
# Main export logic
# -------------------------
def build_rows_manual(rules: List[Dict[str, Any]], obj_dict: Dict[str, Any], gw_dict: Dict[str, Any]) -> List[Dict[str, Any]]:
    out = []
    for rule in rules:
        orig_src = rule.get("original-source")
        orig_dst = rule.get("original-destination")
        trans_src = rule.get("translated-source")
        trans_dst = rule.get("translated-destination")

        dirn = nat_direction(orig_src, trans_src, orig_dst, trans_dst)
        method = classify_method(rule)

        os_name, os_addr = resolve_ref(orig_src, obj_dict)
        od_name, od_addr = resolve_ref(orig_dst, obj_dict)
        ts_name, ts_addr = resolve_ref(trans_src, obj_dict)
        td_name, td_addr = resolve_ref(trans_dst, obj_dict)

        # "hide behind gateway" heuristic: translated source name matches a gateway object name
        gw_ip = ""
        if ts_name and ts_name in gw_dict:
            gw_ip = safe_str(gw_dict[ts_name].get("ipv4-address") or gw_dict[ts_name].get("ip-address") or "")
            if not ts_addr and gw_ip:
                ts_addr = gw_ip

        out.append({
            "Source": "MANUAL_RULEBASE",
            "Rule_UID": safe_str(rule.get("uid")),
            "Rule_Name": safe_str(rule.get("name")),
            "Rule_Number": safe_str(rule.get("rule-number") or rule.get("number") or ""),
            "Auto_Generated": safe_str(rule.get("auto-generated", False)),
            "Method": method,
            "Direction": dirn,

            "Original_Source_Name": os_name,
            "Original_Source_Addr": os_addr,
            "Original_Destination_Name": od_name,
            "Original_Destination_Addr": od_addr,

            "Translated_Source_Name": ts_name,
            "Translated_Source_Addr": ts_addr,
            "Translated_Destination_Name": td_name,
            "Translated_Destination_Addr": td_addr,

            "Translated_Source_Gateway_MainIP": gw_ip
        })
    return out

def build_rows_automatic(hosts: List[Dict[str, Any]], nets: List[Dict[str, Any]], gw_dict: Dict[str, Any]) -> List[Dict[str, Any]]:
    out = []

    def add_obj(o: Dict[str, Any], otype: str):
        nat = o.get("nat-settings", {})
        if not isinstance(nat, dict):
            return
        if not nat.get("auto-rule"):
            return

        method = classify_method({"nat-settings": nat})  # hide/static
        obj_name = safe_str(o.get("name"))
        obj_addr = obj_to_addr(o)

        # Fields seen in various versions:
        # - nat-settings.ip-address (often used in CLI examples)
        # - nat-settings.translated-address / nat-settings.ip-address
        trans = nat.get("ip-address") or nat.get("translated-address")
        hide_behind = nat.get("hide-behind") or nat.get("hide-behind-gateway") or nat.get("hide-behind-interface") or ""

        trans_name = ""
        trans_addr = ""
        gw_main_ip = ""

        if isinstance(trans, str):
            trans_name = trans
            # If string is a gateway object name, resolve main IP
            if trans in gw_dict:
                gw_main_ip = safe_str(gw_dict[trans].get("ipv4-address") or gw_dict[trans].get("ip-address") or "")
                trans_addr = gw_main_ip
        elif isinstance(trans, dict):
            trans_name = safe_str(trans.get("name"))
            trans_addr = obj_to_addr(trans)
            if trans_name in gw_dict and not trans_addr:
                gw_main_ip = safe_str(gw_dict[trans_name].get("ipv4-address") or gw_dict[trans_name].get("ip-address") or "")
                trans_addr = gw_main_ip

        # Heuristic direction for object NAT:
        # - hide = source NAT
        # - static = typically both directions in practice, but as mapping we report SOURCE for "from private to public"
        direction = "SOURCE" if method in ("hide", "static") else "SOURCE"

        install_on = nat.get("install-on")
        if isinstance(install_on, dict):
            install_on = install_on.get("name") or install_on.get("uid") or ""
        elif isinstance(install_on, list):
            # list of gateways/clusters
            install_on = ",".join([x.get("name") if isinstance(x, dict) else str(x) for x in install_on])

        out.append({
            "Source": f"AUTOMATIC_OBJECT_{otype}",
            "Rule_UID": "",
            "Rule_Name": obj_name,
            "Rule_Number": "",
            "Auto_Generated": "true",
            "Method": method,
            "Direction": direction,

            "Original_Source_Name": obj_name,
            "Original_Source_Addr": obj_addr,
            "Original_Destination_Name": "",
            "Original_Destination_Addr": "",

            "Translated_Source_Name": trans_name or safe_str(hide_behind),
            "Translated_Source_Addr": trans_addr,
            "Translated_Destination_Name": "",
            "Translated_Destination_Addr": "",

            "Translated_Source_Gateway_MainIP": gw_main_ip,
            "Hide_Behind": safe_str(hide_behind),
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
    # Simple autosize based on max length in column (capped)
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
    # remove default sheet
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
    summary = {}
    for r in all_rows:
        key = (r.get("Source",""), r.get("Method",""), r.get("Direction",""))
        summary[key] = summary.get(key, 0) + 1
    sum_rows = []
    for (src, method, direction), cnt in sorted(summary.items(), key=lambda x: (x[0][0], x[0][1], x[0][2])):
        sum_rows.append({"Source": src, "Method": method, "Direction": direction, "Count": cnt})
    add_sheet("Summary", sum_rows)

    wb.save(path)
    print(f"✅ XLSX generato: {path}")

# -------------------------
# MAIN
# -------------------------
def main():
    login()
    try:
        # Package selection
        package = CP_PACKAGE.strip() if CP_PACKAGE else ""
        if not package:
            package = get_packages_first()
        print(f"📦 Policy package: {package}")

        # Gateways dict for best-effort "hide behind gateway"
        print("🔍 Carico gateways/clusters (best effort per hide behind)...")
        gw_dict = fetch_gateways_dict()

        # Manual NAT rulebase
        print("🔍 Estrazione Manual NAT (show-nat-rulebase)...")
        rules, obj_dict = fetch_nat_rulebase(package)

        manual_rows = build_rows_manual(rules, obj_dict, gw_dict)

        # Automatic NAT objects
        print("🔍 Estrazione Automatic NAT (hosts + networks)...")
        hosts = fetch_objects("show-hosts")
        nets  = fetch_objects("show-networks")
        auto_rows = build_rows_automatic(hosts, nets, gw_dict)

        # Merge
        all_rows = []
        all_rows.extend(manual_rows)
        all_rows.extend(auto_rows)

        # Ensure consistent columns across CSV by adding missing keys
        # (CSV writer already unions keys, but we keep it tidy)
        write_csv(all_rows, CSV_OUT)
        write_xlsx(manual_rows, auto_rows, all_rows, XLSX_OUT)

        print("✅ Completato.")
        print("ℹ️ Nota su 'hide behind gateway': lo script risolve il *main IP* del gateway/cluster se presente in management.")
        print("   L’IP reale usato come 'egress interface' dipende dal routing sul gateway e non è sempre determinabile dal Management soltanto.")

    finally:
        logout()

if __name__ == "__main__":
    main()
