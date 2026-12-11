#!/usr/bin/env python3
"""
whois-contacts.py - who do I contact about this IP / ASN?

Usage:
    whois-contacts.py <ip|prefix|ASN> [--json]
    whois-contacts.py 193.0.0.1
    whois-contacts.py AS3333
    whois-contacts.py AS3333 --json     # one JSON document on stdout, for scripts
    whois-contacts.py AS3333 --history  # also list every contact seen in past versions
    whois-contacts.py AS3333 --history --history-limit 20   # only the last 20 versions
    whois-contacts.py 193.0.0.0/21 --owners  # which companies held it and which ASNs announced it

Prints the abuse contact, the registration record (network / AS name, org,
country, status) and the admin / tech / abuse contacts with e-mail and phone.
For RIPE-managed resources the contact handles (admin-c, tech-c, abuse-c, org)
are resolved through the RIPE Database; for other registries (ARIN, APNIC,
LACNIC, AFRINIC) the contact fields from their whois record are shown as-is.

With --history (RIPE-managed resources only) every past version of the
inetnum / inet6num / aut-num object and of each organisation it ever referenced
is fetched from the RIPE Database, and every contact value seen in them (org,
abuse-c, admin-c, tech-c, mnt-by, notify, e-mail, abuse-mailbox, phone) is
listed with the first and last date it was registered, most recent first.
Note: the RIPE Database hides person/role references (admin-c, tech-c) in
historical versions for privacy, so those usually only appear for the current one.

With --owners the previous holders are listed: transfers of the resource
between companies from the RIPE NCC transfer statistics (source and recipient
organisation, date; includes inter-RIR transfers to / from RIPE and mergers;
the ~35 MB list is cached for a day in ~/.cache/iplookup), for RIPE-managed
resources the registration history of the object (netname, organisation, descr, country,
status per period, organisation names resolved), and for any registry the
origin ASNs that announced the range (or a covering prefix) in BGP since 2001,
from RIPEstat routing-history. See prefix-history.py for the full BGP timeline.

With --json a single JSON document is printed instead (progress and warnings
go to stderr, errors become {"error": ...} with exit code 1).

Data source: RIPEstat abuse-contact-finder + whois, RIPE Database REST API.
"""
import argparse
import ipaddress
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import requests

RIPE_STAT = "https://stat.ripe.net/data"
RIPE_DB = "https://rest.db.ripe.net/search.json"
RIPE_DB_REST = "https://rest.db.ripe.net/ripe"
RIPE_TRANSFERS = "https://ftp.ripe.net/pub/stats/ripencc/transfers/transfers_latest.json"
CACHE_DIR = os.path.join(os.path.expanduser("~"), ".cache", "iplookup")
TRANSFERS_MAX_AGE = 24 * 3600  # re-download the transfer list once a day

# attributes of the main object worth showing (RIPE and common RIR keys)
MAIN_KEYS = {
    "inetnum", "inet6num", "aut-num", "netname", "as-name", "descr", "country",
    "status", "org", "admin-c", "tech-c", "abuse-c", "mnt-by", "created", "last-modified",
}
HANDLE_KEYS = ("org", "admin-c", "tech-c", "abuse-c")
# non-RIPE records: skip free-text noise
SKIP_KEYS = {"comment", "ref", "remarks", "source", "import", "export", "mp-import",
             "mp-export", "default", "mp-default", "geoloc", "language"}


def stat(endpoint, resource):
    """RIPEstat data dict, or None if it could not be fetched (one retry: the API occasionally times out)."""
    for _attempt in range(2):
        try:
            r = requests.get(f"{RIPE_STAT}/{endpoint}/data.json",
                             params={"resource": resource}, timeout=20)
            r.raise_for_status()
            return r.json().get("data") or {}
        except (requests.RequestException, ValueError):
            pass
    return None


def db_lookup(handle):
    """Resolve a RIPE DB handle (nic-hdl / organisation) to {attribute: [values]}."""
    try:
        r = requests.get(
            RIPE_DB,
            params={"query-string": handle, "source": "ripe",
                    "type-filter": ["role", "person", "organisation"],
                    "flags": "no-referenced"},
            headers={"Accept": "application/json"}, timeout=15)
        if r.status_code != 200:
            return None
        obj = r.json()["objects"]["object"][0]
    except (requests.RequestException, KeyError, IndexError, ValueError):
        return None

    attrs = {}
    for a in obj["attributes"]["attribute"]:
        attrs.setdefault(a["name"], []).append(a["value"])
    attrs["_type"] = obj.get("type", "")
    return attrs


# attributes collected from historical versions
HISTORY_KEYS = ("org", "abuse-c", "admin-c", "tech-c", "mnt-by", "notify",
                "e-mail", "abuse-mailbox", "phone")
OBJECT_TYPES = ("inetnum", "inet6num", "aut-num")


def db_rest(path):
    """GET a RIPE DB REST path as JSON, or None (one retry)."""
    for _attempt in range(2):
        try:
            r = requests.get(f"{RIPE_DB_REST}/{path}", headers={"Accept": "application/json"}, timeout=20)
            if r.status_code == 404:
                return None
            r.raise_for_status()
            return r.json()
        except (requests.RequestException, ValueError):
            pass
    return None


def object_history(obj_type, key, limit=0):
    """[(from_date, to_date or None, {attr: [values]})] for every live version of a RIPE DB object, oldest first."""
    quoted = requests.utils.quote(key, safe="")
    listing = db_rest(f"{obj_type}/{quoted}/versions")
    versions = ((listing or {}).get("versions") or {}).get("version") or []
    # each revision is valid until the next one (or a deletion) starts
    spans = []
    for i, v in enumerate(versions):
        if v.get("deleted") or v.get("revision") is None:
            continue
        end = versions[i + 1].get("date") or versions[i + 1].get("deleted") if i + 1 < len(versions) else None
        spans.append((v["revision"], v.get("date"), end))
    if limit:
        spans = spans[-limit:]

    def fetch(rev):
        doc = db_rest(f"{obj_type}/{quoted}/versions/{rev}")
        try:
            attrs = {}
            for a in doc["objects"]["object"][0]["attributes"]["attribute"]:
                attrs.setdefault(a["name"], []).append(a["value"])
            return attrs
        except (TypeError, KeyError, IndexError):
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        bodies = list(pool.map(lambda s: fetch(s[0]), spans))
    return [(start, end, body) for (_rev, start, end), body in zip(spans, bodies) if body is not None]


def collect_history(obj_type, key, limit, seen):
    """Merge every HISTORY_KEYS value of one object's versions into seen[(object, attr, value)]."""
    history = object_history(obj_type, key, limit)
    for start, end, attrs in history:
        for attr in HISTORY_KEYS:
            for value in attrs.get(attr, []):
                k = (f"{obj_type} {key}", attr, value.upper() if attr.endswith("-c") or attr in ("org", "mnt-by") else value)
                entry = seen.setdefault(k, {"first_seen": start, "last_seen": end})
                if start and (entry["first_seen"] is None or start < entry["first_seen"]):
                    entry["first_seen"] = start
                if end is None or (entry["last_seen"] is not None and end > entry["last_seen"]):
                    entry["last_seen"] = end
    return len(history)


def main_object(registration):
    """(type, key) of the inetnum / inet6num / aut-num in a RIPE registration, or None."""
    main = next(((item["key"], item["value"]) for item in registration if item["key"] in OBJECT_TYPES), None)
    if main and main[0] == "aut-num" and main[1].isdigit():
        main = ("aut-num", "AS" + main[1])
    return main


def gather_history(registration, limit=0):
    """All contacts seen in the version history of the main object and of every organisation it referenced."""
    main = main_object(registration)
    if main is None:
        return {"error": "no inetnum / inet6num / aut-num object to follow"}
    seen = {}
    versions = collect_history(main[0], main[1], limit, seen)
    if not versions:
        return {"error": f"no version history available for {main[0]} {main[1]}"}
    orgs = sorted({k[2] for k in seen if k[1] == "org"})
    org_versions = 0
    for org in orgs:
        org_versions += collect_history("organisation", org, limit, seen)

    contacts = [{"object": obj, "attribute": attr, "value": value, "current": e["last_seen"] is None,
                 "first_seen": e["first_seen"], "last_seen": e["last_seen"]}
                for (obj, attr, value), e in seen.items()]
    # most recently registered first: current ones, then by last date
    contacts.sort(key=lambda c: (c["last_seen"] is None, c["last_seen"] or "", c["first_seen"] or ""), reverse=True)
    return {"object": f"{main[0]} {main[1]}", "versions": versions,
            "organisations": orgs, "organisation_versions": org_versions, "contacts": contacts}


def org_name(handle, cache={}):
    """Current org-name of an organisation; for a deleted one, the name in its last version."""
    if handle not in cache:
        attrs = db_lookup(handle)
        name = (attrs or {}).get("org-name", [None])[0]
        if name is None:
            versions = ((db_rest(f"organisation/{handle}/versions") or {}).get("versions") or {}).get("version") or []
            live = [v["revision"] for v in versions if not v.get("deleted") and v.get("revision")]
            if live:
                doc = db_rest(f"organisation/{handle}/versions/{live[-1]}")
                try:
                    name = next(a["value"] for a in doc["objects"]["object"][0]["attributes"]["attribute"]
                                if a["name"] == "org-name")
                except (TypeError, KeyError, IndexError, StopIteration):
                    pass
        cache[handle] = name
    return cache[handle]


def registration_owners(registration):
    """Holder periods of the main RIPE object: consecutive versions with the same holder are merged."""
    main = main_object(registration)
    if main is None:
        return {"error": "no inetnum / inet6num / aut-num object to follow"}
    history = object_history(*main)
    if not history:
        return {"error": f"no version history available for {main[0]} {main[1]}"}

    periods = []
    for start, end, attrs in history:
        holder = {
            "netname": (attrs.get("netname") or attrs.get("as-name") or [None])[0],
            "org": (attrs.get("org") or [None])[0],
            "descr": (attrs.get("descr") or [None])[0],
            "country": (attrs.get("country") or [None])[0],
            "status": (attrs.get("status") or [None])[0],
        }
        if periods and all(periods[-1][k] == v for k, v in holder.items()):
            periods[-1]["until"] = end
            periods[-1]["versions"] += 1
        else:
            periods.append({**holder, "from": start, "until": end, "versions": 1})

    orgs = {p["org"].upper() for p in periods if p["org"]}
    with ThreadPoolExecutor(max_workers=6) as pool:
        names = dict(zip(orgs, pool.map(org_name, orgs)))
    for p in periods:
        p["org_name"] = names.get(p["org"].upper()) if p["org"] else None
    periods.reverse()  # most recent first
    return {"object": f"{main[0]} {main[1]}", "versions": len(history), "periods": periods}


def origin_asns(resource):
    """Every ASN that originated the resource (or a covering / more-specific prefix) in BGP, most recent first."""
    data = stat("routing-history", resource)
    if data is None:
        return {"error": "RIPEstat routing-history is unreachable"}
    end_all = data.get("query_endtime") or ""
    origins = []
    for entry in data.get("by_origin") or []:
        prefixes, first, last = [], None, None
        for p in entry.get("prefixes") or []:
            times = p.get("timelines") or []
            if not times:
                continue
            p_first = min(t["starttime"] for t in times)
            p_last = max(t["endtime"] for t in times)
            prefixes.append({"prefix": p["prefix"], "first_seen": p_first[:10], "last_seen": p_last[:10]})
            first = p_first if first is None or p_first < first else first
            last = p_last if last is None or p_last > last else last
        if prefixes:
            origins.append({"asn": f"AS{entry['origin']}", "first_seen": first[:10], "last_seen": last[:10],
                            "announced_now": last[:10] >= end_all[:10] if end_all else False,
                            "prefixes": prefixes})
    origins.sort(key=lambda o: (o["last_seen"], o["first_seen"]), reverse=True)
    with ThreadPoolExecutor(max_workers=6) as pool:
        names = list(pool.map(lambda o: ((stat("as-overview", o["asn"]) or {}).get("holder") or ""), origins))
    for o, name in zip(origins, names):
        o["name"] = name
    return {"origins": origins}


def load_transfers(refresh=False):
    """The RIPE NCC transfer list (cached for a day), or None if it cannot be fetched."""
    path = os.path.join(CACHE_DIR, "ripe_transfers.json")
    fresh = os.path.exists(path) and time.time() - os.path.getmtime(path) < TRANSFERS_MAX_AGE
    if refresh or not fresh:
        print("Downloading RIPE NCC transfer list (~35 MB) ...", file=sys.stderr)
        try:
            r = requests.get(RIPE_TRANSFERS, timeout=120)
            r.raise_for_status()
            r.json()  # make sure it is complete before caching it
            os.makedirs(CACHE_DIR, exist_ok=True)
            with open(path + ".tmp", "wb") as f:
                f.write(r.content)
            os.replace(path + ".tmp", path)
        except (requests.RequestException, ValueError, OSError) as e:
            if not os.path.exists(path):
                print(f"warning: transfer list unavailable: {e}", file=sys.stderr)
                return None
            print("warning: could not refresh the transfer list, using the cached copy", file=sys.stderr)
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f).get("transfers") or []
    except (OSError, ValueError):
        return None


def resource_range(resource):
    """('asn' | 'ip4' | 'ip6', first, last) for an ASN, IP or prefix; None if it cannot be parsed."""
    if resource.startswith("AS"):
        return ("asn", int(resource[2:]), int(resource[2:]))
    try:
        net = ipaddress.ip_network(resource, strict=False)
    except ValueError:
        return None
    return (f"ip{net.version}", int(net.network_address), int(net.broadcast_address))


def find_transfers(resource, refresh=False):
    """Transfers whose transferred set overlaps the resource, oldest first."""
    rng = resource_range(resource)
    if rng is None:
        return {"error": f"cannot match {resource} against the transfer list"}
    transfers = load_transfers(refresh)
    if transfers is None:
        return {"error": "the RIPE NCC transfer list could not be downloaded"}
    kind, lo, hi = rng
    field = {"asn": "asns", "ip4": "ip4nets", "ip6": "ip6nets"}[kind]

    def bounds(item):
        if kind == "asn":
            return item["start"], item["end"]
        return int(ipaddress.ip_address(item["start_address"])), int(ipaddress.ip_address(item["end_address"]))

    def label(item):
        if kind == "asn":
            return f"AS{item['start']}" + (f"-AS{item['end']}" if item["end"] != item["start"] else "")
        first, last = ipaddress.ip_address(item["start_address"]), ipaddress.ip_address(item["end_address"])
        nets = list(ipaddress.summarize_address_range(first, last))
        return ", ".join(str(n) for n in nets) if len(nets) <= 3 else f"{first} - {last}"

    found = []
    for t in transfers:
        items = ((t.get(field) or {}).get("transfer_set")) or []
        hits = []
        for item in items:
            try:
                a, b = bounds(item)
            except (KeyError, ValueError):
                continue
            if a <= hi and b >= lo:
                hits.append(label(item))
        if hits:
            src, dst = t.get("source_organization") or {}, t.get("recipient_organization") or {}
            found.append({"date": (t.get("transfer_date") or "")[:10], "type": t.get("type"),
                          "from": src.get("name"), "from_country": src.get("country_code"),
                          "to": dst.get("name"), "to_country": dst.get("country_code"),
                          "from_rir": t.get("source_rir"), "to_rir": t.get("recipient_rir"),
                          "resources": hits})
    found.sort(key=lambda f: f["date"])
    return {"transfers": found}


def gather_owners(data, refresh=False):
    owners = {"transfers": find_transfers(data["resource"], refresh)}
    if data["registry"] == "RIPE":
        owners["registration"] = registration_owners(data["registration"])
    else:
        owners["registration"] = {"error": "registration history is only available for RIPE-managed resources "
                                           f"(registry: {data['registry']})"}
    if data["resource"].startswith("AS"):
        owners["bgp"] = {"error": "BGP origin history is for IPs / prefixes; use prefix-history.py for an ASN"}
    else:
        owners["bgp"] = origin_asns(data["resource"])
    return owners


def flatten(records):
    return [(x["key"], x["value"]) for rec in records for x in rec]


def contact_entry(role, handle, attrs):
    """One resolved contact as a plain dict (attrs is None when the handle could not be resolved)."""
    if attrs is None:
        return {"role": role, "handle": handle, "name": None, "resolved": False,
                "emails": [], "abuse": [], "phones": [], "address": None}
    name = (attrs.get("role") or attrs.get("person") or attrs.get("org-name") or [handle])[0]
    addr = ", ".join(attrs.get("address", [])) if attrs.get("_type") == "organisation" else ""
    return {"role": role, "handle": handle, "name": name, "resolved": True,
            "emails": attrs.get("e-mail", []), "abuse": attrs.get("abuse-mailbox", []),
            "phones": attrs.get("phone", []), "address": addr or None}


def ripe_details(pairs):
    """(registration pairs, contacts) for a RIPE-managed resource; handles are resolved via the RIPE DB."""
    registration, handles = [], []
    for key, value in pairs:
        if key in MAIN_KEYS and key not in HANDLE_KEYS:
            registration.append((key, value))
        elif key in HANDLE_KEYS and (key, value) not in handles:
            handles.append((key, value))

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda kv: db_lookup(kv[1]), handles))
    contacts = [contact_entry(role, handle, attrs) for (role, handle), attrs in zip(handles, results)]
    return registration, contacts


def other_details(pairs):
    """Registration pairs for a non-RIPE record: shown as-is, minus free-text noise."""
    return [(k, v) for k, v in pairs if k.lower() not in SKIP_KEYS and v], []


def normalise(arg):
    arg = arg.strip()
    if arg.upper().startswith("AS") and arg[2:].isdigit():
        return "AS" + arg[2:]
    if arg.isdigit():
        return "AS" + arg
    return arg


def gather(resource):
    """Everything about who to contact for a resource. Raises LookupError if RIPEstat cannot be reached."""
    abuse = stat("abuse-contact-finder", resource)
    whois = stat("whois", resource)
    if abuse is None and whois is None:
        raise LookupError("RIPEstat is unreachable or rejected the resource.")

    emails = (abuse or {}).get("abuse_contacts") or []
    if not emails and whois and "/" not in resource and not resource.startswith("AS"):
        # a single IP can miss the abuse lookup; retry on the covering prefix
        for key, value in flatten(whois.get("records") or []):
            if key in ("inetnum", "inet6num", "CIDR") and "/" in value:
                emails = (stat("abuse-contact-finder", value.split(",")[0].strip()) or {}).get(
                    "abuse_contacts") or []
                break
    authority = ((whois or {}).get("authorities") or ["unknown"])[0]

    data = {"resource": resource, "abuse_contacts": emails, "registry": authority.upper(),
            "found": False, "registration": [], "contacts": []}
    records = (whois or {}).get("records") or []
    if records:
        pairs = flatten(records)
        registration, contacts = ripe_details(pairs) if authority == "ripe" else other_details(pairs)
        data.update(found=True, registration=[{"key": k, "value": v} for k, v in registration], contacts=contacts)
    return data


def short(text, limit):
    text = text or "-"
    return text if len(text) <= limit else text[:limit - 1] + "…"


def print_table(headers, rows, indent="  "):
    """Print rows (lists of strings) as a boxed table."""
    widths = [max(len(x) for x in col) for col in zip(headers, *rows)]
    line = indent + "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def fmt(cells):
        return indent + "|" + "|".join(f" {c.ljust(w)} " for c, w in zip(cells, widths)) + "|"

    print(line)
    print(fmt(headers))
    print(line)
    for row in rows:
        print(fmt(row))
    print(line)


def render_history(h):
    print("History")
    if "error" in h:
        print(f"  {h['error']}\n")
        return
    print(f"  {h['object']}: {h['versions']} versions"
          + (f"; organisations {', '.join(h['organisations'])}: {h['organisation_versions']} versions"
             if h["organisations"] else ""))
    print("  (admin-c / tech-c are hidden by the RIPE Database in past versions)\n")
    rows = [[(c["first_seen"] or "?")[:10],
             "current" if c["current"] else (c["last_seen"] or "?")[:10],
             c["object"], c["attribute"], short(c["value"], 50)] for c in h["contacts"]]
    if rows:
        print_table(["FROM", "UNTIL", "OBJECT", "ATTRIBUTE", "VALUE"], rows)
    print()


def render_owners(o):
    print("Transfers (RIPE NCC transfer statistics)")
    tr = o["transfers"]
    if "error" in tr:
        print(f"  {tr['error']}")
    elif not tr["transfers"]:
        print("  no transfer recorded for this resource")
    else:
        rows = []
        for t in tr["transfers"]:
            kind = "merger" if t["type"] == "MERGER_ACQUISITION" else "transfer"
            if t["from_rir"] != t["to_rir"]:
                kind += f" {t['from_rir'] or '?'} -> {t['to_rir'] or '?'}"
            src = (t["from"] or "?") + (f" ({t['from_country']})" if t["from_country"] else "")
            dst = (t["to"] or "?") + (f" ({t['to_country']})" if t["to_country"] else "")
            rows.append([t["date"], kind, short(", ".join(t["resources"]), 40), short(src, 45), short(dst, 45)])
        print_table(["DATE", "TYPE", "RESOURCE", "FROM", "TO"], rows)

    print("\nRegistration history (RIPE Database)")
    reg = o["registration"]
    if "error" in reg:
        print(f"  {reg['error']}")
    else:
        print(f"  {reg['object']}: {reg['versions']} versions")
        rows = []
        for p in reg["periods"]:
            org = f"{p['org']} ({p['org_name']})" if p["org"] and p["org_name"] else p["org"]
            rows.append([(p["from"] or "?")[:10], (p["until"] or "")[:10] or "current",
                         short(p["netname"], 25), p["country"] or "-", short(p["status"], 20),
                         short(org, 60), short(p["descr"], 40)])
        print_table(["FROM", "UNTIL", "NETNAME", "CC", "STATUS", "ORG", "DESCR"], rows)
        oldest = reg["periods"][-1]["from"] if reg["periods"] else None
        if oldest and not reg["object"].startswith("aut-num"):
            print(f"  The object's history starts {oldest[:10]}; a transfer or split usually creates a new"
                  " object,\n  so earlier holders are in the transfers above or on the covering range.")

    print("\nOrigin ASNs (BGP)")
    bgp = o["bgp"]
    if "error" in bgp:
        print(f"  {bgp['error']}")
    elif not bgp["origins"]:
        print("  never seen in BGP")
    else:
        rows = []
        for a in bgp["origins"]:
            name = short(a["name"] or "(no name: ASN no longer registered?)", 45)
            for i, p in enumerate(a["prefixes"]):
                rows.append([a["asn"] if i == 0 else "", name if i == 0 else "", p["prefix"],
                             p["first_seen"], "now" if a["announced_now"] and p["last_seen"] == a["last_seen"]
                             else p["last_seen"]])
        print_table(["ASN", "NAME", "PREFIX", "FIRST SEEN", "LAST SEEN"], rows)
    print()


def render(d):
    """Print the dict returned by gather() as the familiar text report."""
    print(f"\nContacts for {d['resource']}\n")
    print("Abuse contact : " + (", ".join(d["abuse_contacts"]) if d["abuse_contacts"] else "none registered"))
    print(f"Registry      : {d['registry']}\n")

    if not d["found"]:
        print("No whois record found.")
        return

    print("Registration")
    ripe = d["registry"] == "RIPE"
    for item in d["registration"]:
        print(f"  {item['key']:<{14 if ripe else 16}}{item['value']}")

    if d["contacts"]:
        print("\nContacts")
        for c in d["contacts"]:
            if not c["resolved"]:
                print(f"  {c['role']:<8} {c['handle']}  (could not be resolved)")
                continue
            print(f"  {c['role']:<8} {c['handle']} - {c['name']}")
            for label, values in (("e-mail", c["emails"]), ("abuse", c["abuse"]), ("phone", c["phones"])):
                for v in values:
                    print(f"{'':<11}{label}: {v}")
            if c["address"]:
                print(f"{'':<11}address: {c['address']}")
    print()


def main():
    ap = argparse.ArgumentParser(description="Who to contact about an IP, prefix or ASN (RIPEstat + RIPE Database).")
    ap.add_argument("resource", help="IP address, prefix or AS number (e.g. 193.0.0.1, 193.0.0.0/21, AS3333)")
    ap.add_argument("--json", action="store_true", help="print one JSON document instead of the text report")
    ap.add_argument("--history", action="store_true",
                    help="also list every contact seen in past versions of the object (RIPE only)")
    ap.add_argument("--history-limit", type=int, default=0, metavar="N",
                    help="with --history, only look at the last N versions of each object (default: all)")
    ap.add_argument("--owners", action="store_true",
                    help="list previous holders: transfers between companies, registration history (RIPE) "
                         "and origin ASNs seen in BGP")
    ap.add_argument("--refresh", action="store_true", help="with --owners, re-download the transfer list now")
    args = ap.parse_args()

    resource = normalise(args.resource)
    try:
        data = gather(resource)
    except LookupError as e:
        print(json.dumps({"error": str(e)}) if args.json else f"\nContacts for {resource}\n\nError: {e}")
        return 1

    if args.history:
        if data["registry"] != "RIPE":
            data["history"] = {"error": f"history is only available for RIPE-managed resources (registry: {data['registry']})"}
        else:
            if not args.json:
                print("Fetching version history ...", file=sys.stderr)
            data["history"] = gather_history(data["registration"], max(args.history_limit, 0))

    if args.owners:
        if not args.json:
            print("Fetching holder history ...", file=sys.stderr)
        data["owners"] = gather_owners(data, args.refresh)

    if args.json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
    else:
        render(data)
        if "history" in data:
            render_history(data["history"])
        if "owners" in data:
            render_owners(data["owners"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
