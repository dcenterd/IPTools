#!/usr/bin/env bash
# Written by Zareh Kasparian
#
# mailx.sh - registrar, status, expiry, owner email, NS, MX and A records, plus the
# company behind the DNS, mail and web servers, for one or
# more domains, shown in one table.
#
# Usage:
#   mailx.sh example.com example.org
#   mailx.sh -f domains.txt
#   mailx.sh -v -f domains.txt > report.txt
#
# Options:
#   -f FILE     read domains from FILE (one per line, # comments allowed)
#   -r SERVER   DNS resolver to query (default: system resolver)
#   -t SECONDS  timeout per lookup (default: 10)
#   -w          wide layout: one row per domain, one column per field
#   -v          narrow layout: Field | Value, one block per domain
#               (default: wide if it fits the terminal, else narrow)
#   -h          help
#
# Needs: bash 4+, dig, whois, awk, timeout. Optional: openssl (SSL check),
# curl (HTTP check), curl + jq (RDAP fallback
# and server locations; set IPINFO_TOKEN for higher ipinfo.io limits).

# Started by another shell ("zsh mailx.sh", "sh mailx.sh")? Re-run under bash. This
# line is plain POSIX sh, so zsh, dash and others can all read it.
if [ -z "${BASH_VERSION:-}" ]; then
  command -v bash >/dev/null 2>&1 && exec bash "$0" "$@"
  echo "This script needs bash; install bash and run: bash $0" >&2; exit 3
fi

# bash 4+ is needed (lowercase ${x,,}, mapfile); macOS ships bash 3.2.
if [[ -z ${BASH_VERSINFO:-} || ${BASH_VERSINFO[0]} -lt 4 ]]; then
  echo "This script needs bash 4 or newer (found ${BASH_VERSION:-unknown})." >&2
  echo "macOS: brew install bash, then run it with that bash." >&2
  exit 3
fi

set -uo pipefail

TIMEOUT=10
LAYOUT=auto
RESOLVER=""
DOMAINS=()

usage() { awk 'NR > 1 && !/^#/ {exit} NR > 1 {sub(/^# ?/, ""); print}' "$0"; exit "${1:-0}"; }

while getopts ":f:r:t:wvh" opt; do
  case $opt in
    f) [[ -r $OPTARG ]] || { echo "Cannot read $OPTARG" >&2; exit 2; }
       while IFS= read -r line; do
         line=${line%%#*}; line=${line//[[:space:]]/}
         [[ -n $line ]] && DOMAINS+=("$line")
       done < "$OPTARG" ;;
    r) RESOLVER=$OPTARG ;;
    t) TIMEOUT=$OPTARG ;;
    w) LAYOUT=wide ;;
    v) LAYOUT=narrow ;;
    h) usage 0 ;;
    :) echo "Option -$OPTARG needs a value" >&2; usage 2 ;;
    *) echo "Unknown option -$OPTARG" >&2; usage 2 ;;
  esac
done
shift $((OPTIND - 1))
DOMAINS+=("$@")
[[ ${#DOMAINS[@]} -gt 0 ]] || usage 2

# ---------------------------------------------------------------- tool checks
# Required tools stop the script when missing; optional ones only switch off a
# feature. Anything missing is listed with the package that provides it, and on
# a terminal the user is asked whether to install it now (with sudo when not
# root). Without a terminal (cron, pipes) the install command is only printed.

PKG_MGR=""
for pm in apt-get dnf yum zypper apk pacman brew; do
  command -v "$pm" >/dev/null 2>&1 && { PKG_MGR=$pm; break; }
done

pkg_for() {  # pkg_for TOOL -> package name for this system's package manager
  case "$1:$PKG_MGR" in
    dig:apt-get)            echo dnsutils ;;
    dig:dnf|dig:yum|dig:zypper) echo bind-utils ;;
    dig:apk)                echo bind-tools ;;
    dig:pacman|dig:brew)    echo bind ;;
    timeout:brew)           echo coreutils ;;
    timeout:*)              echo coreutils ;;
    awk:*)                  echo gawk ;;
    iso-codes:*)            echo iso-codes ;;
    *)                      echo "$1" ;;
  esac
}

install_cmd() {  # install_cmd PKG... -> the command line to install them
  local sudo=""
  [[ $(id -u) -ne 0 && $PKG_MGR != brew ]] && sudo="sudo "
  case $PKG_MGR in
    apt-get) echo "${sudo}apt-get update -qq && ${sudo}apt-get install -y $*" ;;
    dnf|yum) echo "${sudo}$PKG_MGR install -y $*" ;;
    zypper)  echo "${sudo}zypper --non-interactive install $*" ;;
    apk)     echo "${sudo}apk add $*" ;;
    pacman)  echo "${sudo}pacman -S --needed --noconfirm $*" ;;
    brew)    echo "brew install $*" ;;
  esac
}

check_tools() {
  local req=() opt=() t p pkgs=() cmd ans
  for t in dig whois awk timeout; do command -v "$t" >/dev/null 2>&1 || req+=("$t"); done
  command -v curl    >/dev/null 2>&1 || opt+=("curl")
  command -v jq      >/dev/null 2>&1 || opt+=("jq")
  command -v openssl >/dev/null 2>&1 || opt+=("openssl")
  [[ -r /usr/share/iso-codes/json/iso_3166-1.json ]] || opt+=("iso-codes")
  [[ ${#req[@]} -eq 0 && ${#opt[@]} -eq 0 ]] && return 0

  {
    echo "Some tools this script uses are not installed:"
    for t in "${req[@]}"; do
      case $t in
        dig)     echo "  - dig      (required) DNS lookups: NS, MX and A records" ;;
        whois)   echo "  - whois    (required) registrar, status, dates and owner" ;;
        awk)     echo "  - awk      (required) parsing and table output" ;;
        timeout) echo "  - timeout  (required) stops lookups that hang" ;;
      esac
    done
    for t in "${opt[@]}"; do
      case $t in
        curl)      echo "  - curl      (optional) HTTP status, RDAP backup, server locations" ;;
        jq)        echo "  - jq        (optional) RDAP backup and server locations" ;;
        openssl)   echo "  - openssl   (optional) SSL certificate check" ;;
        iso-codes) echo "  - iso-codes (optional) full country names (otherwise only the code, e.g. US)" ;;
      esac
    done
  } >&2

  # one package per tool, without duplicates (pure bash: awk may be missing)
  local -A seen=()
  for t in "${req[@]}" "${opt[@]}"; do
    p=$(pkg_for "$t"); [[ -n ${seen[$p]:-} ]] || { seen[$p]=1; pkgs+=("$p"); }
  done

  if [[ -z $PKG_MGR ]]; then
    echo "No known package manager found: install these packages by hand: ${pkgs[*]}" >&2
  else
    cmd=$(install_cmd "${pkgs[@]}")
    # Ask only when someone is at a terminal; read from /dev/tty so it works
    # even when the report itself is redirected to a file.
    if ( : </dev/tty ) 2>/dev/null; then
      printf 'Install them now with:\n  %s\nProceed? [y/N] ' "$cmd" >&2
      read -r ans </dev/tty || ans=""
      if [[ ${ans,,} == y || ${ans,,} == yes ]]; then
        if bash -c "$cmd" >&2; then
          echo "Installed." >&2
        else
          echo "Installation failed; see the messages above." >&2
        fi
      else
        echo "Skipped. To install later run:  $cmd" >&2
      fi
    else
      echo "To install them run:  $cmd" >&2
    fi
  fi

  # Re-check after a possible install: required tools must now be present.
  hash -r
  req=()
  for t in dig whois awk timeout; do command -v "$t" >/dev/null 2>&1 || req+=("$t"); done
  if [[ ${#req[@]} -gt 0 ]]; then
    echo "Cannot continue without: ${req[*]}" >&2
    exit 3
  fi
  echo "" >&2
}
check_tools

HAVE_RDAP=0
command -v curl >/dev/null 2>&1 && command -v jq >/dev/null 2>&1 && HAVE_RDAP=1
# Debian/Ubuntu whois prints "Using server X." with --verbose: that is how the
# report knows which WHOIS servers answered. Other whois tools lack the flag.
WHOIS_OPTS=()
whois --help 2>&1 | grep -q -- '--verbose' && WHOIS_OPTS=(--verbose)
HAVE_CURL=0; command -v curl >/dev/null 2>&1 && HAVE_CURL=1
HAVE_OPENSSL=0; command -v openssl >/dev/null 2>&1 && HAVE_OPENSSL=1

# ---------------------------------------------------------------- lookups
# Multi-value cells are joined with ";" and split into lines by the table printer.

dig_q() {  # dig_q TYPE DOMAIN -> short answers, or "lookup failed"
  local srv=() out
  [[ -n $RESOLVER ]] && srv=("@$RESOLVER")
  out=$(timeout "$TIMEOUT" dig "${srv[@]}" +short +time=3 +tries=2 "$2" "$1" 2>/dev/null) \
    || { echo "lookup failed"; return; }
  [[ $out == *"connection timed out"* || $out == *"no servers could be reached"* ]] \
    && { echo "lookup failed"; return; }
  echo "$out"
}

domain_exists() {  # NXDOMAIN check
  local srv=()
  [[ -n $RESOLVER ]] && srv=("@$RESOLVER")
  ! timeout "$TIMEOUT" dig "${srv[@]}" +time=3 +tries=2 "$1" SOA 2>/dev/null | grep -q 'status: NXDOMAIN'
}

join_lines() { awk 'NF' | sed 's/\.$//' | paste -sd';' -; }

get_ns() {
  local r; r=$(dig_q NS "$1")
  [[ $r == "lookup failed" ]] && { echo "$r"; return; }
  r=$(grep -v '^;' <<<"$r" | sort -u | join_lines); echo "${r:-none}"
}

get_mx() {  # "10 mx1.example.com" -> "mx1.example.com (10)", sorted by priority
  local r; r=$(dig_q MX "$1")
  [[ $r == "lookup failed" ]] && { echo "$r"; return; }
  r=$(grep -v '^;' <<<"$r" | sort -n | awk 'NF==2{ if ($2==".") { print "null MX (no mail)"; next } sub(/\.$/,"",$2); print $2" ("$1")"}' | paste -sd';' -)
  echo "${r:-none}"
}

get_a() {  # keep only IPv4 addresses (drop CNAME targets from +short output)
  local r; r=$(dig_q A "$1")
  [[ $r == "lookup failed" ]] && { echo "$r"; return; }
  r=$(grep -E '^[0-9]+(\.[0-9]+){3}$' <<<"$r" | sort -uV | paste -sd';' -)
  echo "${r:-none}"
}

# Fields inside one record are split with the ASCII unit separator, not a tab:
# "read" with IFS=tab merges empty fields and would shift the columns.
US=$'\x1f'

# WHOIS formats differ per registry; try the common field names, follow the
# registrar referral (whois does this for .com/.net), then fall back to RDAP.
parse_whois() {  # stdin: whois text -> registrar US statuses US expiry US owner-email US created
  awk -v US="$US" '
    { l = tolower($0) }
    function val(   v) { v=$0; sub(/^[^:]*:[[:space:]]*/,"",v); gsub(/[[:space:]]+$/,"",v); return v }
    l ~ /^[[:space:]]*(registrar|sponsoring registrar|registrar name|registrar organization)[[:space:]]*:/ && !reg {
      v=val(); if (v != "" && v !~ /^https?:/) reg=v
    }
    l ~ /^[[:space:]]*(domain status|status|state)[[:space:]]*:/ {
      v=val(); sub(/[[:space:]]+\(?https?:.*/,"",v)
      if (v != "" && !(tolower(v) in seen)) { seen[tolower(v)]=1; st = st (st ? ";" : "") v }
    }
    l ~ /^[[:space:]]*(registry expiry date|registrar registration expiration date|expiry date|expiration date|expiration time|expires on|expires|expire|expire-date|paid-till|renewal date|valid until)[[:space:]]*:/ && !ex {
      v=val(); if (v != "") ex=v
    }
    l ~ /^[[:space:]]*(creation date|created|created on|created date|registered on|registered|registration date|registration time|domain registration date|domain record activated|commencement date)[[:space:]]*:/ && !cr {
      v=val(); if (v != "") cr=v
    }
    l ~ /^[[:space:]]*(registrant email|registrant e-mail|registrant contact email)[[:space:]]*:/ && !em {
      v=val(); if (v != "") em=v
    }
    # RIPE-style registries (.ir and others): the owner is a contact handle
    # (holder-c / registrant), and its e-mail sits in that contact block.
    l ~ /^[[:space:]]*(holder-c|registrant|registrant-c|owner-c)[[:space:]]*:/ && !holder { holder=tolower(val()) }
    l ~ /^[[:space:]]*nic-hdl[[:space:]]*:/ { cur=tolower(val()) }
    l ~ /^[[:space:]]*e-?mail[[:space:]]*:/ && holder != "" && cur == holder && !em { em=val() }
    l ~ /^[[:space:]]*source[[:space:]]*:/ && !src { src=val() }
    END {
      if (reg == "" && src != "") reg = src " (registry, no registrar)"
      printf "%s%s%s%s%s%s%s%s%s\n", reg, US, st, US, ex, US, em, US, cr
    }'
}

get_rdap() {  # -> registrar US statuses US expiry US registrant-email US created US rdap-server
  # rdap.org forwards to the registry RDAP server; keep the final URL to name it.
  local out json url
  out=$(timeout "$TIMEOUT" curl -sfL -H 'Accept: application/rdap+json' -w '\n%{url_effective}' \
          "https://rdap.org/domain/$1" 2>/dev/null) || return
  url=$(tail -n1 <<<"$out"); json=$(sed '$d' <<<"$out")
  url=${url#*://}; url=${url%%/*}
  jq -r --arg us "$US" --arg srv "$url" '[
      ([.entities[]? | select(.roles | index("registrar")) | .vcardArray[1][]? | select(.[0]=="fn") | .[3]] | first // ""),
      ((.status // []) | join(";")),
      ([.events[]? | select(.eventAction=="expiration") | .eventDate] | first // ""),
      ([.entities[]? | select(.roles | index("registrant")) | .vcardArray[1][]? | select(.[0]=="email") | .[3]] | first // ""),
      ([.events[]? | select(.eventAction=="registration") | .eventDate] | first // ""),
      $srv
    ] | join($us)' <<<"$json" 2>/dev/null
}

# Registry date -> epoch seconds. Handles "2028-09-14T04:00:00Z",
# "14-Sep-2028", "2028.09.14", "1997-09-15 04:00:00 (UTC)" and similar.
to_epoch() {
  local clean=${1%% (*}
  clean=${clean//./-}; clean=${clean/T/ }; clean=${clean%Z}
  date -d "$clean" +%s 2>/dev/null || date -d "${clean%% *}" +%s 2>/dev/null
}

# "1997-09-15T04:00:00Z" -> "1997-09-15 (29 years old)"; very new domains are
# flagged, because a days-old domain is a common sign of phishing or fraud.
fmt_created() {
  local raw=$1 epoch days age
  [[ -z $raw ]] && { echo "N/A (not published)"; return; }
  epoch=$(to_epoch "$raw") || { echo "$raw"; return; }
  days=$(( ($(date +%s) - epoch) / 86400 ))
  if   (( days < 30 ));  then age="$days days old - NEW DOMAIN"
  elif (( days < 365 )); then age="$(( days / 30 )) months old"
  elif (( days < 730 )); then age="1 year old"
  else age="$(( days / 365 )) years old"; fi
  echo "$(date -d "@$epoch" +%F) ($age)"
}

# "2028-09-14T04:00:00Z" / "14-Sep-2028" / "2028.09.14" -> "2028-09-14 (635 days)"
fmt_expiry() {
  local raw=$1 epoch days
  [[ -z $raw ]] && { echo "N/A"; return; }
  epoch=$(to_epoch "$raw") || { echo "$raw"; return; }
  days=$(( (epoch - $(date +%s)) / 86400 ))
  if (( days < 0 )); then
    echo "$(date -d "@$epoch" +%F) (EXPIRED ${days#-} days ago)"
  elif (( days <= 30 )); then
    echo "$(date -d "@$epoch" +%F) ($days days - RENEW SOON)"
  else
    echo "$(date -d "@$epoch" +%F) ($days days)"
  fi
}

# Registries hide the owner's address under GDPR/privacy services: say so
# instead of printing a placeholder or a web-form link as if it were the email.
fmt_email() {
  local e=$1
  [[ -z $e ]] && { echo "N/A (not published)"; return; }
  if [[ ${e,,} =~ redacted|privacy|withheld|not\ disclosed|protected|query\ the\ rdds|contact.?form|^https?:|proxy|guard|anonymi ]]; then
    echo "redacted (privacy);$e"
  else
    echo "$e"
  fi
}

get_registration() {  # -> registrar US statuses US expiry US email US created US sources
  local txt body reg st exp em cr reg2 st2 exp2 em2 cr2 rsrv srv n=0 src=() filled=()
  txt=$(timeout "$TIMEOUT" whois "${WHOIS_OPTS[@]}" "$1" 2>/dev/null)
  body=$(grep -v -e '^Using server ' -e '^Query string: ' <<<"$txt")
  IFS=$US read -r reg st exp em cr <<<"$(parse_whois <<<"$body")"

  # Which WHOIS servers answered: the first is the registry (the TLD operator);
  # for .com/.net and others it refers on to the registrar server, asked next.
  while read -r srv; do
    [[ -z $srv ]] && continue
    (( n++ == 0 )) && src+=("$srv (registry)") || src+=("$srv (registrar)")
  done < <(sed -n 's/^Using server \(.*\)\.$/\1/p' <<<"$txt")
  if [[ ${#src[@]} -eq 0 ]]; then
    if [[ ${#WHOIS_OPTS[@]} -eq 0 ]]; then src+=("whois (this whois tool does not report its server)")
    else src+=("whois: no server found for this domain"); fi
  fi
  [[ -z ${body//[[:space:]]/} ]] && src+=("whois: no answer")

  # RDAP backup only for fields WHOIS left empty; record which ones it filled.
  if [[ ( -z $reg || -z $st || -z $exp || -z $em || -z $cr ) && $HAVE_RDAP -eq 1 ]]; then
    IFS=$US read -r reg2 st2 exp2 em2 cr2 rsrv <<<"$(get_rdap "$1")"
    [[ -z $reg && -n $reg2 ]] && { reg=$reg2; filled+=("registrar"); }
    [[ -z $st  && -n $st2  ]] && { st=$st2;   filled+=("status"); }
    [[ -z $exp && -n $exp2 ]] && { exp=$exp2; filled+=("expiry"); }
    [[ -z $em  && -n $em2  ]] && { em=$em2;   filled+=("owner email"); }
    [[ -z $cr  && -n $cr2  ]] && { cr=$cr2;   filled+=("registration date"); }
    if [[ -z $rsrv ]]; then src+=("RDAP: no data (not offered for this domain ending, or lookup failed)")
    elif [[ ${#filled[@]} -gt 0 ]]; then src+=("RDAP $rsrv (filled: $(IFS=,; echo "${filled[*]}" | sed 's/,/, /g'))")
    else src+=("RDAP $rsrv (nothing new)"); fi
  fi
  local sources; sources=$(printf '%s\n' "${src[@]}" | paste -sd';' -)

  if [[ -z ${body//[[:space:]]/} && -z $reg ]]; then
    printf 'lookup failed%slookup failed%slookup failed%slookup failed%slookup failed%s%s\n' "$US" "$US" "$US" "$US" "$US" "$sources"
  else
    printf '%s%s%s%s%s%s%s%s%s%s%s\n' "${reg:-N/A}" "$US" "${st:-N/A}" "$US" "$(fmt_expiry "$exp")" "$US" \
      "$(fmt_email "$em")" "$US" "$(fmt_created "$cr")" "$US" "$sources"
  fi
}

# ---------------------------------------------------------------- providers
# The provider is the company that owns the network an IP belongs to (its ASN),
# looked up over DNS from Team Cymru's free IP-to-ASN service: no extra tools.
# Results are cached in a file because lookups run in subshells.
ASN_CACHE=$(mktemp); trap 'rm -f "$ASN_CACHE"' EXIT

ip_owner() {  # 142.250.1.1 -> "GOOGLE - Google LLC, US (AS15169)"
  local ip=$1 rev asn name hit o1 o2 o3 o4
  hit=$(awk -F'\t' -v k="$ip" '$1==k{print $2; exit}' "$ASN_CACHE")
  [[ -n $hit ]] && { echo "$hit"; return; }
  IFS=. read -r o1 o2 o3 o4 <<<"$ip"; rev="$o4.$o3.$o2.$o1"
  asn=$(timeout "$TIMEOUT" dig +short +time=3 +tries=2 TXT "$rev.origin.asn.cymru.com" 2>/dev/null |
        head -1 | tr -d '"' | awk -F'|' '{gsub(/ /,"",$1); split($1,x," "); print x[1]}')
  if [[ -z $asn ]]; then name="unknown"
  else
    name=$(timeout "$TIMEOUT" dig +short +time=3 +tries=2 TXT "AS$asn.asn.cymru.com" 2>/dev/null |
           head -1 | tr -d '"' | awk -F'|' '{v=$NF; gsub(/^ +| +$/,"",v); sub(/^[^ ]+ - /,"",v); print v}')
    name="${name:-unknown} (AS$asn)"
  fi
  printf '%s\t%s\n' "$ip" "$name" >> "$ASN_CACHE"
  echo "$name"
}

first_ipv4() {  # hostname -> its first IPv4 address
  local srv=()
  [[ -n $RESOLVER ]] && srv=("@$RESOLVER")
  timeout "$TIMEOUT" dig "${srv[@]}" +short +time=3 +tries=2 "$1" A 2>/dev/null |
    grep -E '^[0-9]+(\.[0-9]+){3}$' | head -1
}

# ---------------------------------------------------------------- locations
# City, region and country of an IP: ipinfo.io first (set IPINFO_TOKEN for
# higher limits), RIPEstat GeoLite as a country-only backup. Needs curl + jq.
ISO_JSON=/usr/share/iso-codes/json/iso_3166-1.json

country_name() {  # US -> "US - United States"
  local n=""
  [[ -r $ISO_JSON && $HAVE_RDAP -eq 1 ]] &&
    n=$(jq -r --arg c "$1" '.["3166-1"][] | select(.alpha_2==$c) | (.common_name // .name)' "$ISO_JSON" 2>/dev/null)
  echo "$1${n:+ - $n}"
}

ip_location() {  # 151.101.0.81 -> "US - United States, San Francisco (California)"
  local ip=$1 hit j city region cc loc tok=()
  hit=$(awk -F'\t' -v k="geo:$ip" '$1==k{print $2; exit}' "$ASN_CACHE")
  [[ -n $hit ]] && { echo "$hit"; return; }
  if [[ $HAVE_RDAP -ne 1 ]]; then echo "N/A (needs curl + jq)"; return; fi
  [[ -n ${IPINFO_TOKEN:-} ]] && tok=(-H "Authorization: Bearer $IPINFO_TOKEN")
  j=$(timeout "$TIMEOUT" curl -sf "${tok[@]}" "https://ipinfo.io/$ip/json" 2>/dev/null)
  IFS=$US read -r cc city region <<<"$(jq -r --arg us "$US" '[.country // "", .city // "", .region // ""] | join($us)' <<<"$j" 2>/dev/null)"
  if [[ -z $cc ]]; then
    cc=$(timeout "$TIMEOUT" curl -sf "https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource=$ip" 2>/dev/null |
         jq -r '.data.located_resources[0].locations[0].country // ""' 2>/dev/null)
  fi
  if [[ -z $cc ]]; then loc="unknown"
  else
    loc=$(country_name "$cc")
    [[ -n $city ]] && loc+=", $city"
    [[ -n $region && $region != "$city" ]] && loc+=" ($region)"
  fi
  printf 'geo:%s\t%s\n' "$ip" "$loc" >> "$ASN_CACHE"
  echo "$loc"
}

# providers HOST1;HOST2;... -> "companies US locations": the unique owner
# companies and the unique locations of those hosts (or IPs).
providers() {
  local list=$1 item host ip owners=() locs=()
  case $list in "lookup failed"|none|N/A|"null MX (no mail)") printf 'N/A%sN/A\n' "$US"; return;; esac
  IFS=';' read -ra items <<<"$list"
  for item in "${items[@]:0:6}"; do
    host=${item%% (*}
    if [[ $host =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then ip=$host; else ip=$(first_ipv4 "$host"); fi
    [[ -z $ip ]] && continue
    owners+=("$(ip_owner "$ip")")
    locs+=("$(ip_location "$ip")")
  done
  [[ ${#owners[@]} -eq 0 ]] && { printf 'unknown%sunknown\n' "$US"; return; }
  printf '%s%s%s\n' \
    "$(printf '%s\n' "${owners[@]}" | awk '!seen[$0]++' | paste -sd';' -)" "$US" \
    "$(printf '%s\n' "${locs[@]}" | awk '!seen[$0]++' | paste -sd';' -)"
}

# servers_grouped HOST1;HOST2;... -> lines joined with ";": the servers grouped
# by the company that runs them and where they are, one group per company:
#   Provider: Google LLC, US (AS15169)
#   Location: US - United States, Mountain View (California)
#   Servers:  ns1.google.com -> 216.239.32.10
#             ns2.google.com -> 216.239.34.10
servers_grouped() {
  local list=$1 item host ip key i
  local -a keys=() owner=() loc=() members=()
  case $list in "lookup failed"|none|N/A|"null MX (no mail)") echo "$list"; return;; esac
  IFS=';' read -ra items <<<"$list"
  for item in "${items[@]:0:10}"; do
    host=${item%% (*}
    if [[ $host =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then ip=$host; label=$ip
    else ip=$(first_ipv4 "$host"); label="$item -> ${ip:-no IPv4 address}"; fi
    if [[ -n $ip ]]; then o=$(ip_owner "$ip"); l=$(ip_location "$ip")
    else o="unknown"; l="unknown"; fi
    key="$o|$l"
    for ((i=0; i<${#keys[@]}; i++)); do [[ ${keys[i]} == "$key" ]] && break; done
    if (( i == ${#keys[@]} )); then keys+=("$key"); owner+=("$o"); loc+=("$l"); members+=("$label")
    else members[i]+=$'\n'"$label"; fi
  done
  (( ${#items[@]} > 10 )) && extra="(+$(( ${#items[@]} - 10 )) more not checked)" || extra=""
  for ((i=0; i<${#keys[@]}; i++)); do
    (( i > 0 )) && echo ""
    echo "Provider: ${owner[i]}"
    echo "Location: ${loc[i]}"
    first=1
    while IFS= read -r m; do
      if (( first )); then echo "Servers:  $m"; first=0; else echo "          $m"; fi
    done <<<"${members[i]}"
  done | paste -sd';' -
  [[ -n $extra ]] && echo "$extra"
}

# ---------------------------------------------------------------- web: HTTP
# Follows the redirect chain of a URL and shows every hop:
#   "http://example.com: 301 -> https://example.com/ -> 200"
# Certificate problems are ignored here (-k) and reported in the SSL cell.
curl_error() {
  case $1 in
    6)  echo "no DNS record" ;;          7)  echo "connection refused" ;;
    28|124) echo "timed out" ;;          35) echo "TLS handshake failed" ;;
    47) echo "too many redirects" ;;     52) echo "empty reply" ;;
    56) echo "connection reset" ;;       *)  echo "failed (curl error $1)" ;;
  esac
}

http_chain() {  # http_chain URL -> one line
  local url=$1 hdrs rc chain
  hdrs=$(timeout $((TIMEOUT + 5)) curl -sk -o /dev/null -D - -L --max-redirs 10 \
           --connect-timeout 5 --max-time "$TIMEOUT" -A "Mozilla/5.0 (domain-report)" "$url" 2>/dev/null)
  rc=$?
  chain=$(tr -d '\r' <<<"$hdrs" | awk '
    tolower($1) ~ /^http\/[0-9.]+$/ { if ($2 == 100) next; out = out (out ? " -> " : "") $2 }
    tolower($1) == "location:" {
      loc = $2; gsub(/;/, "%3B", loc)
      if (length(loc) > 60) loc = substr(loc, 1, 57) "..."
      out = out " -> " loc
    }
    END { print out }')
  if [[ -z $chain ]]; then
    echo "$url: $(curl_error "$rc")"
  elif (( rc != 0 )); then
    echo "$url: $chain -> $(curl_error "$rc")"
  else
    echo "$url: $chain"
  fi
}

web_status() {  # web_status DOMAIN -> lines joined with ";"
  local d=$1 out=()
  (( HAVE_CURL )) || { echo "N/A (needs curl)"; return; }
  out+=("$(http_chain "http://$d")")
  out+=("$(http_chain "https://$d")")
  if [[ -n $(first_ipv4 "www.$d") ]]; then
    out+=("$(http_chain "https://www.$d")")
  else
    out+=("https://www.$d: no DNS record")
  fi
  printf '%s\n' "${out[@]}" | paste -sd';' -
}

# ---------------------------------------------------------------- web: SSL
# ssl_cert HOST -> fingerprint US issuer US expiry US trust US SANs (or empty)
ssl_cert() {
  local host=$1 raw pem verify info issuer_o issuer_cn end fp sans
  raw=$(timeout "$TIMEOUT" openssl s_client -connect "$host:443" -servername "$host" \
          -verify_hostname "$host" </dev/null 2>/dev/null)
  pem=$(sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' <<<"$raw")
  [[ -z $pem ]] && return
  verify=$(grep -m1 'Verify return code' <<<"$raw" | sed 's/.*Verify return code: //')
  info=$(openssl x509 -noout -issuer -enddate -fingerprint -sha256 -ext subjectAltName -nameopt sep_multiline <<<"$pem" 2>/dev/null)
  issuer_o=$(awk '/^issuer=/{f=1;next} f && /^[^ ]/{f=0} f && /O=/{sub(/.*O=/,""); print; exit}' <<<"$info")
  issuer_cn=$(awk '/^issuer=/{f=1;next} f && /^[^ ]/{f=0} f && /CN=/{sub(/.*CN=/,""); print; exit}' <<<"$info")
  end=$(sed -n 's/^notAfter=//p' <<<"$info")
  fp=$(sed -n 's/^.*Fingerprint=//p' <<<"$info")
  sans=$(grep -o 'DNS:[^,]*' <<<"$info" | sed 's/^DNS://' | paste -sd',' -)
  printf '%s%s%s%s%s%s%s%s%s\n' "$fp" "$US" "${issuer_o:-?}${issuer_cn:+ ($issuer_cn)}" "$US" "$end" "$US" "$verify" "$US" "$sans"
}

cert_covers() {  # cert_covers NAME "san1,san2" -> yes/no (wildcards match one label)
  local name=$1 san
  IFS=',' read -ra list <<<"$2"
  for san in "${list[@]}"; do
    san=${san,,}
    [[ $san == "$name" ]] && { echo yes; return; }
    [[ $san == \*.* && ${name#*.} == "${san#\*.}" ]] && { echo yes; return; }
  done
  echo no
}

cert_lines() {  # cert_lines PREFIX issuer expiry trust -> Issuer/Expires/Trust lines
  local p=$1 issuer=$2 end=$3 trust=$4 epoch days exp
  if epoch=$(date -d "$end" +%s 2>/dev/null); then
    days=$(( (epoch - $(date +%s)) / 86400 ))
    exp="$(date -d "@$epoch" +%F) ($days days)"
    (( days < 0 )) && exp="$(date -d "@$epoch" +%F) (EXPIRED ${days#-} days ago)"
    (( days >= 0 && days <= 14 )) && exp="$(date -d "@$epoch" +%F) ($days days - RENEW SOON)"
  else exp=${end:-unknown}; fi
  case $trust in
    "0 (ok)") trust="OK (trusted, name matches)" ;;
    "")       trust="unknown" ;;
    *)        trust="FAILED - $(sed 's/^[0-9]* (\(.*\))$/\1/' <<<"$trust")" ;;
  esac
  printf '%s\n' "${p}Issuer: $issuer" "${p}Expires: $exp" "${p}Trust: $trust"
}

ssl_status() {  # ssl_status DOMAIN -> lines joined with ";"
  local d=$1 apex www www_dns="" fp1 is1 end1 tr1 san1 fp2 is2 end2 tr2 san2 out=()
  (( HAVE_OPENSSL )) || { echo "N/A (needs openssl)"; return; }
  [[ -n $(first_ipv4 "$d") ]] && apex=$(ssl_cert "$d")
  [[ -n $(first_ipv4 "www.$d") ]] && { www_dns=1; www=$(ssl_cert "www.$d"); }
  IFS=$US read -r fp1 is1 end1 tr1 san1 <<<"${apex:-}"
  IFS=$US read -r fp2 is2 end2 tr2 san2 <<<"${www:-}"
  if [[ -z ${apex:-} && -z ${www:-} ]]; then echo "No HTTPS (port 443 closed or no answer)"; return; fi
  if [[ -n ${apex:-} ]]; then
    mapfile -t lines < <(cert_lines "" "$is1" "$end1" "$tr1"); out+=("${lines[@]}")
    out+=("Covers: $d $(cert_covers "$d" "$san1"), www.$d $(cert_covers "www.$d" "$san1")")
  else
    out+=("$d: no HTTPS")
  fi
  if [[ -n ${www:-} && $fp2 != "${fp1:-}" ]]; then
    mapfile -t lines < <(cert_lines "www: " "$is2" "$end2" "$tr2"); out+=("${lines[@]}")
  elif [[ -n ${apex:-} && -n ${www:-} ]]; then
    out+=("www uses the same certificate")
  elif [[ -n $www_dns && -z ${www:-} ]]; then
    out+=("www: no HTTPS (handshake failed or port 443 closed)")
  fi
  printf '%s\n' "${out[@]}" | paste -sd';' -
}

# ---------------------------------------------------------------- progress
# One-line progress bar on stderr, only when stderr is a terminal: the report on
# stdout stays clean, and logs/cron output get plain "Checking ..." lines.
STEPS_PER_DOMAIN=7
TOTAL_STEPS=$(( ${#DOMAINS[@]} * STEPS_PER_DOMAIN ))
PROGRESS=0; [[ -t 2 ]] && PROGRESS=1
START_TIME=$SECONDS
if [[ ${LC_ALL:-${LC_CTYPE:-${LANG:-}}} =~ [Uu][Tt][Ff]-?8 ]]; then BAR_ON="█"; BAR_OFF="░"
else BAR_ON="#"; BAR_OFF="-"; fi

mmss() { printf '%d:%02d' $(( $1 / 60 )) $(( $1 % 60 )); }

progress() {  # progress STEPS_DONE DOMAIN_NO DOMAIN LABEL
  (( PROGRESS )) || return 0
  local done=$1 n=$2 dom=$3 label=$4 pct fill bar="" i cols elapsed eta="" line
  pct=$(( done * 100 / TOTAL_STEPS ))
  fill=$(( done * 24 / TOTAL_STEPS ))
  for ((i=0; i<24; i++)); do (( i < fill )) && bar+=$BAR_ON || bar+=$BAR_OFF; done
  elapsed=$(( SECONDS - START_TIME ))
  (( done > 0 && done < TOTAL_STEPS )) && eta="  ETA $(mmss $(( elapsed * (TOTAL_STEPS - done) / done )))"
  line=$(printf '[%s] %3d%%  %d/%d  %s: %s  %s%s' "$bar" "$pct" "$n" "${#DOMAINS[@]}" "$dom" "$label" "$(mmss "$elapsed")" "$eta")
  cols=$(tput cols 2>/dev/null || echo 80)
  printf '\r\033[K%s' "${line:0:cols-1}" >&2
}

progress_done() { (( PROGRESS )) && printf '\r\033[K' >&2; return 0; }
trap 'progress_done; exit 130' INT TERM

# ---------------------------------------------------------------- collect
ROWS="Domain	Registrar	Domain Status	Registration Date	Expiry Date	Owner Email	WHOIS Source	DNS Servers	Mail Servers	Web Servers	HTTP Status	SSL Certificate"$'\n'
n=0
for d in "${DOMAINS[@]}"; do
  d=${d,,}; d=${d%.}
  base=$(( n * STEPS_PER_DOMAIN )); n=$(( n + 1 ))
  (( PROGRESS )) || echo "Checking $d ..." >&2

  progress $(( base + 0 )) "$n" "$d" "WHOIS / RDAP"
  IFS=$US read -r reg st exp em cr wsrc <<<"$(get_registration "$d")"
  progress $(( base + 1 )) "$n" "$d" "DNS records"
  if ! domain_exists "$d"; then
    if [[ $reg == "N/A" && ( $st == "N/A" || $st == "lookup failed" ) ]]; then
      st="NXDOMAIN - likely not registered"
    elif [[ $st == "N/A" || $st == "lookup failed" ]]; then
      st="NXDOMAIN (not in DNS)"
    else
      st="$st;NXDOMAIN (not in DNS)"
    fi
    ROWS+="$d	$reg	$st	$cr	$exp	$em	$wsrc	N/A	N/A	N/A	N/A	N/A"$'\n'
    continue
  fi
  ns=$(get_ns "$d"); mx=$(get_mx "$d"); a=$(get_a "$d")
  progress $(( base + 2 )) "$n" "$d" "DNS server providers"
  dns_cell=$(servers_grouped "$ns")
  progress $(( base + 3 )) "$n" "$d" "mail server providers"
  mail_cell=$(servers_grouped "$mx")
  progress $(( base + 4 )) "$n" "$d" "web server providers"
  web_cell=$(servers_grouped "$a")
  progress $(( base + 5 )) "$n" "$d" "HTTP status"
  http_cell=$(web_status "$d")
  progress $(( base + 6 )) "$n" "$d" "SSL certificate"
  ssl_cell=$(ssl_status "$d")
  ROWS+="$d	$reg	$st	$cr	$exp	$em	$wsrc	$dns_cell	$mail_cell	$web_cell	$http_cell	$ssl_cell"$'\n'
done
progress "$TOTAL_STEPS" "$n" "done" "building table"
progress_done

# ---------------------------------------------------------------- render
# Plain-text fixed-width table (view in a
# monospace font); multi-value cells become extra lines within the row.
render_table() {
  awk -F'\t' '
    function sep(   i, s) { s="+"; for (i=1;i<=nc;i++) s = s sprintf("%s+", dash(w[i]+2)); return s }
    function dash(n,   s) { s=""; while (n-- > 0) s = s "-"; return s }
    {
      nr++; if (NF > nc) nc = NF
      for (i=1;i<=NF;i++) {
        n = split($i, parts, ";")
        if (n == 0) { n = 1; parts[1] = "" }
        if (n > h[nr]) h[nr] = n
        for (j=1;j<=n;j++) {
          gsub(/[[:space:]]+$/, "", parts[j])
          cell[nr,i,j] = parts[j]
          if (length(parts[j]) > w[i]) w[i] = length(parts[j])
        }
      }
    }
    END {
      line = sep(); print line
      for (r=1;r<=nr;r++) {
        for (j=1;j<=h[r];j++) {
          out = "|"
          for (i=1;i<=nc;i++) out = out sprintf(" %-*s |", w[i], cell[r,i,j])
          print out
        }
        if (r == 1) { hdr = line; gsub(/-/, "=", hdr); print hdr } else print line
      }
    }'
}

# Narrow layout: one table, two columns (Field | Value), one block per
# domain, so it fits an 80-column terminal.
render_narrow() {  # values wrap so the whole table fits in 80 columns
  awk -F'\t' -v WIDTH=80 '
    function dash(n, ch,   s) { s=""; while (n-- > 0) s = s ch; return s }
    function sep(ch) { return "+" dash(w1+2, ch) "+" dash(w2+2, ch) "+" }
    NR == 1 { nf = NF; for (i=1;i<=NF;i++) { name[i]=$i; if (length($i) > w1) w1 = length($i) }; MAXW = WIDTH - 7 - w1; next }
    {
      nd++
      for (i=1;i<=nf;i++) {
        n = split($i, parts, ";"); if (n == 0) { n = 1; parts[1] = "" }
        c = 0
        for (j=1;j<=n;j++) {
          v = parts[j]; gsub(/[[:space:]]+$/, "", v)
          # wrap long values at a space so the table stays within MAXW;
          # continuation lines line up after a "Label:  " prefix, plus 2
          ind = 2
          if (match(v, /^([A-Za-z]+: +| +)/) && RLENGTH < 20) ind = RLENGTH
          pad = sprintf("%*s", ind, "")
          while (length(v) > MAXW) {
            cut = MAXW; while (cut > ind + 10 && substr(v, cut, 1) != " ") cut--
            if (cut <= ind + 10) cut = MAXW
            val[nd,i,++c] = substr(v, 1, cut); sub(/ +$/, "", val[nd,i,c])
            v = substr(v, cut + 1); sub(/^ +/, "", v); v = pad "  " v
          }
          val[nd,i,++c] = v
        }
        cnt[nd,i] = c
        for (j=1;j<=c;j++) if (length(val[nd,i,j]) > w2) w2 = length(val[nd,i,j])
      }
    }
    END {
      for (d=1; d<=nd; d++) {
        if (d == 1) print sep("-")
        for (i=1;i<=nf;i++) {
          for (j=1;j<=cnt[d,i];j++)
            printf "| %-*s | %-*s |\n", w1, (j == 1 ? name[i] : ""), w2, val[d,i,j]
          # "=" under the domain name and between domains, "-" between fields
          print sep((i == 1 || (i == nf && d < nd)) ? "=" : "-")
        }
      }
    }'
}

WIDE=$(printf '%s' "$ROWS" | render_table)
NARROW=$(printf '%s' "$ROWS" | render_narrow)
WIDE_COLS=$(head -1 <<<"$WIDE" | awk '{print length($0)}')

pick_layout() {  # pick_layout MAX_COLUMNS -> wide or narrow table
  case $LAYOUT in
    wide)   echo "$WIDE" ;;
    narrow) echo "$NARROW" ;;
    *)      if (( WIDE_COLS <= $1 )); then echo "$WIDE"; else echo "$NARROW"; fi ;;
  esac
}

TERM_COLS=$( { [[ -t 1 ]] && tput cols 2>/dev/null; } || echo "${COLUMNS:-120}")
HEADER="Domain report - $(date '+%Y-%m-%d %H:%M %Z') - host $(hostname)
Resolver: ${RESOLVER:-system default}
"
REPORT="$HEADER
$(pick_layout "$TERM_COLS")"

printf '%s\n' "$REPORT"
