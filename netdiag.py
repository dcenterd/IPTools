#!/usr/bin/env python3
"""netdiag - network diagnostic toolkit: traceroute, ping, path MTU and port scan.

Probe types (none need root; Linux):
  icmp  system `ping` with a limited TTL
  udp   UDP datagrams, ICMP replies read through IP_RECVERR

Extras:
  --asn      ASN / org / country per hop (Team Cymru whois)
  --mtu      path MTU discovery (DF pings, binary search)
  --compare  compare ICMP/UDP paths to one host, or several hosts side by side
  --live     keep probing every hop and show live stats + sparklines
  --ping     ICMP ping with stats, instead of tracing; with --port N a TCP port ping
  --ping-port N  TCP port ping (shorthand for --ping --port N)
  --port N   nc-style check of one TCP and/or UDP port (-T / -U pick one), instead of tracing
  --scan     TCP/UDP port scan of one or more hosts or subnets, instead of tracing;
             ports by number, range, service name or group (web, mail, db, remote, file, all)
  --banner   with --scan: identify open TCP ports (greeting, HTTP server, TLS version)
  --json     with --scan: print the results as JSON
  -l PORT    listen on a TCP port like `nc -l` (no host needed; stdin <-> connection)
  --open-only  with --scan: list only confirmed-open ports (hide UDP open|filtered)

Usage: netdiag.py <host> [host ...] [-P icmp|udp | -U]  |  --port N [-T] [-U]
                     [--asn] [--mtu] [--compare [--protos icmp,udp]] [--live]
                     [--ping [-c N] [--port N] | --ping-port N] [--scan [PORTS] [--scan-proto tcp,udp] [--open-only | --show-closed]
                      [--banner] [--json] [--threads N]]
       netdiag.py -l PORT [--bind ADDR]
"""
import sys

if sys.version_info < (3, 8):
    sys.exit(f"error: Python 3.8+ required (found {sys.version.split()[0]}); "
             "install a newer python3 (e.g. `apt install python3`, `dnf install python3`, `apk add python3`)")

import argparse
import atexit
import errno
import ipaddress
import json
import math
import os
import re
import select
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import termios
import time
import tty
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed

RESET, BOLD, DIM = "\033[0m", "\033[1m", "\033[2m"
RED, GREEN, YELLOW = "\033[31m", "\033[32m", "\033[33m"
BLUE, MAGENTA, CYAN = "\033[34m", "\033[35m", "\033[36m"

IP_RECVERR = 11
SO_EE_ORIGIN_ICMP = 2
UDP_BASE_PORT = 33434
SCAN_THREADS = 100       # concurrent port probes (default)
SCAN_RETRIES = 3         # extra passes over TCP ports that stayed silent
SCAN_MAX_HOSTS = 1024    # largest subnet --scan accepts
SCAN_MAX_JOBS = 300_000  # most probes in one scan

FROM_RE = re.compile(r"[Ff]rom\s+(\d+\.\d+\.\d+\.\d+)")
MTU_RE = re.compile(r"mtu\s*=\s*(\d+)")


# --------------------------------------------------------------------------- probes

def probe(target, ttl, timeout):
    """ICMP echo via system ping. Returns (ip or None, rtt_ms or None, reached)."""
    start = time.monotonic()
    try:
        out = subprocess.run(
            ["ping", "-n", "-c", "1", "-t", str(ttl), "-W", str(timeout), target],
            capture_output=True, text=True, timeout=timeout + 2,
        ).stdout
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None, None, False
    rtt = (time.monotonic() - start) * 1000
    m = FROM_RE.search(out)
    if not m:
        return None, None, False
    reached = "bytes from" in out and "exceeded" not in out
    return m.group(1), rtt, reached


def read_icmp_error(sock):
    """Pop one ICMP error off the socket error queue -> (ip, type, code) or None."""
    try:
        _, anc, _, _ = sock.recvmsg(512, 512, socket.MSG_ERRQUEUE)
    except OSError:
        return None
    for level, ctype, data in anc:
        if level == socket.SOL_IP and ctype == IP_RECVERR and len(data) >= 24:
            _, origin, icmp_type, icmp_code = struct.unpack_from("=IBBB", data, 0)
            if origin == SO_EE_ORIGIN_ICMP:
                return socket.inet_ntoa(data[20:24]), icmp_type, icmp_code
    return None


def probe_udp(target, ttl, timeout, port):
    """UDP probe. Returns (ip or None, rtt_ms or None, reached)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
        sock.setsockopt(socket.SOL_IP, IP_RECVERR, 1)
        start = time.monotonic()
        sock.sendto(b"netdiag", (target, port))
        poller = select.poll()
        poller.register(sock, select.POLLERR | select.POLLIN)
        if not poller.poll(timeout * 1000):
            return None, None, False
        rtt = (time.monotonic() - start) * 1000
        err = read_icmp_error(sock)
        if not err:
            return None, None, False
        ip, icmp_type, icmp_code = err
        # type 3 / code 3 = port unreachable: the destination answered
        return ip, rtt, icmp_type == 3 and icmp_code == 3
    except OSError:
        return None, None, False
    finally:
        sock.close()


def make_sender(proto, target, args):
    """Return send(ttl, i) -> (ip, rtt, reached) for the chosen protocol."""
    if proto == "udp":
        return lambda ttl, i: probe_udp(target, ttl, args.timeout,
                                        UDP_BASE_PORT + (ttl - 1) * args.probes + i)
    return lambda ttl, i: probe(target, ttl, args.timeout)


# --------------------------------------------------------------------------- helpers

def rtt_color(ms):
    return GREEN if ms < 50 else YELLOW if ms < 150 else RED


def reverse(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


_asn_cache = {}
_asn_ok = True


def asn_lookup(ip):
    """'AS15169 GOOGLE, US' via Team Cymru whois, 'private' for non-global space."""
    global _asn_ok
    if ip in _asn_cache:
        return _asn_cache[ip]
    try:
        if not ipaddress.ip_address(ip).is_global:
            return "private"
    except ValueError:
        return ""
    if not _asn_ok:
        return ""
    text = ""
    try:
        with socket.create_connection(("whois.cymru.com", 43), timeout=3) as s:
            s.sendall(f" -v {ip}\r\n".encode())
            data = b""
            while chunk := s.recv(4096):
                data += chunk
        for line in data.decode(errors="replace").splitlines():
            parts = [p.strip() for p in line.split("|")]
            if len(parts) >= 7 and parts[0].isdigit():
                text = f"AS{parts[0]} {parts[6]}"
    except OSError:
        _asn_ok = False
    _asn_cache[ip] = text
    return text


def hop_info(ip, args):
    """Colored 'hostname  [ASN org, CC]' text for a hop."""
    if not ip:
        return ""
    host = "" if args.no_dns else reverse(ip)
    out = f"{CYAN}{host}{RESET}" if host else ""
    if args.asn:
        asn = asn_lookup(ip)
        if asn:
            out += f"  {DIM}[{RESET}{BLUE}{asn}{RESET}{DIM}]{RESET}"
    return out


def disable_colors():
    global RESET, BOLD, DIM, RED, GREEN, YELLOW, BLUE, MAGENTA, CYAN
    RESET = BOLD = DIM = RED = GREEN = YELLOW = BLUE = MAGENTA = CYAN = ""
    STATE_COLOR.update(dict.fromkeys(STATE_COLOR, ""))


show_bars = True    # off when stdout is not a terminal


def bar(done, total, width, label):
    if not show_bars:
        return ""
    frac = min(1.0, done / total) if total else 0
    filled = int(width * frac)
    color = RED if frac < 0.34 else YELLOW if frac < 0.67 else GREEN
    return (f"{BOLD}{label}{RESET} [{color}{'█' * filled}{DIM}{'░' * (width - filled)}{RESET}] "
            f"{color}{frac * 100:5.1f}%{RESET} {DIM}{done}/{total}{RESET}")


def bar_width():
    return max(10, min(40, shutil.get_terminal_size().columns - 40))


# --------------------------------------------------------------------------- tracing

def trace_path(target, proto, args, on_hop=None):
    """Trace one path. Returns (hops, reached_hop). Each hop is a dict with
    ttl, results [(ip, rtt, reached)...], ip (majority vote) and avg rtt."""
    send = make_sender(proto, target, args)
    hops, reached_hop = [], None
    with ThreadPoolExecutor(max_workers=args.probes) as pool:
        for ttl in range(1, args.max_hops + 1):
            results = list(pool.map(lambda i: send(ttl, i), range(args.probes)))
            ips = [r[0] for r in results if r[0]]
            rtts = [r[1] for r in results if r[1] is not None]
            hop = {
                "ttl": ttl, "results": results,
                "ip": max(set(ips), key=ips.count) if ips else None,
                "avg": sum(rtts) / len(rtts) if rtts else None,
            }
            hops.append(hop)
            if on_hop:
                on_hop(hop)
            if any(r[2] for r in results):
                reached_hop = ttl
                break
    return hops, reached_hop


def proto_label(proto, args):
    return proto.upper()


def run_single(args, host, target):
    """Normal trace: hop lines scroll, colored progress bar stays on the bottom line."""
    w = bar_width()
    print(f"{BOLD}{CYAN}Tracing{RESET} {host} ({MAGENTA}{target}{RESET}) "
          f"via {YELLOW}{proto_label(args.proto, args)}{RESET}, max {args.max_hops} hops\n")
    print(f"{DIM}{'HOP':>3}  {'IP':<16} {'RTTs (ms)':<30} HOST{' / ASN' if args.asn else ''}{RESET}")

    def on_hop(hop):
        rtts = "  ".join(
            f"{rtt_color(r[1])}{r[1]:6.1f}{RESET}" if r[0] else f"{RED}     *{RESET}"
            for r in hop["results"])
        ip = hop["ip"]
        ip_txt = f"{MAGENTA}{ip:<16}{RESET}" if ip else f"{RED}{'*':<16}{RESET}"
        line = f"{BOLD}{hop['ttl']:>3}{RESET}  {ip_txt} {rtts}   {hop_info(ip, args)}"
        # erase bar, print hop line (scrolls up), redraw bar underneath
        sys.stdout.write("\r\033[K" + line + "\n" + bar(hop["ttl"], args.max_hops, w, "Tracing"))
        sys.stdout.flush()

    sys.stdout.write(bar(0, args.max_hops, w, "Tracing"))
    hops, reached = trace_path(target, args.proto, args, on_hop)
    sys.stdout.write("\r\033[K" + bar(args.max_hops if reached else len(hops), args.max_hops,
                                      w, "Done   " if reached else "Gave up") + "\n")
    if reached:
        print(f"\n{GREEN}{BOLD}Reached {target} in {reached} hops.{RESET}")
    else:
        print(f"\n{RED}Did not reach {target} within {args.max_hops} hops.{RESET}")
    return hops, reached


# --------------------------------------------------------------------------- compare

def run_compare(args, targets):
    """Trace several (label, target, proto) jobs in parallel; print them side by side."""
    if len(targets) > 1:
        jobs = [(h, t, args.proto) for h, t in targets]
    else:
        t = targets[0][1]
        protos = [p.strip() for p in args.protos.split(",") if p.strip()]
        bad = [p for p in protos if p not in ("icmp", "udp")]
        if bad:
            sys.exit(f"error: unknown protocol(s) in --protos: {', '.join(bad)}")
        jobs = [(proto_label(p, args), t, p) for p in protos]

    w = bar_width()
    total = args.max_hops * len(jobs)
    done = [0]
    lock = threading.Lock()
    kind = "targets" if len(targets) > 1 else "protocols"
    print(f"{BOLD}{CYAN}Comparing{RESET} {len(jobs)} {kind}: "
          f"{', '.join(MAGENTA + j[0] + RESET for j in jobs)}\n")

    def draw(label="Comparing"):
        sys.stdout.write("\r\033[K" + bar(done[0], total, w, label))
        sys.stdout.flush()

    def run_job(job):
        def on_hop(_hop):
            with lock:
                done[0] += 1
                draw()
        hops, reached = trace_path(job[1], job[2], args, on_hop)
        with lock:  # unused hops (path shorter than max) count as complete
            done[0] += args.max_hops - len(hops)
            draw()
        return hops, reached

    draw()
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        results = list(pool.map(run_job, jobs))
    done[0] = total
    draw("Done     ")
    print("\n")

    cw = 24
    print(f"{DIM}{'HOP':>3}   " + "".join(f"{j[0][:cw - 2]:<{cw}}" for j in jobs) + RESET)
    first_diff, compared, unknown = None, 0, 0   # compared = hops where every job got an answer
    for i in range(max(len(r[0]) for r in results)):
        cells, ips, answered = [], set(), 0
        for hops, _reached in results:
            if i < len(hops):
                ip, avg = hops[i]["ip"], hops[i]["avg"]
                if ip:
                    ips.add(ip)
                    answered += 1
                    cells.append(f"{MAGENTA}{ip:<15}{RESET}{rtt_color(avg)}{avg:7.1f}{RESET} ")
                else:
                    cells.append(f"{RED}{'*':<15}{'':7}{RESET} ")
            else:
                cells.append(f"{DIM}{'-':<15}{'':7}{RESET} ")
        if answered == len(results):
            compared += 1
        else:
            unknown += 1
        differs = len(ips) > 1
        if differs and first_diff is None:
            first_diff = i + 1
        mark = f"{YELLOW}≠{RESET}" if differs else " "
        print(f"{BOLD}{i + 1:>3}{RESET} {mark} " + "".join(c + " " for c in cells))

    print()
    for (label, _t, _p), (hops, reached) in zip(jobs, results):
        if reached:
            avg = hops[-1]["avg"]
            avg_txt = f"{avg:.1f} ms" if avg is not None else "-"
            print(f"  {BOLD}{label:<14}{RESET} {GREEN}reached in {reached} hops{RESET}, final hop {avg_txt}")
        else:
            print(f"  {BOLD}{label:<14}{RESET} {RED}not reached within {args.max_hops} hops{RESET}")
    if len(targets) == 1:
        if first_diff:
            print(f"\n{YELLOW}Paths first diverge at hop {first_diff}.{RESET}")
        elif not compared:
            print(f"\n{YELLOW}Not enough data to compare the paths: no hop answered every protocol.{RESET}")
        elif unknown:
            print(f"\n{YELLOW}No difference at the {compared} hop(s) where every protocol got an answer; "
                  f"{unknown} hop(s) could not be compared.{RESET}")
        else:
            print(f"\n{GREEN}All protocols took the same path.{RESET}")


# --------------------------------------------------------------------------- MTU

def discover_mtu(args, target, hop_ips):
    """Path MTU via DF pings and binary search over ICMP payload size."""
    hdr = 28  # 20 IP + 8 ICMP
    w = bar_width()
    bottleneck = None

    def try_size(payload, tries=3):
        """-> (ok, mtu hint, reporting router). Silence may just be loss, so only that is retried."""
        for _ in range(tries):
            ok, hint, frm, too_big = ping_size(payload)
            if ok or too_big:
                break
        return ok, hint, frm

    def ping_size(payload):
        try:
            p = subprocess.run(
                ["ping", "-n", "-c", "1", "-M", "do", "-s", str(payload), "-W", str(args.timeout), target],
                capture_output=True, text=True, timeout=args.timeout + 3)
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False, None, None, False
        out = p.stdout + p.stderr
        m, f = MTU_RE.search(out), FROM_RE.search(out)
        too_big = bool(m) or "too long" in out.lower() or "frag needed" in out.lower()
        return p.returncode == 0, int(m.group(1)) if m else None, f.group(1) if f else None, too_big

    print(f"\n{BOLD}{CYAN}Path MTU discovery{RESET} to {MAGENTA}{target}{RESET}")
    if not try_size(16)[0]:
        print(f"{RED}No reply to small DF pings; cannot determine MTU (ICMP blocked?).{RESET}")
        return None
    lo, hi = 16, 8972 + 1  # lo = known good payload, hi = known/assumed bad
    span0 = math.log2(hi - lo)
    sys.stdout.write(bar(0, 100, w, "MTU    "))
    candidates = [1472, 8972]  # Ethernet, then jumbo
    while hi - lo > 1:
        if candidates and lo < candidates[0] < hi:
            mid = candidates.pop(0)
        else:
            candidates = [c for c in candidates if lo < c < hi]
            mid = (lo + hi) // 2
        ok, hint, frm = try_size(mid)
        if ok:
            lo = mid
        else:
            hi = mid
            if hint and frm:  # a router told us its MTU: remember who, jump straight to it
                bottleneck = frm
                if lo < hint - hdr < hi:
                    candidates.insert(0, hint - hdr)
        sys.stdout.write("\r\033[K" + f"  {mid + hdr:>5} B  " +
                         (f"{GREEN}ok{RESET}" if ok else f"{RED}too big / no reply{RESET}") + "\n" +
                         bar(round(100 * (1 - math.log2(max(hi - lo, 1)) / span0)), 100, w, "MTU    "))
        sys.stdout.flush()
    sys.stdout.write("\r\033[K")
    mtu = lo + hdr
    note = " (jumbo frames)" if mtu > 1500 else ""
    print(f"{GREEN}{BOLD}Path MTU: {mtu} bytes{RESET}{note}  {DIM}(max payload {lo}){RESET}")
    if bottleneck and mtu < 1500:
        where = f"hop {hop_ips.index(bottleneck) + 1} " if bottleneck in hop_ips else ""
        print(f"{YELLOW}Limited by {where}{bottleneck}{RESET}")
    return mtu


# --------------------------------------------------------------------------- live

SPARKS = "▁▂▃▄▅▆▇█"


def sparkline(values, width):
    vals = list(values)[-width:]
    nums = [v for v in vals if v is not None]
    if not nums:
        return " " * width
    lo, hi = min(nums), max(nums)
    out = []
    for v in vals:
        if v is None:
            out.append(f"{RED}×{RESET}")
        else:
            i = 0 if hi == lo else int((v - lo) / (hi - lo) * (len(SPARKS) - 1))
            out.append(f"{rtt_color(v)}{SPARKS[i]}{RESET}")
    return " " * (width - len(vals)) + "".join(out)


def run_live(args, target, hop_ips, send):
    """Repeatedly probe every hop of the discovered path and draw stats."""
    n = len(hop_ips)
    cols = shutil.get_terminal_size().columns
    width = max(20, min(cols - 12, 100))
    spark_w = max(8, min(24, cols - 75))
    hist = [deque(maxlen=width) for _ in range(n)]
    sent, recv = [0] * n, [0] * n
    total, best, worst, last = [0.0] * n, [None] * n, [None] * n, [None] * n
    names = [hop_info(ip, args) for ip in hop_ips]
    pool = ThreadPoolExecutor(max_workers=n)
    t0 = time.monotonic()

    def render(rnd):
        out = [f"{BOLD}{CYAN}LIVE trace{RESET} to {MAGENTA}{target}{RESET} via "
               f"{YELLOW}{proto_label(args.proto, args)}{RESET}  {DIM}round {rnd}  "
               f"elapsed {time.monotonic() - t0:5.0f}s  q to quit{RESET}", "",
               f"{DIM}{'HOP':>3}  {'IP':<16} {'LOSS':>6} {'LAST':>7} {'AVG':>7} "
               f"{'BEST':>7} {'WRST':>7}  {'HISTORY':<{spark_w}}  HOST{RESET}"]
        num = lambda v: f"{rtt_color(v)}{v:7.1f}{RESET}" if v is not None else f"{DIM}{'-':>7}{RESET}"
        for i in range(n):
            ip = hop_ips[i]
            loss = 100 * (sent[i] - recv[i]) / sent[i] if sent[i] else 0
            lc = GREEN if loss == 0 else YELLOW if loss < 20 else RED
            avg = total[i] / recv[i] if recv[i] else None
            ip_txt = f"{MAGENTA}{ip:<16}{RESET}" if ip else f"{RED}{'*':<16}{RESET}"
            out.append(f" {i + 1:>2}  {ip_txt} {lc}{loss:5.1f}%{RESET} {num(last[i])} "
                       f"{num(avg)} {num(best[i])} {num(worst[i])}  "
                       f"{sparkline(hist[i], spark_w)}  {names[i]}")
        sys.stdout.write("\033[H" + "".join(l + "\033[K\n" for l in out[:-1]) + out[-1] + "\033[K\033[J")
        sys.stdout.flush()

    sys.stdout.paused = True  # the live screen is not saved, only the final summary
    sys.stdout.write("\033[?1049h\033[?25l")  # alt screen, hide cursor
    rnd = 0
    # cbreak: read single keys without Enter (Ctrl+C still works); skipped if stdin isn't a tty
    fd, old_tty = None, None
    if sys.stdin.isatty():
        try:
            fd = sys.stdin.fileno()
            old_tty = termios.tcgetattr(fd)
            tty.setcbreak(fd)
        except termios.error:
            fd = old_tty = None

    def check_quit():
        if fd is not None and select.select([fd], [], [], 0)[0]:
            if os.read(fd, 64).lower().find(b"q") >= 0:
                raise KeyboardInterrupt

    try:
        while not args.count or rnd < args.count:
            rnd += 1
            futs = {pool.submit(send, i + 1, 0): i for i in range(n)}
            for f in as_completed(futs):
                i = futs[f]
                _, rtt, _ = f.result()
                sent[i] += 1
                hist[i].append(rtt)
                last[i] = rtt
                if rtt is not None:
                    recv[i] += 1
                    total[i] += rtt
                    best[i] = rtt if best[i] is None else min(best[i], rtt)
                    worst[i] = rtt if worst[i] is None else max(worst[i], rtt)
                render(rnd)
                check_quit()
            deadline = time.monotonic() + args.interval
            while time.monotonic() < deadline and (not args.count or rnd < args.count):
                time.sleep(0.05)
                check_quit()
    except KeyboardInterrupt:
        pass
    finally:
        if old_tty is not None:
            termios.tcsetattr(fd, termios.TCSADRAIN, old_tty)
        pool.shutdown(wait=False, cancel_futures=True)
        sys.stdout.write("\033[?25h\033[?1049l")
        sys.stdout.paused = False
        sys.stdout.flush()
    # leave a final snapshot on the normal screen
    fmt = lambda v: f"{v:.1f}" if v is not None else "-"
    print(f"{BOLD}{CYAN}LIVE trace summary{RESET} for {target} ({rnd} rounds)")
    for i in range(n):
        loss = 100 * (sent[i] - recv[i]) / sent[i] if sent[i] else 0
        avg = fmt(total[i] / recv[i]) if recv[i] else "-"
        print(f"{i + 1:>3}  {hop_ips[i] or '*':<16} loss {loss:5.1f}%  avg {avg} ms  "
              f"best {fmt(best[i])} ms  worst {fmt(worst[i])} ms")


# --------------------------------------------------------------------------- ping

TIME_RE = re.compile(r"time[=<]([\d.]+)\s*ms")


def ping_icmp(target, timeout):
    """One real ICMP echo. Returns rtt_ms (from ping's own timing) or None."""
    try:
        p = subprocess.run(["ping", "-n", "-c", "1", "-W", str(timeout), target],
                           capture_output=True, text=True, timeout=timeout + 2)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None
    m = TIME_RE.search(p.stdout)
    return float(m.group(1)) if p.returncode == 0 and m else None


def run_ping(args, target):
    """ICMP ping, or with --port a TCP port ping (connect RTT); live lines + bottom bar."""
    tcp = args.port is not None
    if tcp and args.proto == "udp":
        sys.exit("error: a port ping is TCP only (UDP has no handshake to time); drop -U")
    kind = f"TCP:{args.port}" if tcp else "ICMP"
    count = args.count or args.ping_count   # --count works here too, not only in --live
    w = bar_width()
    print(f"{BOLD}{CYAN}Ping{RESET} {MAGENTA}{target}{RESET} via {YELLOW}{kind}{RESET}, "
          f"{count} probes\n")
    rtts, sent, refused, unreachable = [], 0, 0, 0
    sys.stdout.write(bar(0, count, w, "Pinging"))
    try:
        for seq in range(1, count + 1):
            t0 = time.monotonic()
            state = "open"
            if tcp:
                state, rtt = scan_tcp(target, args.port, args.timeout)
                if state == "filtered":
                    rtt = None
            else:
                rtt = ping_icmp(target, args.timeout)
            sent += 1
            rtts.append(rtt)
            unreachable += state == "unreachable"
            if rtt is None:
                res = f"{RED}{'unreachable (no route?)' if state == 'unreachable' else 'timeout'}{RESET}"
            elif state == "closed":     # RST: the host answered, the port is closed
                refused += 1
                res = (f"{YELLOW}port closed (RST){RESET} from {MAGENTA}{target}:{args.port}{RESET}  "
                       f"time {rtt_color(rtt)}{rtt:7.1f} ms{RESET}")
            else:
                at = f"{target}:{args.port}" if tcp else target
                res = f"{GREEN}reply{RESET} from {MAGENTA}{at}{RESET}  time {rtt_color(rtt)}{rtt:7.1f} ms{RESET}"
            sys.stdout.write("\r\033[K" + f"{DIM}seq {seq:>3}{RESET}  {res}\n"
                             + bar(seq, count, w, "Pinging"))
            sys.stdout.flush()
            if seq < count:
                time.sleep(max(0, args.interval - (time.monotonic() - t0)))
    except KeyboardInterrupt:
        pass
    sys.stdout.write("\r\033[K")
    ok = [r for r in rtts if r is not None]
    loss = 100 * (sent - len(ok)) / sent if sent else 0
    lc = GREEN if loss == 0 else YELLOW if loss < 20 else RED
    print(f"{BOLD}--- {target} ping statistics ---{RESET}")
    print(f"{sent} sent, {len(ok)} received, {lc}{loss:.1f}% loss{RESET}")
    if refused:
        print(f"{YELLOW}{refused} of the replies were RST: the host is up but TCP port {args.port} is closed{RESET}")
    if ok:
        avg = sum(ok) / len(ok)
        jitter = math.sqrt(sum((x - avg) ** 2 for x in ok) / len(ok))
        print(f"min {rtt_color(min(ok))}{min(ok):.1f}{RESET} / avg {rtt_color(avg)}{avg:.1f}{RESET} / "
              f"max {rtt_color(max(ok))}{max(ok):.1f}{RESET} / jitter {jitter:.1f} ms")
        print(sparkline(rtts, min(len(rtts), 60)))
    n_open = len(ok) - refused
    if tcp:     # one clear verdict for the port
        at = f"{target}:{args.port}/tcp"
        if sent and n_open == sent:
            print(f"\n{GREEN}{BOLD}\u2714 Port ping OK:{RESET} {MAGENTA}{at}{RESET} is open ({n_open}/{sent} replies)")
        elif n_open:
            print(f"\n{YELLOW}{BOLD}! Port ping partly OK:{RESET} {MAGENTA}{at}{RESET} is open but only "
                  f"{n_open}/{sent} probes were answered")
        elif refused:
            print(f"\n{YELLOW}{BOLD}! Host is up, port closed:{RESET} {MAGENTA}{at}{RESET} refused the connection")
        elif sent and unreachable == sent:
            print(f"\n{RED}{BOLD}\u2718 Port ping FAILED:{RESET} cannot reach {MAGENTA}{at}{RESET} "
                  f"from this machine (no route?)")
        else:
            print(f"\n{RED}{BOLD}\u2718 Port ping FAILED:{RESET} no answer from {MAGENTA}{at}{RESET} "
                  f"(filtered, host down or wrong port)")
    return 0 if ok and (not tcp or n_open) else 1


# --------------------------------------------------------------------------- port scan

TOP_TCP = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
           1723, 3306, 3389, 5432, 5900, 8080, 8443]
TOP_UDP = [53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 1900, 4500, 5353]
PORT_GROUPS = {     # names accepted by --scan
    "top": {"tcp": TOP_TCP, "udp": TOP_UDP},
    "web": {"tcp": [80, 81, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9443], "udp": [443]},
    "mail": {"tcp": [25, 110, 143, 465, 587, 993, 995, 2525, 4190]},
    "db": {"tcp": [1433, 1521, 3306, 5432, 5984, 6379, 7000, 8086, 9042, 9200, 11211, 27017], "udp": [1434]},
    "remote": {"tcp": [22, 23, 2222, 3389, 5900, 5901, 5985, 5986, 8291, 8728], "udp": [3389]},
    "file": {"tcp": [20, 21, 111, 139, 445, 548, 873, 990, 2049], "udp": [69, 111, 137, 138, 2049]},
    "all": {"tcp": range(1, 65536), "udp": TOP_UDP},    # every UDP port would take far too long
}
# --banner: how to talk to an open port
TLS_PORTS = {443, 465, 636, 853, 990, 993, 995, 5986, 8443, 9443}
HTTP_PORTS = {80, 81, 443, 3000, 5000, 5985, 5986, 8000, 8008, 8080, 8081, 8443, 8888, 9200, 9443}
NO_HTTP_PORTS = set(range(9100, 9108))      # raw printer ports would print the request
UDP_PAYLOADS = {
    53: struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x00\x00\x01\x00\x01",  # DNS query for "."
    123: b"\x1b" + 47 * b"\x00",                                                       # NTP client request
}


def port_name_spec(name):
    """Ports for a group ('web') or service name ('ssh') as {proto: [ports]}, or None if unknown."""
    if name in PORT_GROUPS:
        return PORT_GROUPS[name]
    found = {}
    for proto in ("tcp", "udp"):
        try:
            found[proto] = [socket.getservbyname(name, proto)]
        except OSError:
            pass
    return found or None


def is_port_spec(spec):
    """True if every comma-separated part of spec is a port, a range, a group or a service name."""
    parts = [p.strip().lower() for p in spec.split(",") if p.strip()]
    return all(re.fullmatch(r"\d+(-\d*)?", p) or port_name_spec(p) for p in parts)


def parse_ports(spec, proto):
    ports = set()
    for part in spec.split(","):
        part = part.strip().lower()
        if not part:
            continue
        named = None if part[0].isdigit() else port_name_spec(part)
        if named:
            ports.update(named.get(proto, ()))
            continue
        lo, _, hi = part.partition("-")
        try:
            a, b = int(lo), int(hi or lo)
        except ValueError:
            sys.exit(f"error: bad port spec '{part}' (use ports, ranges, service names or a group: "
                     f"{', '.join(PORT_GROUPS)})")
        if not (1 <= a <= b <= 65535):
            sys.exit(f"error: port out of range: '{part}'")
        ports.update(range(a, b + 1))
    return sorted(ports)


def expand_hosts(hosts):
    """[(label, ip)...] for scan targets; a.b.c.d/nn becomes every host address in the subnet."""
    targets = {}
    for h in hosts:
        if "/" not in h:
            targets.setdefault(resolve(h), h)
            continue
        try:
            net = ipaddress.IPv4Network(h, strict=False)
        except ValueError as e:
            sys.exit(f"error: bad subnet {h}: {e}")
        if net.num_addresses > SCAN_MAX_HOSTS:
            sys.exit(f"error: {h} has {net.num_addresses} addresses; the limit is {SCAN_MAX_HOSTS} per subnet")
        for ip in map(str, list(net.hosts()) or [net.network_address]):
            targets.setdefault(ip, ip)
    return [(label, ip) for ip, label in targets.items()]


def clean_banner(data):
    """One short printable line. The remote host controls this text, so no control bytes may survive."""
    text = data.decode("ascii", errors="ignore")
    mysql = re.match(rb"...\x00\n([^\x00]+)\x00", data, re.S)    # binary greeting: length, 0, protocol 10, version
    if mysql:
        text = "MySQL " + mysql.group(1).decode("ascii", errors="ignore")
    if text.startswith("HTTP/"):
        lines = text.split("\r\n\r\n", 1)[0].splitlines()
        server = next((l.split(":", 1)[1].strip() for l in lines[1:] if l.lower().startswith("server:")), "")
        text = lines[0] + (f" | {server}" if server else "")
    else:
        text = next((l for l in text.splitlines() if l.strip()), "")
    return " ".join("".join(c if " " <= c <= "~" else " " for c in text).split())[:80]


def grab_banner(host, ip, port, timeout):
    """What an open TCP port says about itself: its greeting, or the reply to an HTTP HEAD request."""
    head = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: netdiag\r\n\r\n".encode()
    prefix, data, sock = "", b"", None

    def read():
        """Read up to 4 KB, until the headers end, the peer closes or `timeout` has passed."""
        buf, deadline = b"", time.monotonic() + timeout
        while len(buf) < 4096 and (left := deadline - time.monotonic()) > 0:
            sock.settimeout(left)
            try:
                chunk = sock.recv(4096)
            except OSError:
                break
            buf += chunk
            if not chunk or b"\r\n\r\n" in buf or (buf.endswith(b"\n") and not buf.startswith(b"HTTP/")):
                break
        return buf

    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
        if port in TLS_PORTS:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # identify only, nothing is trusted
            sock = ctx.wrap_socket(sock, server_hostname=host)
            prefix = sock.version() or "TLS"
        if port not in HTTP_PORTS:
            data = read()
        if not data and port not in NO_HTTP_PORTS:
            sock.settimeout(timeout)
            sock.sendall(head)
            data = read()
    except (OSError, ValueError):    # ssl.SSLError is an OSError
        pass
    finally:
        if sock:
            sock.close()
    return " | ".join(x for x in (prefix, clean_banner(data)) if x)


def scan_tcp(target, port, timeout):
    """-> (state, rtt_ms). open = handshake completed, closed = RST, filtered = no answer,
    unreachable = this machine could not even send (e.g. no route)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        start = time.monotonic()
        rc = sock.connect_ex((target, port))
        if rc == errno.ECONNREFUSED:
            return "closed", (time.monotonic() - start) * 1000
        if rc not in (0, errno.EINPROGRESS):    # failed at once (e.g. no route): SO_ERROR would read 0
            return "unreachable", None
        poller = select.poll()
        poller.register(sock, select.POLLOUT | select.POLLERR)
        if not poller.poll(timeout * 1000):
            return "filtered", None
        rtt = (time.monotonic() - start) * 1000
        err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if err == 0:
            # scanning this machine, the kernel can pick the target port as our own source port, and the
            # socket then connects to itself: nothing is listening there
            return ("closed" if sock.getsockname() == sock.getpeername() else "open"), rtt
        return ("closed", rtt) if err == errno.ECONNREFUSED else ("filtered", rtt)
    except OSError:
        return "filtered", None
    finally:
        sock.close()


def scan_udp(target, port, timeout, tries=2):
    """-> (state, rtt_ms). open = got a reply, closed = ICMP port unreachable,
    open|filtered = silence (UDP gives no handshake)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_IP, IP_RECVERR, 1)
        sock.connect((target, port))
        poller = select.poll()
        poller.register(sock, select.POLLIN | select.POLLERR)
        payload = UDP_PAYLOADS.get(port, b"\x00")
        for _ in range(tries):
            start = time.monotonic()
            sock.send(payload)
            events = poller.poll(timeout * 1000)
            if not events:
                continue
            rtt = (time.monotonic() - start) * 1000
            flags = events[0][1]
            if flags & select.POLLERR:
                err = read_icmp_error(sock)
                if err:
                    return ("closed" if err[1] == 3 and err[2] == 3 else "filtered"), rtt
                if sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == errno.ECONNREFUSED:
                    return "closed", rtt
            elif flags & select.POLLIN:
                try:
                    sock.recv(2048)
                    return "open", rtt
                except OSError:
                    return "closed", rtt
        return "open|filtered", None
    except OSError:
        return "filtered", None
    finally:
        sock.close()


STATE_COLOR = {"open": GREEN, "closed": RED, "filtered": YELLOW, "open|filtered": YELLOW,
               "unreachable": RED}


def service_name(port, proto):
    try:
        return socket.getservbyport(port, proto)
    except OSError:
        return ""


def run_scan(args, targets):
    """TCP and/or UDP port scan of one or more (label, ip) targets; progress bar at the bottom."""
    protos = list(dict.fromkeys(p.strip() for p in (args.scan_proto or "tcp,udp").split(",") if p.strip()))
    if not protos or any(p not in ("tcp", "udp") for p in protos):
        sys.exit("error: --scan-proto must be tcp, udp or tcp,udp")
    ports = {proto: parse_ports(args.scan, proto) for proto in protos}
    protos = [p for p in protos if ports[p]]
    if not protos:
        sys.exit(f"error: no {args.scan_proto or 'tcp,udp'} ports in '{args.scan}'")
    n_jobs = sum(len(ports[p]) for p in protos) * len(targets)
    if n_jobs > SCAN_MAX_JOBS:
        sys.exit(f"error: that is {n_jobs} probes; the limit is {SCAN_MAX_JOBS}, use fewer hosts or ports")
    # hosts vary fastest, so the load is spread over a subnet instead of hitting one host at a time
    jobs = [(proto, port, host, ip) for proto in protos for port in ports[proto] for host, ip in targets]
    multi = len(targets) > 1
    say = (lambda *a: None) if args.json else print
    w = bar_width()
    title = f"{len(targets)} hosts" if multi else targets[0][1]
    say(f"{BOLD}{CYAN}Port scan{RESET} {MAGENTA}{title}{RESET}  "
        f"{YELLOW}{'+'.join(p.upper() for p in protos)}{RESET}, {n_jobs} {'probes' if multi else 'ports'}, "
        f"timeout {args.timeout}s"
        + (f"  {GREEN}(open only){RESET}" if args.open_only else
           f"  {DIM}(all states){RESET}" if args.show_closed else "") + "\n")
    say(f"{DIM}{'HOST':<17}" * multi + f"{DIM}{'PORT':>11}  {'STATE':<14} {'RTT':>8}  SERVICE"
        + "         BANNER" * args.banner + RESET)

    def listed(state):
        return state == "open" or args.show_closed or (state == "open|filtered" and not args.open_only)

    def work(proto, port, host, ip):
        state, rtt = (scan_tcp if proto == "tcp" else scan_udp)(ip, port, args.timeout)
        banner = grab_banner(host, ip, port, max(args.timeout, 2)) if (
            args.banner and proto == "tcp" and state == "open") else ""
        return state, rtt, banner

    def progress(text):
        if not args.json:
            sys.stdout.write("\r\033[K" + text)
            sys.stdout.flush()

    def show(job, outcome):
        """Result line for the terminal, or '' when this state is not listed."""
        (proto, port, _host, ip), (state, rtt, banner) = job, outcome
        if not listed(state):
            return ""
        rtt_txt = f"{rtt:6.1f}ms" if rtt is not None else f"{'-':>8}"
        return ((f"{MAGENTA}{ip:<17}{RESET}" if multi else "")
                + f"{port:>7}/{proto:<3}  {STATE_COLOR[state]}{state:<14}{RESET} {rtt_txt}  "
                + f"{CYAN}{service_name(port, proto):<15}{RESET} {banner}".rstrip() + "\n")

    def silent(job):
        return job[0] == "tcp" and found[job][0] == "filtered"

    def scan_pass(todo, threads, label):
        """Probe every job in todo. Silent TCP ports are not printed yet: a later pass may get an answer."""
        progress(bar(0, len(todo), w, label))
        pool = ThreadPoolExecutor(max_workers=min(threads, len(todo)))
        try:
            futs = {pool.submit(work, *job): job for job in todo}
            for done, f in enumerate(as_completed(futs), 1):
                job = futs[f]
                found[job] = f.result()
                progress(("" if silent(job) else show(job, found[job])) + bar(done, len(todo), w, label))
        except KeyboardInterrupt:
            pool.shutdown(wait=False, cancel_futures=True)
            raise
        pool.shutdown()

    # A host (or a firewall on the way) that limits its replies makes ports look filtered when probes come
    # too fast. So silent ports are tried again, with fewer probes at once, until a pass finds nothing new.
    found, interrupted, recovered, limited, t0 = {}, False, 0, False, time.monotonic()
    try:
        scan_pass(jobs, args.threads, "Scanning")
        alive = {job[3] for job in jobs if found[job][0] in ("open", "closed")}
        threads = args.threads
        for _ in range(SCAN_RETRIES):
            todo = [job for job in jobs if silent(job) and (not multi or job[3] in alive)]
            if not todo:
                break
            threads = max(1, threads // 2)
            scan_pass(todo, threads, "Retrying")
            gained = sum(not silent(job) for job in todo)
            recovered += gained
            limited = gained > 0 and gained < len(todo)
            if not gained:
                break
    except KeyboardInterrupt:
        interrupted = True
    progress("".join(show(job, found[job]) for job in jobs if job in found and silent(job)))
    progress(f"{YELLOW}Interrupted.{RESET}\n" if interrupted else bar(n_jobs, n_jobs, w, "Done    ") + "\n")
    results = [(ip, proto, port, *found[(proto, port, host, ip)])
               for proto, port, host, ip in jobs if (proto, port, host, ip) in found]
    elapsed = time.monotonic() - t0
    results.sort(key=lambda r: (int(ipaddress.ip_address(r[0])), r[1], r[2]))
    rc = 130 if interrupted else 0

    by_host = {ip: [] for _, ip in targets}
    for r in results:
        by_host[r[0]].append(r)

    def count(rows, proto):
        counts = {}
        for r in rows:
            if r[1] == proto:
                counts[r[3]] = counts.get(r[3], 0) + 1
        return dict(sorted(counts.items()))

    if args.json:
        print(json.dumps({
            "protocols": protos, "timeout_s": args.timeout, "elapsed_s": round(elapsed, 2),
            "interrupted": interrupted, "answered_on_retry": recovered,
            "hosts": [{
                "host": host, "ip": ip, "counts": {p: count(by_host[ip], p) for p in protos},
                "ports": [{"port": port, "proto": proto, "state": state,
                           "rtt_ms": None if rtt is None else round(rtt, 2),
                           "service": service_name(port, proto) or None, "banner": banner or None}
                          for _, proto, port, state, rtt, banner in by_host[ip] if listed(state)],
            } for host, ip in targets]}, indent=2))
        return rc

    print(f"\n{BOLD}Summary{RESET}  {DIM}{len(results)} probe{'s' * (len(results) != 1)} in {elapsed:.1f}s{RESET}")
    for proto in protos:
        parts = ", ".join(f"{STATE_COLOR[k]}{v} {k}{RESET}" for k, v in count(results, proto).items())
        print(f"  {BOLD}{proto.upper():<4}{RESET} {parts or 'no results'}")
    if multi:
        up = sum(any(r[3] in ("open", "closed") for r in rows) for rows in by_host.values())
        print(f"  {up} of {len(targets)} hosts answered")
    for host, ip in targets:
        opened = ", ".join(f"{r[2]}/{r[1]}" for r in by_host[ip] if r[3] == "open")
        if opened:
            name = f"  {DIM}({host}){RESET}" if multi and host != ip else ""
            print("  " + (f"{MAGENTA}{ip:<16}{RESET} " if multi else "") + f"{GREEN}open:{RESET} {opened}{name}")
    if recovered:
        print(f"  {DIM}{recovered} port(s) answered only when retried: probes are being dropped or limited{RESET}")
    if limited:
        print(f"  {YELLOW}Some open ports may still be missing; scan again with --threads {max(1, args.threads // 4)}{RESET}")
    if not args.open_only and any(r[3] == "open|filtered" for r in results):
        print(f"  {DIM}open|filtered = no reply (UDP services often stay silent, or a firewall drops it){RESET}")
    return rc


def run_check(args, target, protos):
    """nc -zv style check of one port. Exit status 0 if any protocol is open."""
    print(f"{BOLD}{CYAN}Port check{RESET} {MAGENTA}{target}{RESET}:{YELLOW}{args.port}{RESET}  "
          f"timeout {args.timeout}s\n")
    print(f"{DIM}{'PORT':>9}  {'STATE':<14} {'RTT':>8}  SERVICE{RESET}")
    ok = False
    for proto in protos:
        state, rtt = (scan_tcp if proto == "tcp" else scan_udp)(target, args.port, args.timeout)
        ok = ok or state == "open"
        rtt_txt = f"{rtt:6.1f}ms" if rtt is not None else f"{'-':>8}"
        print(f"{args.port:>5}/{proto:<3}  {STATE_COLOR[state]}{state:<14}{RESET} {rtt_txt}  "
              f"{CYAN}{service_name(args.port, proto)}{RESET}")
    if "udp" in protos:
        print(f"\n{DIM}UDP has no handshake: open|filtered = no reply (service silent or firewall drop){RESET}")
    return 0 if ok else 1


# --------------------------------------------------------------------------- main

PING_HINTS = {
    "debian": "apt install iputils-ping", "ubuntu": "apt install iputils-ping",
    "fedora": "dnf install iputils", "rhel": "dnf install iputils", "centos": "dnf install iputils",
    "rocky": "dnf install iputils", "almalinux": "dnf install iputils",
    "alpine": "apk add iputils", "arch": "pacman -S iputils",
    "opensuse": "zypper install iputils", "suse": "zypper install iputils",
}


def check_prereqs(needs_ping):
    """Fail early with an install hint when something this run needs is missing."""
    if not sys.platform.startswith("linux"):
        sys.exit(f"error: netdiag needs Linux (found {sys.platform}); it relies on IP_RECVERR sockets")
    if needs_ping and not shutil.which("ping"):
        ids = ""
        try:
            with open("/etc/os-release") as f:
                ids = " ".join(l.split("=", 1)[1].strip().strip('"').lower()
                               for l in f if l.startswith(("ID=", "ID_LIKE=")))
        except OSError:
            pass
        hint = next((h for k, h in PING_HINTS.items() if k in ids.split()), None)
        sys.exit("error: `ping` not found (needed for ICMP traces, --ping, --mtu and --live).\n"
                 + (f"  install it with: {hint}\n" if hint else "  install the iputils package for your distro\n")
                 + "  or use --port / --scan / -U (UDP trace), which don't need it")


def resolve(host):
    try:
        return socket.gethostbyname(host)
    except socket.gaierror as e:
        sys.exit(f"error: cannot resolve {host}: {e}")


ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


class PlainWriter:
    """Write plain text to `f`: no escape codes, and a line redrawn with \\r keeps only its last version."""

    def __init__(self, f):
        self.f, self.line, self.paused = f, "", False

    def write(self, text):
        if not self.paused:
            for ch in ANSI_RE.sub("", text):
                if ch == "\n":
                    self.f.write(self.line + "\n")
                    self.line = ""
                elif ch == "\r":
                    self.line = ""      # a redrawn line (progress bar) replaces the previous one
                else:
                    self.line += ch
        return len(text)

    def flush(self):
        if not self.f.closed:
            self.f.flush()

    def finish(self):
        """Write out a last line that had no newline."""
        if self.line.strip() and not self.f.closed:
            self.f.write(self.line + "\n")
        self.line = ""

    def __getattr__(self, name):
        return getattr(self.f, name)


class Tee:
    """stdout wrapper that also writes a plain-text copy (no colors, no progress bars) to a file."""

    def __init__(self, out, path):
        self.out, self.copy = out, PlainWriter(open(path, "w", encoding="utf-8"))

    @property
    def paused(self):
        return self.copy.paused

    @paused.setter
    def paused(self, value):
        self.copy.paused = value
        if isinstance(self.out, PlainWriter):
            self.out.paused = value

    def write(self, text):
        self.out.write(text)
        return self.copy.write(text)

    def flush(self):
        self.out.flush()
        self.copy.flush()

    def close(self):
        self.copy.finish()
        self.copy.f.close()

    def __getattr__(self, name):
        return getattr(self.out, name)


def run_listen(bind, port):
    """nc -l: accept one TCP connection, then relay stdin -> peer and peer -> stdout."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((bind, port))
        srv.listen(1)
    except OSError as e:
        hint = " (ports below 1024 need root)" if e.errno == errno.EACCES else ""
        sys.exit(f"error: cannot listen on {bind}:{port}: {e.strerror}{hint}")
    err = lambda m: print(m, file=sys.stderr, flush=True)
    err(f"{BOLD}{CYAN}Listening{RESET} on {MAGENTA}{bind}{RESET}:{YELLOW}{port}{RESET}/tcp  {DIM}Ctrl+C to quit{RESET}")
    try:
        conn, peer = srv.accept()
    except KeyboardInterrupt:
        err(f"\n{YELLOW}Interrupted.{RESET}")
        return 130
    finally:
        srv.close()
    err(f"{GREEN}Connection from{RESET} {MAGENTA}{peer[0]}{RESET}:{peer[1]}")
    stdin_fd, stdout = sys.stdin.fileno(), sys.stdout.buffer
    watch, sent, recvd = [conn, stdin_fd], 0, 0
    try:
        while conn in watch:
            ready, _, _ = select.select(watch, [], [])
            if conn in ready:
                data = conn.recv(65536)
                if not data:
                    break
                stdout.write(data)
                stdout.flush()
                recvd += len(data)
            if stdin_fd in ready:
                data = os.read(stdin_fd, 65536)
                if not data:            # stdin closed: stop sending, keep receiving
                    watch.remove(stdin_fd)
                    conn.shutdown(socket.SHUT_WR)
                else:
                    conn.sendall(data)
                    sent += len(data)
    except (KeyboardInterrupt, BrokenPipeError, ConnectionError):
        pass
    finally:
        conn.close()
    err(f"{DIM}Connection closed ({sent} bytes sent, {recvd} bytes received){RESET}")
    return 0


def int_range(lo, hi=None):
    """argparse type: an integer >= lo (and <= hi)."""
    def parse(text):
        n = int(text)
        if n < lo or (hi is not None and n > hi):
            raise argparse.ArgumentTypeError(f"must be {lo}-{hi}" if hi is not None else f"must be at least {lo}")
        return n
    parse.__name__ = "int"      # argparse names the type in "invalid int value"
    return parse


def main():
    ap = argparse.ArgumentParser(description="Network diagnostics: traceroute (ICMP/UDP) with per-hop ASN, ping, path MTU, protocol comparison, live hop stats TCP/UDP port check/scan. Linux, no root.")
    ap.add_argument("hosts", nargs="*", metavar="host")
    ap.add_argument("-m", "--max-hops", type=int_range(1, 255), default=30)
    ap.add_argument("-q", "--probes", type=int_range(1), default=3)
    ap.add_argument("-w", "--timeout", type=int_range(1), default=1, help="per-probe timeout (s)")
    ap.add_argument("-P", "--proto", choices=["icmp", "udp"], default=None,
                    help="trace probe type (default: icmp)")
    ap.add_argument("-U", "--udp", action="store_const", const="udp", dest="proto",
                    help="trace: UDP probes; with --port: check UDP only")
    ap.add_argument("-T", "--tcp", action="store_true",
                    help="with --port: check TCP only (-T -U = both, the default)")
    ap.add_argument("--port", type=int, default=None, metavar="PORT",
                    help="nc-style check of this destination port on TCP and/or UDP, instead of tracing")
    ap.add_argument("-a", "--asn", action="store_true", help="show ASN / org / country per hop")
    ap.add_argument("--mtu", action="store_true", help="discover path MTU after tracing")
    ap.add_argument("--compare", action="store_true",
                    help="compare protocols for one host (several hosts are always compared)")
    ap.add_argument("--protos", default="icmp,udp", help="compare: protocols to run")
    ap.add_argument("--live", action="store_true",
                    help="after tracing, keep probing every hop and draw live stats")
    ap.add_argument("--interval", type=float, default=1.0, help="live mode: seconds between rounds")
    ap.add_argument("--count", type=int_range(0), default=0, help="live mode: stop after N rounds (0 = forever); ping: same as -c")
    ap.add_argument("--ping", action="store_true",
                    help="ping the host instead of tracing: ICMP, or a TCP port ping when combined with --port")
    ap.add_argument("--ping-port", type=int, default=None, metavar="PORT",
                    help="TCP port ping: same as --ping --port PORT")
    ap.add_argument("-c", "--ping-count", type=int_range(1), default=5, help="ping: number of probes (default 5; --count N also works)")
    ap.add_argument("--scan", nargs="?", const="top", metavar="PORTS",
                    help="port scan instead of tracing; takes several hosts and subnets (10.0.0.0/24). PORTS: "
                         "numbers, ranges, service names and groups, e.g. 22,8000-8100,https,db "
                         f"(groups: {', '.join(PORT_GROUPS)}; default top)")
    ap.add_argument("--banner", action="store_true",
                    help="scan: identify open TCP ports by their greeting, HTTP Server header or TLS version "
                         "(on its own it starts a scan of the common ports)")
    ap.add_argument("--json", action="store_true", help="scan: print the results as JSON")
    ap.add_argument("--threads", type=int_range(1, 500), default=SCAN_THREADS, metavar="N",
                    help=f"scan: probes at once (default {SCAN_THREADS}); lower it if a host limits its replies")
    ap.add_argument("--scan-proto", default=None, metavar="PROTO",
                    help="scan: tcp, udp or tcp,udp (default); on its own it starts a scan of the common ports")
    ap.add_argument("--open-only", action="store_true",
                    help="scan: list only confirmed-open ports, hiding UDP open|filtered "
                         "(on its own it starts a scan of the common ports)")
    ap.add_argument("--open", action="store_true", dest="open_only", help=argparse.SUPPRESS)  # old name
    ap.add_argument("--show-closed", action="store_true", help="scan: also list closed/filtered ports")
    ap.add_argument("-o", "--output", metavar="FILE",
                    help="also save the results as plain text (no colors) to FILE; the live view saves its final summary")
    ap.add_argument("-l", "--listen", type=int, metavar="PORT",
                    help="listen on this TCP port like `nc -l`: accept one connection, then relay stdin/stdout (no host needed)")
    ap.add_argument("--bind", default="0.0.0.0", metavar="ADDR", help="listen: address to bind (default 0.0.0.0)")
    ap.add_argument("-n", "--no-dns", action="store_true", help="skip reverse DNS")
    args = ap.parse_args()
    # colors only on a terminal (listen mode prints its messages to stderr), and never with NO_COLOR
    if os.environ.get("NO_COLOR") or not (sys.stderr if args.listen is not None else sys.stdout).isatty():
        disable_colors()
    if args.listen is not None:
        if not 1 <= args.listen <= 65535:
            ap.error("--listen port must be 1-65535")
        return run_listen(args.bind, args.listen)
    if args.scan and not args.hosts and not is_port_spec(args.scan):
        args.hosts, args.scan = [args.scan], "top"     # `--scan HOST`: argparse took the host as PORTS
    if not args.hosts:
        ap.error("the following arguments are required: host")
    if args.ping_port is not None:      # --ping-port N is shorthand for --ping --port N
        if args.port is not None and args.port != args.ping_port:
            ap.error("--ping-port and --port give different ports; use one of them")
        args.ping, args.port = True, args.ping_port
    if args.tcp and args.port is None:
        ap.error("-T only applies to a port check: use --port N (for a port scan use --scan-proto)")
    if args.open_only and args.show_closed:
        ap.error("--open-only and --show-closed contradict each other; use one of them")
    if args.port is not None and not 1 <= args.port <= 65535:
        ap.error("--port must be 1-65535")
    check_protos = (["tcp", "udp"] if args.tcp == (args.proto == "udp")
                    else ["tcp"] if args.tcp else ["udp"])
    if args.proto is None:
        args.proto = "icmp"

    if (args.open_only or args.scan_proto or args.show_closed or args.banner) and not args.scan:
        args.scan = "top"  # scan options on their own imply a scan
    if args.json and (not args.scan or args.ping or args.port is not None):
        ap.error("--json only applies to a port scan: use it with --scan, without --ping or --port")
    port_only = args.port is not None or args.scan
    comparing = args.compare or len(args.hosts) > 1
    if port_only:
        needs_ping = args.ping and args.port is None
    elif args.compare and len(args.hosts) == 1 and not args.ping:
        needs_ping = "icmp" in args.protos
    else:
        needs_ping = args.ping or args.mtu or args.proto != "udp"
    check_prereqs(needs_ping)
    if not sys.stdout.isatty():
        global show_bars
        show_bars = False
        sys.stdout = PlainWriter(sys.stdout)
        atexit.register(sys.stdout.finish)
    if args.output:
        try:
            sys.stdout = Tee(sys.stdout, args.output)
        except OSError as e:
            sys.exit(f"error: cannot write {args.output}: {e}")
        atexit.register(sys.stdout.close)
    if comparing and (args.live or args.mtu):
        sys.exit("error: --live and --mtu cannot be combined with compare mode")

    scan_only = args.scan and not args.ping and args.port is None
    targets = expand_hosts(args.hosts) if scan_only else [(h, resolve(h)) for h in args.hosts]
    try:
        if scan_only:
            return run_scan(args, targets)
        if args.ping or args.scan or args.port is not None:
            if len(targets) > 1:
                sys.exit("error: --ping and --port take a single host")
            rc = 0
            if args.ping:
                rc = run_ping(args, targets[0][1])
            if args.scan:
                if args.ping:
                    print()
                run_scan(args, targets[:1])
            if args.port is not None and not args.ping:   # with --ping, --port is the ping target
                if args.scan:
                    print()
                rc = run_check(args, targets[0][1], check_protos)
            return rc
        if comparing:
            run_compare(args, targets)
            return 0

        host, target = targets[0]
        rc = 0
        if args.live:
            # discover the path silently; the live view is the only output
            sys.stdout.write(f"{DIM}Discovering path to {target} ...{RESET}")
            sys.stdout.flush()
            hops, reached = trace_path(target, args.proto, args)
            sys.stdout.write("\r\033[K")
            if not hops or not any(h["ip"] for h in hops):
                sys.exit(f"error: no hops discovered towards {target}")
        else:
            hops, reached = run_single(args, host, target)
            rc = 0 if reached else 1
        hop_ips = [h["ip"] for h in hops]
        if args.mtu:
            discover_mtu(args, target, hop_ips)
        if args.live and hops:
            time.sleep(1)
            run_live(args, target, hop_ips, make_sender(args.proto, target, args))
        return rc
    except KeyboardInterrupt:
        sys.stdout.write("\r\033[K")
        print(f"{YELLOW}Interrupted.{RESET}")
        return 130


if __name__ == "__main__":
    sys.exit(main())
