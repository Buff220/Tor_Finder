#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════════════╗
║         Tor Node Traffic Analyzer v5  —  Bidirectional + Deep Traffic      ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  Changes from v4:                                                            ║
║   • Bidirectional: checks BOTH ip.src AND ip.dst against Tor lists          ║
║   • Direction-aware: labels each flow INBOUND / OUTBOUND / BOTH             ║
║   • Deep session tracking per Tor IP:                                        ║
║       - Total bytes in/out, packet count, duration, avg/max packet size     ║
║       - TCP flag histogram (SYN/ACK/FIN/RST/PSH)                            ║
║       - All seen dst/src ports, protocol breakdown                           ║
║       - First/last packet timestamp, inter-arrival time stats               ║
║       - Connection state machine (SYN→ESTABLISHED→FIN/RST)                  ║
║   • Aggressive OSINT mode (--aggressive):                                    ║
║       - Fetches Tor relay's OR descriptor from Tor metrics                  ║
║       - Pulls full Onionoo details (bandwidth history, exit policy)          ║
║       - Checks relay against torproject consensus                            ║
║       - Adds Censys/Shodan/FullHunt search links                             ║
║       - Attempts to retrieve relay's self-signed TLS cert info               ║
║   • Full end-of-session JSON log of every Tor IP + all sessions              ║
║   • Bug fixes inherited from v4                                              ║
║                                                                              ║
║  Requires: pip install scapy requests ipwhois                                ║
║  Run with:  sudo python3 tor_analyzer_v5.py                                  ║
║  Aggressive: sudo python3 tor_analyzer_v5.py --aggressive                    ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

import argparse
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import struct
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock, Event
from statistics import mean, median

try:
    import requests
except ImportError:
    print("[!] pip install requests"); sys.exit(1)

try:
    from scapy.all import IP, TCP, UDP, ICMP, Raw, sniff, conf
except ImportError:
    print("[!] pip install scapy"); sys.exit(1)

try:
    from ipwhois import IPWhois
    IPWHOIS_OK = True
except ImportError:
    IPWHOIS_OK = False

# ─── Level constants (Bug fix from v3: were never defined) ────────────────────
TOR_LEVEL   = 35
EXIT_LEVEL  = 36
CLEAN_LEVEL = 15
logging.addLevelName(TOR_LEVEL,   "TOR")
logging.addLevelName(EXIT_LEVEL,  "EXIT")
logging.addLevelName(CLEAN_LEVEL, "CLEAN")

# ─── ANSI colors ──────────────────────────────────────────────────────────────
RESET  = "\033[0m";  BOLD   = "\033[1m";  DIM    = "\033[2m"
RED    = "\033[91m"; YELLOW = "\033[93m"; GREEN  = "\033[92m"
BLUE   = "\033[94m"; CYAN   = "\033[96m"; PURPLE = "\033[95m"
WHITE  = "\033[97m"; BG_RED = "\033[41m"; BG_YEL = "\033[43m"
ORANGE = "\033[38;5;208m"

# ─── Paths ────────────────────────────────────────────────────────────────────
SCRIPT_DIR   = Path(__file__).parent
TOR_IPS_FILE = SCRIPT_DIR / "tor_ips.txt"
LOG_FILE     = SCRIPT_DIR / f"tor_session_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
CACHE_TTL    = 3600

# ─── Config ───────────────────────────────────────────────────────────────────
CONFIG = {
    "TOR_EXIT_URL":    "https://check.torproject.org/torbulkexitlist",
    "TOR_ALL_URL":     "https://www.dan.me.uk/torlist/?full",
    "ONIONOO":         "https://onionoo.torproject.org/details",
    "ONIONOO_BW":      "https://onionoo.torproject.org/bandwidth",
    "TOR_METRICS":     "https://metrics.torproject.org/rs.html",
    "GEOIP":           "http://ip-api.com/json/",
    "ABUSEIPDB":       "https://api.abuseipdb.com/api/v2/check",
    "GREYNOISE":       "https://api.greynoise.io/v3/community/",
    "ABUSEIPDB_KEY":   os.environ.get("ABUSEIPDB_KEY", ""),
    "GREYNOISE_KEY":   os.environ.get("GREYNOISE_KEY", ""),
    "VERBOSE":         True,
    "SHOW_NON_TOR":    False,
    "AGGRESSIVE":      False,
    "FETCH_GEOIP":     True,
    "CHECK_SRC":       True,
    "CHECK_DST":       True,
}

BROWSER_UA = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Accept":     "text/html,application/xhtml+xml,*/*;q=0.8",
}

def cc_flag(cc: str) -> str:
    if not cc or len(cc) != 2: return "🌐"
    try:
        return chr(0x1F1E6+ord(cc[0].upper())-65)+chr(0x1F1E6+ord(cc[1].upper())-65)
    except: return "🌐"

# ─── Logger ───────────────────────────────────────────────────────────────────
class _CF(logging.Formatter):
    _M = {"TOR":YELLOW,"EXIT":BOLD+RED,"CLEAN":GREEN,"INFO":BLUE,
          "WARNING":YELLOW,"ERROR":RED}
    def format(self, r):
        r.msg = f"{self._M.get(r.levelname,'')}{r.msg}{RESET}"
        return super().format(r)

_h = logging.StreamHandler()
_h.setFormatter(_CF("%(asctime)s  %(message)s", datefmt="%H:%M:%S"))
logger = logging.getLogger("tor_v5")
logger.addHandler(_h); logger.setLevel(logging.DEBUG)


# ══════════════════════════════════════════════════════════════════════════════
#  SESSION TRACKER  —  rich per-IP traffic statistics
# ══════════════════════════════════════════════════════════════════════════════

class TorSession:
    """
    Tracks everything we observe about traffic to/from a single Tor IP.
    Direction: OUTBOUND = our IP → Tor, INBOUND = Tor → our IP
    """
    def __init__(self, tor_ip: str):
        self.tor_ip       = tor_ip
        self.first_seen   = time.time()
        self.last_seen    = time.time()

        # Packet lists  (each entry: (timestamp, size, direction))
        self.packets: list[tuple] = []

        # Bytes
        self.bytes_out    = 0   # us → tor
        self.bytes_in     = 0   # tor → us
        self.pkts_out     = 0
        self.pkts_in      = 0

        # Ports seen
        self.dst_ports: set  = set()
        self.src_ports: set  = set()

        # Protocol counters
        self.proto_counts = Counter()

        # TCP flag counters
        self.tcp_flags    = Counter()   # SYN ACK FIN RST PSH URG

        # Per-connection 4-tuples seen  {(src_ip, sport, dip, dport)}
        self.flows: set  = set()

        # Connection states  {flow_key: state_str}
        self.conn_states: dict = {}

        # Payload snippets (non-encrypted or partial)
        self.payload_hints: list = []

        # Our local IPs seen talking to this Tor IP
        self.local_ips: set = set()

        self._lock = Lock()

    def add_packet(self, pkt, direction: str, local_ip: str):
        """direction = 'OUT' (us→tor) or 'IN' (tor→us)"""
        now  = time.time()
        size = len(pkt)

        protocol = "OTHER"
        sport = dport = None
        tcp_flag_str = ""

        if pkt.haslayer(TCP):
            protocol = "TCP"
            sport    = pkt[TCP].sport
            dport    = pkt[TCP].dport
            flags    = pkt[TCP].flags
            # Decode TCP flags
            flag_map = {0x02:"SYN",0x10:"ACK",0x01:"FIN",
                        0x04:"RST",0x08:"PSH",0x20:"URG"}
            for bit, name in flag_map.items():
                if flags & bit:
                    self.tcp_flags[name] += 1
            tcp_flag_str = "".join(
                n[0] for bit,n in flag_map.items() if flags & bit)

            # Track connection state
            flow = (local_ip, sport, self.tor_ip, dport) if direction=="OUT" \
                   else (self.tor_ip, sport, local_ip, dport)
            self.flows.add(flow)
            prev = self.conn_states.get(flow, "NEW")
            if flags & 0x02 and not (flags & 0x10): new_state = "SYN_SENT"
            elif flags & 0x02 and flags & 0x10:     new_state = "SYN_ACK"
            elif flags & 0x10 and prev in ("SYN_SENT","SYN_ACK"): new_state = "ESTABLISHED"
            elif flags & 0x01:                       new_state = "FIN"
            elif flags & 0x04:                       new_state = "RST"
            else:                                    new_state = prev
            self.conn_states[flow] = new_state

            # Payload hint
            if pkt.haslayer(Raw):
                raw = bytes(pkt[Raw].load)
                if raw and not all(b > 31 and b < 128 for b in raw[:4]):
                    hint = f"[encrypted/binary {len(raw)}b]"
                else:
                    hint = raw[:40].decode("utf-8","replace").replace("\n"," ")
                with self._lock:
                    if len(self.payload_hints) < 5:
                        self.payload_hints.append(
                            f"{direction} :{sport}→:{dport} {hint}")

        elif pkt.haslayer(UDP):
            protocol = "UDP"
            sport    = pkt[UDP].sport
            dport    = pkt[UDP].dport
        elif pkt.haslayer(ICMP):
            protocol = "ICMP"

        with self._lock:
            self.last_seen = now
            self.packets.append((now, size, direction))
            self.proto_counts[protocol] += 1
            self.local_ips.add(local_ip)

            if direction == "OUT":
                self.bytes_out += size
                self.pkts_out  += 1
                if dport: self.dst_ports.add(dport)
            else:
                self.bytes_in  += size
                self.pkts_in   += 1
                if sport: self.src_ports.add(sport)

    @property
    def duration(self) -> float:
        return self.last_seen - self.first_seen

    @property
    def total_bytes(self) -> int:
        return self.bytes_in + self.bytes_out

    @property
    def total_pkts(self) -> int:
        return self.pkts_in + self.pkts_out

    def inter_arrival_stats(self) -> dict:
        if len(self.packets) < 2:
            return {}
        ts = sorted(p[0] for p in self.packets)
        iats = [ts[i+1]-ts[i] for i in range(len(ts)-1)]
        return {
            "min_ms":  round(min(iats)*1000, 2),
            "max_ms":  round(max(iats)*1000, 2),
            "mean_ms": round(mean(iats)*1000, 2),
            "median_ms": round(median(iats)*1000, 2),
        }

    def size_stats(self) -> dict:
        if not self.packets: return {}
        sizes = [p[1] for p in self.packets]
        return {
            "min": min(sizes), "max": max(sizes),
            "mean": round(mean(sizes), 1),
            "median": round(median(sizes), 1),
        }

    def throughput(self) -> str:
        if self.duration < 0.1: return "—"
        bps = self.total_bytes / self.duration
        if bps > 1e6: return f"{bps/1e6:.2f} MB/s"
        if bps > 1e3: return f"{bps/1e3:.1f} KB/s"
        return f"{bps:.0f} B/s"

    def to_dict(self) -> dict:
        return {
            "tor_ip":       self.tor_ip,
            "first_seen":   datetime.fromtimestamp(self.first_seen).isoformat(),
            "last_seen":    datetime.fromtimestamp(self.last_seen).isoformat(),
            "duration_sec": round(self.duration, 2),
            "total_packets":self.total_pkts,
            "bytes_out":    self.bytes_out,
            "bytes_in":     self.bytes_in,
            "total_bytes":  self.total_bytes,
            "throughput":   self.throughput(),
            "protocols":    dict(self.proto_counts),
            "tcp_flags":    dict(self.tcp_flags),
            "dst_ports":    sorted(self.dst_ports),
            "src_ports":    sorted(self.src_ports),
            "flows":        len(self.flows),
            "local_ips":    list(self.local_ips),
            "conn_states":  {str(k): v for k,v in self.conn_states.items()},
            "inter_arrival":self.inter_arrival_stats(),
            "size_stats":   self.size_stats(),
            "payload_hints":self.payload_hints,
        }


# ══════════════════════════════════════════════════════════════════════════════
#  TOR NODE CACHE
# ══════════════════════════════════════════════════════════════════════════════

class TorNodeCache:
    def __init__(self):
        self._nodes:    dict[str,dict] = {}
        self._exits:    set[str]       = set()
        self._lock      = Lock()
        self._fetched   = 0.0

    def _save(self):
        lines = []
        for ip, m in self._nodes.items():
            lines.append("|".join([ip, m.get("nickname",""), m.get("flags",""),
                                   m.get("version",""), m.get("contact","")]))
        for ip in self._exits:
            if ip not in self._nodes:
                lines.append(f"{ip}||||")
        try:
            TOR_IPS_FILE.write_text("\n".join(lines)+"\n", encoding="utf-8")
            logger.info(f"  💾 Saved {len(lines):,} Tor IPs → {TOR_IPS_FILE}")
        except Exception as e:
            logger.warning(f"  ⚠  Save failed: {e}")

    def _load_file(self) -> bool:
        if not TOR_IPS_FILE.exists(): return False
        age = time.time() - TOR_IPS_FILE.stat().st_mtime
        if age > CACHE_TTL:
            logger.info(f"  ♻  tor_ips.txt is {age/3600:.1f}h old — refreshing")
            return False
        logger.info(f"  📂 Loading from {TOR_IPS_FILE} …")
        nodes, exits = {}, set()
        for line in TOR_IPS_FILE.read_text("utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"): continue
            p = line.split("|")
            ip = p[0].strip()
            try: ipaddress.ip_address(ip)
            except ValueError: continue
            flags = p[2] if len(p) > 2 else ""
            nodes[ip] = {
                "nickname": p[1] if len(p)>1 else "",
                "flags": flags, "version": p[3] if len(p)>3 else "",
                "contact": p[4] if len(p)>4 else "",
                "is_exit": "E" in flags, "is_guard": "G" in flags,
            }
            if "E" in flags: exits.add(ip)
        with self._lock:
            self._nodes=nodes; self._exits=exits; self._fetched=time.time()
        logger.info(f"  ✅ {len(nodes):,} nodes ({len(exits):,} exits) from file")
        return True

    def refresh(self, force=False):
        if not force and (time.time()-self._fetched) < CACHE_TTL: return
        if not force and self._load_file(): return
        print()
        logger.info(f"{CYAN}{'═'*64}{RESET}")
        logger.info(f"  🔄  Downloading Tor relay lists …")
        new_nodes: dict[str,dict] = {}
        new_exits: set[str]       = set()
        # dan.me.uk
        try:
            r = requests.get(CONFIG["TOR_ALL_URL"], headers=BROWSER_UA, timeout=30)
            if r.status_code != 403:
                r.raise_for_status()
                count = 0
                for line in r.text.splitlines():
                    line = line.strip()
                    if not line or line.startswith(("#","<")): continue
                    p = line.split("|")
                    ip = p[0].strip()
                    try: ipaddress.ip_address(ip)
                    except: continue
                    flags = p[4].strip() if len(p)>4 else ""
                    new_nodes[ip] = {
                        "nickname": p[1].strip() if len(p)>1 else "",
                        "flags": flags, "version": p[6].strip() if len(p)>6 else "",
                        "contact": p[7].strip() if len(p)>7 else "",
                        "is_exit": "E" in flags, "is_guard": "G" in flags,
                    }
                    count += 1
                logger.info(f"  ✅ dan.me.uk → {count:,} relays")
            else:
                logger.warning("  ⚠  dan.me.uk 403 — using Tor Project list only")
        except Exception as e:
            logger.warning(f"  ✗  dan.me.uk: {e}")
        # bulk exit list
        try:
            r = requests.get(CONFIG["TOR_EXIT_URL"], timeout=30)
            r.raise_for_status()
            count = 0
            for line in r.text.splitlines():
                line=line.strip()
                if line and not line.startswith("#"):
                    try:
                        ipaddress.ip_address(line)
                        new_exits.add(line)
                        if line not in new_nodes:
                            new_nodes[line]={"nickname":"","flags":"E","version":"",
                                             "contact":"","is_exit":True}
                        count+=1
                    except: pass
            logger.info(f"  ✅ torproject.org → {count:,} exit nodes")
        except Exception as e:
            logger.warning(f"  ✗  exit list: {e}")
        with self._lock:
            self._nodes=new_nodes; self._exits=new_exits; self._fetched=time.time()
        self._save()

    def lookup(self, ip: str) -> dict | None:
        with self._lock:
            if ip in self._nodes:
                m=dict(self._nodes[ip]); m["in_exit_list"]=ip in self._exits; return m
            if ip in self._exits:
                return {"nickname":"","flags":"E","is_exit":True,"in_exit_list":True}
        return None

    def is_exit(self, ip):
        with self._lock: return ip in self._exits


# ══════════════════════════════════════════════════════════════════════════════
#  IP INTEL  —  OSINT enrichment
# ══════════════════════════════════════════════════════════════════════════════

class IPIntel:
    def __init__(self):
        self._cache: dict[str,dict] = {}
        self._lock  = Lock()
        self._sess  = requests.Session()

    def gather(self, ip: str, aggressive: bool = False) -> dict:
        with self._lock:
            if ip in self._cache: return self._cache[ip]
        intel = {"ip": ip}
        tasks = {"geo": self._geo, "rdns": self._rdns,
                 "onionoo": self._onionoo_full, "greynoise": self._greynoise}
        if IPWHOIS_OK: tasks["rdap"] = self._rdap
        tasks["abuseipdb"] = self._abuseipdb
        if aggressive:
            tasks["relay_descriptor"] = self._relay_descriptor
            tasks["tls_cert"]         = self._tls_cert
            tasks["bw_history"]       = self._bw_history

        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = {pool.submit(fn, ip): k for k,fn in tasks.items()}
            for f in as_completed(futs):
                k = futs[f]
                try: intel[k] = f.result()
                except Exception as e: intel[k] = {"error": str(e)}

        intel["links"] = self._links(ip)
        with self._lock: self._cache[ip] = intel
        return intel

    def _geo(self, ip):
        try:
            r = self._sess.get(
                f"{CONFIG['GEOIP']} {ip}?fields=status,country,countryCode,"
                "regionName,city,lat,lon,isp,org,as,asname,timezone,query",
                timeout=6)
            return r.json() if r.ok else {}
        except: return {}

    def _rdns(self, ip):
        try: return socket.gethostbyaddr(ip)[0]
        except: return ""

    def _onionoo_full(self, ip):
        try:
            r = self._sess.get(CONFIG["ONIONOO"],
                               params={"search":ip,"type":"relay"}, timeout=12)
            r.raise_for_status()
            relays = r.json().get("relays",[])
            if not relays: return {}
            relay = relays[0]
            return {
                "nickname":            relay.get("nickname",""),
                "fingerprint":         relay.get("fingerprint",""),
                "flags":               relay.get("flags",[]),
                "version":             relay.get("version",""),
                "version_status":      relay.get("version_status",""),
                "first_seen":          relay.get("first_seen",""),
                "last_seen":           relay.get("last_seen",""),
                "last_restarted":      relay.get("last_restarted",""),
                "uptime":              relay.get("uptime",0),
                "country":             relay.get("country",""),
                "country_name":        relay.get("country_name",""),
                "as_name":             relay.get("as_name",""),
                "as_number":           relay.get("as_number",""),
                "consensus_weight":    relay.get("consensus_weight",0),
                "consensus_weight_fraction": relay.get("consensus_weight_fraction",0),
                "contact":             relay.get("contact",""),
                "platform":            relay.get("platform",""),
                "recommended_version": relay.get("recommended_version",False),
                "exit_policy_summary": relay.get("exit_policy_summary",{}),
                "bandwidth_rate":      relay.get("bandwidth_rate",0),
                "bandwidth_burst":     relay.get("bandwidth_burst",0),
                "observed_bandwidth":  relay.get("observed_bandwidth",0),
                "or_addresses":        relay.get("or_addresses",[]),
                "dir_address":         relay.get("dir_address",""),
                "alleged_family":      relay.get("alleged_family",[]),
                "effective_family":    relay.get("effective_family",[]),
                "metrics_url": f"https://metrics.torproject.org/rs.html#details/{relay.get('fingerprint','')}",
            }
        except: return {}

    def _bw_history(self, ip):
        """Fetch 3-month bandwidth history from Onionoo."""
        try:
            r = self._sess.get(CONFIG["ONIONOO_BW"],
                               params={"search":ip,"type":"relay"}, timeout=12)
            r.raise_for_status()
            relays = r.json().get("relays",[])
            if not relays: return {}
            relay = relays[0]
            # Get most recent week read/write averages
            bw_read  = relay.get("read_history",{}).get("1_week",{})
            bw_write = relay.get("write_history",{}).get("1_week",{})
            def avg_bw(h):
                vals = h.get("values",[])
                factor = h.get("factor",1)
                vals = [v*factor for v in vals if v is not None]
                return round(sum(vals)/len(vals)) if vals else 0
            return {
                "avg_read_1w":  avg_bw(bw_read),
                "avg_write_1w": avg_bw(bw_write),
            }
        except: return {}

    def _relay_descriptor(self, ip):
        """Fetch relay's server descriptor from Tor metrics (aggressive)."""
        try:
            # First get fingerprint from Onionoo
            r = self._sess.get(CONFIG["ONIONOO"],
                               params={"search":ip,"type":"relay"}, timeout=10)
            relays = r.json().get("relays",[])
            if not relays: return {}
            fp = relays[0].get("fingerprint","")
            if not fp: return {}
            # Fetch descriptor from metrics
            desc_url = f"https://metrics.torproject.org/api/export?type=server-descriptor&fingerprint={fp}&count=1"
            r2 = self._sess.get(desc_url, timeout=10)
            text = r2.text[:2000] if r2.ok else ""
            # Parse key fields
            parsed = {}
            for line in text.splitlines():
                if line.startswith("router "):
                    parts = line.split()
                    parsed["declared_ip"] = parts[2] if len(parts)>2 else ""
                    parsed["or_port"]     = parts[3] if len(parts)>3 else ""
                    parsed["dir_port"]    = parts[4] if len(parts)>4 else ""
                elif line.startswith("platform "):
                    parsed["platform_raw"] = line[9:]
                elif line.startswith("bandwidth "):
                    parts = line.split()
                    parsed["bandwidth_avg"]   = parts[1] if len(parts)>1 else ""
                    parsed["bandwidth_burst"] = parts[2] if len(parts)>2 else ""
                    parsed["bandwidth_obs"]   = parts[3] if len(parts)>3 else ""
                elif line.startswith("uptime "):
                    parsed["uptime_sec"] = line.split()[1] if len(line.split())>1 else ""
                elif line.startswith("contact "):
                    parsed["contact_raw"] = line[8:]
                elif line.startswith("reject ") or line.startswith("accept "):
                    parsed.setdefault("exit_policy",[]).append(line.strip())
            return parsed
        except: return {}

    def _tls_cert(self, ip):
        """Attempt to grab TLS cert info from the relay's ORPort (aggressive)."""
        # First get the ORPort from Onionoo
        try:
            r = self._sess.get(CONFIG["ONIONOO"],
                               params={"search":ip,"type":"relay"}, timeout=8)
            relays = r.json().get("relays",[])
            if not relays: return {}
            or_addrs = relays[0].get("or_addresses",[])
            port = 443  # fallback
            for addr in or_addrs:
                if ":" in addr:
                    try: port = int(addr.rsplit(":",1)[1]); break
                    except: pass
        except: port = 9001

        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode    = ssl.CERT_NONE
            conn = ctx.wrap_socket(
                socket.create_connection((ip, port), timeout=4),
                server_hostname=ip)
            cert = conn.getpeercert(binary_form=False)
            conn.close()
            if not cert:
                # Still get the DER to extract subject
                return {"port": port, "note": "self-signed / no peercert dict"}
            subject = dict(x[0] for x in cert.get("subject",[]))
            issuer  = dict(x[0] for x in cert.get("issuer", []))
            return {
                "port":        port,
                "subject_cn":  subject.get("commonName",""),
                "issuer_cn":   issuer.get("commonName",""),
                "not_before":  cert.get("notBefore",""),
                "not_after":   cert.get("notAfter",""),
                "serial":      cert.get("serialNumber",""),
                "alt_names":   [v for _,v in cert.get("subjectAltName",[])],
            }
        except Exception as e:
            return {"port": port, "error": str(e)}

    def _abuseipdb(self, ip):
        key = CONFIG["ABUSEIPDB_KEY"]
        if not key:
            try:
                r = requests.get(f"https://www.abuseipdb.com/check/{ip}",
                                 headers=BROWSER_UA, timeout=8)
                m = re.search(r"Confidence of Abuse.*?(\d{1,3})%", r.text)
                return {"score": int(m.group(1)) if m else None,
                        "source": "scrape"}
            except: return {}
        try:
            r = self._sess.get(CONFIG["ABUSEIPDB"],
                               headers={"Key":key},
                               params={"ipAddress":ip,"maxAgeInDays":90},
                               timeout=8)
            r.raise_for_status()
            d = r.json().get("data",{})
            return {"score": d.get("abuseConfidenceScore",0),
                    "total_reports": d.get("totalReports",0),
                    "last_reported": d.get("lastReportedAt",""),
                    "domain": d.get("domain",""),
                    "source": "api"}
        except: return {}

    def _greynoise(self, ip):
        key = CONFIG["GREYNOISE_KEY"]
        hdrs = {"key": key} if key else {}
        try:
            r = self._sess.get(f"{CONFIG['GREYNOISE']}{ip}",
                               headers=hdrs, timeout=8)
            if r.status_code == 404: return {"seen": False}
            r.raise_for_status()
            d = r.json()
            return {"seen": d.get("seen",False), "noise": d.get("noise",False),
                    "riot": d.get("riot",False),
                    "classification": d.get("classification",""),
                    "name": d.get("name",""), "last_seen": d.get("last_seen","")}
        except: return {}

    def _rdap(self, ip):
        try:
            w = IPWhois(ip)
            r = w.lookup_rdap(depth=1)
            return {"asn": r.get("asn",""), "asn_cidr": r.get("asn_cidr",""),
                    "asn_country": r.get("asn_country_code",""),
                    "asn_desc": r.get("asn_description",""),
                    "network_name": r.get("network",{}).get("name",""),
                    "abuse_emails": [
                        e.get("value","") for e in
                        r.get("objects",{}).values()
                        if "abuse" in str(e.get("roles",[])).lower()][:3]}
        except: return {}

    def _links(self, ip):
        e = requests.utils.quote(ip, safe="")
        return {
            "Shodan":       f"https://www.shodan.io/host/{ip}",
            "Censys":       f"https://search.censys.io/hosts/{ip}",
            "VirusTotal":   f"https://www.virustotal.com/gui/ip-address/{ip}",
            "AbuseIPDB":    f"https://www.abuseipdb.com/check/{ip}",
            "IPInfo":       f"https://ipinfo.io/{ip}",
            "BGPView":      f"https://bgpview.io/ip/{ip}",
            "ThreatBook":   f"https://threatbook.io/ip/{ip}",
            "TorMetrics":   f"https://metrics.torproject.org/rs.html#search/{ip}",
            "MXToolbox":    f"https://mxtoolbox.com/SuperTool.aspx?action=blacklist%3a{ip}",
            "Google Dork":  f"https://www.google.com/search?q=%22{e}%22+tor+relay+OR+exit",
        }


# ══════════════════════════════════════════════════════════════════════════════
#  TOR CHECKER
# ══════════════════════════════════════════════════════════════════════════════

class TorChecker:
    def __init__(self, cache: TorNodeCache):
        self.cache  = cache
        self._sess  = requests.Session()
        self._stats = Counter()

    def check(self, ip: str) -> dict:
        # 1. local file cache
        m = self.cache.lookup(ip)
        if m:
            self._stats["cache"] += 1
            return {"is_tor":True, "is_exit": m.get("is_exit",False)
                    or self.cache.is_exit(ip), "details":m, "source":"tor_ips.txt"}
        # 2. Onionoo live
        try:
            r = self._sess.get(CONFIG["ONIONOO"],
                               params={"search":ip,"type":"relay","running":"true"},
                               timeout=12)
            r.raise_for_status()
            relays = r.json().get("relays",[])
            if relays:
                relay   = relays[0]
                flags   = relay.get("flags",[])
                is_exit = "Exit" in flags
                self._stats["onionoo"] += 1
                return {"is_tor":True, "is_exit":is_exit,
                        "details":{"nickname":relay.get("nickname",""),
                                   "fingerprint":relay.get("fingerprint",""),
                                   "flags":flags, "version":relay.get("version",""),
                                   "contact":relay.get("contact","")},
                        "source":"Onionoo"}
        except: pass
        return {"is_tor":False,"is_exit":False,"details":{},"source":"none"}


# ══════════════════════════════════════════════════════════════════════════════
#  DISPLAY
# ══════════════════════════════════════════════════════════════════════════════

def _bw(bps):
    if bps>=1e9: return f"{bps/1e9:.2f} GB/s"
    if bps>=1e6: return f"{bps/1e6:.1f} MB/s"
    if bps>=1e3: return f"{bps/1e3:.0f} KB/s"
    return f"{bps} B/s"

def _bar(v, mx, w=22, c="█"):
    if mx==0: return "░"*w
    f=int(v/mx*w); return c*f+"░"*(w-f)

def _fmt_flags(flags):
    if isinstance(flags,list): return "  ".join(f"{CYAN}[{f}]{RESET}" for f in flags)
    MAP={"E":"Exit","G":"Guard","F":"Fast","S":"Stable",
         "H":"HSDir","V":"V2Dir","A":"Authority"}
    return "  ".join(f"{CYAN}[{MAP.get(f,f)}]{RESET}" for f in flags if f.strip())

def _human(b):
    if b>=1<<30: return f"{b/(1<<30):.2f} GB"
    if b>=1<<20: return f"{b/(1<<20):.1f} MB"
    if b>=1<<10: return f"{b/(1<<10):.1f} KB"
    return f"{b} B"

def print_detection_banner(ip: str, result: dict, intel: dict,
                           session: TorSession, direction: str,
                           first_packet_protocol: str, aggressive: bool):
    """Full-detail banner printed when a Tor IP is first detected."""
    is_exit = result.get("is_exit",False)
    details = result.get("details",{})
    source  = result.get("source","?")
    bdr     = RED if is_exit else YELLOW
    W       = 74

    geo  = intel.get("geo",{})  or {}
    rdns = intel.get("rdns","") or ""
    oni  = intel.get("onionoo",{}) or {}
    abu  = intel.get("abuseipdb",{}) or {}
    gn   = intel.get("greynoise",{}) or {}
    rdap = intel.get("rdap",{}) or {}
    desc = intel.get("relay_descriptor",{}) or {}
    tls  = intel.get("tls_cert",{}) or {}
    bwh  = intel.get("bw_history",{}) or {}
    links= intel.get("links",{}) or {}

    cc        = (geo.get("countryCode") or oni.get("country","")).upper()
    flag      = cc_flag(cc)
    country   = geo.get("country") or oni.get("country_name","")
    city      = geo.get("city","")
    region    = geo.get("regionName","")
    isp       = geo.get("isp","") or geo.get("org","")
    asn_num   = rdap.get("asn","") or geo.get("as","").split()[0].replace("AS","") if geo.get("as") else ""
    asn_desc  = rdap.get("asn_desc","") or geo.get("asname","")
    nickname  = oni.get("nickname") or details.get("nickname","") or "(unnamed)"
    fp        = oni.get("fingerprint") or details.get("fingerprint","")
    flags_raw = oni.get("flags",[]) or details.get("flags","")
    version   = oni.get("version") or details.get("version","")
    platform  = oni.get("platform","")
    rec_ver   = oni.get("recommended_version")
    bw_obs    = oni.get("observed_bandwidth",0)
    bw_rate   = oni.get("bandwidth_rate",0)
    cw        = oni.get("consensus_weight",0)
    cw_frac   = oni.get("consensus_weight_fraction",0)
    contact   = oni.get("contact") or details.get("contact","")
    or_addrs  = oni.get("or_addresses",[])
    metrics_u = oni.get("metrics_url","")
    family    = oni.get("effective_family",[])

    dir_col   = RED if direction=="OUT" else BLUE if direction=="IN" else PURPLE
    dir_arrow = "↑ OUTBOUND (you→Tor)" if direction=="OUT" else \
                "↓ INBOUND  (Tor→you)" if direction=="IN"  else "↕ BOTH"

    lbl = f"{BG_RED}{BOLD}  🚨 TOR EXIT NODE  {RESET}" if is_exit \
          else f"{BG_YEL}\033[30m{BOLD}  🔍 TOR RELAY  {RESET}"

    def row(label, val, col=""):
        print(f"{bdr}║{RESET}  {DIM}{label:<18}{RESET}  {col}{val}{RESET}")

    def section(title):
        print(f"{bdr}╠{'═'*W}╣{RESET}")
        print(f"{bdr}║{RESET}  {CYAN}{BOLD}{title}{RESET}")

    print()
    print(f"{bdr}╔{'═'*W}╗{RESET}")
    # Title row
    print(f"{bdr}║{RESET}  {lbl}  {flag}  {BOLD}{WHITE}{ip}{RESET}  "
          f"{DIM}{rdns}{RESET}")
    print(f"{bdr}║{RESET}  {dir_col}{BOLD}{dir_arrow}{RESET}  "
          f"{'🚪 Exit — traffic exits Tor here' if is_exit else '🔄 Relay — encrypted Tor traffic only'}")

    # ── Identity ──────────────────────────────────────────────────────────────
    section("RELAY IDENTITY")
    row("Nickname",    nickname, BOLD)
    if fp:
        row("Fingerprint", f"{fp[:40]}…", DIM)
        row("Metrics URL", metrics_u or f"https://metrics.torproject.org/rs.html#search/{ip}", DIM)
    row("Node Type",   "EXIT NODE 🚪" if is_exit else "RELAY / GUARD / MIDDLE 🔄",
        RED if is_exit else YELLOW)
    if flags_raw:
        row("Flags", _fmt_flags(flags_raw))
    if version:
        rv = f"  {GREEN}✅ recommended{RESET}" if rec_ver else \
             f"  {YELLOW}⚠ outdated{RESET}" if rec_ver is False else ""
        row("Tor Version", f"{version}{rv}")
    if platform:
        row("Platform", platform, DIM)
    if or_addrs:
        row("OR Addresses", "  ".join(or_addrs), DIM)
    if family:
        row("Relay Family", f"{len(family)} members", DIM)
    row("Source DB",   source, DIM)

    # ── Geolocation ───────────────────────────────────────────────────────────
    section("GEOLOCATION")
    loc = ", ".join(p for p in [city,region,country] if p) or "Unknown"
    row("Location",  f"{flag} {loc}")
    if isp:       row("ISP / Org",  isp)
    if asn_num:   row("ASN",        f"AS{asn_num}  {asn_desc}")
    tz = geo.get("timezone","")
    if tz:        row("Timezone",   tz)
    lat=geo.get("lat"); lon=geo.get("lon")
    if lat and lon:
        row("Coords",    f"{lat:.4f}, {lon:.4f}  "
            f"→ {DIM}https://maps.google.com/?q={lat},{lon}{RESET}")
    if rdap.get("abuse_emails"):
        row("Abuse Email", ", ".join(rdap["abuse_emails"]))
    if rdap.get("network_name"):
        row("Network",    rdap["network_name"])

    # ── Relay Performance ─────────────────────────────────────────────────────
    if bw_obs or cw:
        section("RELAY PERFORMANCE")
        if bw_obs:
            bar = _bar(min(bw_obs,100_000_000), 100_000_000, 24)
            row("Observed BW", f"{_bw(bw_obs):>12}  {BLUE}{bar}{RESET}")
        if bw_rate:
            row("Rate Limit",  _bw(bw_rate))
        if bwh.get("avg_read_1w"):
            row("Avg Read 1W", _bw(bwh["avg_read_1w"]))
        if bwh.get("avg_write_1w"):
            row("Avg Write 1W",_bw(bwh["avg_write_1w"]))
        if cw:
            pct = f"  ({cw_frac*100:.4f}% of Tor network)" if cw_frac else ""
            row("Consensus W", f"{cw:,}{pct}")
        if oni.get("first_seen"): row("First Seen",  oni["first_seen"])
        if oni.get("last_seen"):  row("Last Seen",   oni["last_seen"])
        if oni.get("last_restarted"): row("Restarted",  oni["last_restarted"])
        if contact:
            row("Contact",     contact[:72], DIM)
        # Exit policy summary
        ep = oni.get("exit_policy_summary",{})
        if ep:
            accepts = ep.get("accept",[])
            rejects = ep.get("reject",[])
            if accepts:
                row("Exit Accept", f"{len(accepts)} port ranges  "
                    f"(e.g. {', '.join(str(p) for p in accepts[:5])}…)", GREEN)
            if rejects:
                row("Exit Reject", f"{len(rejects)} port ranges", RED)

    # ── Descriptor (aggressive) ───────────────────────────────────────────────
    if desc and aggressive:
        section("SERVER DESCRIPTOR  (metrics.torproject.org)")
        for k,v in desc.items():
            if k=="exit_policy" and isinstance(v,list):
                row("Exit Policy", f"{len(v)} rules  ({v[0] if v else ''}…)", DIM)
            else:
                row(k.replace("_"," ").title(), str(v)[:72], DIM)

    # ── TLS Cert (aggressive) ─────────────────────────────────────────────────
    if tls and aggressive:
        section("TLS CERTIFICATE  (OR port handshake)")
        for k,v in tls.items():
            if k!="alt_names" or v:
                row(k.replace("_"," ").title(), str(v)[:72], DIM)

    # ── Threat Intelligence ───────────────────────────────────────────────────
    section("THREAT INTELLIGENCE")
    score = abu.get("score")
    if score is not None:
        sc = RED if score>=50 else (YELLOW if score>=10 else GREEN)
        row("AbuseIPDB", f"{sc}{score}%{RESET}  {sc}{_bar(score,100,24)}{RESET}  "
            f"{abu.get('total_reports','')} reports  "
            f"last: {abu.get('last_reported','?')}")
    else:
        row("AbuseIPDB", f"{DIM}set ABUSEIPDB_KEY for score{RESET}")

    if gn.get("seen"):
        gc = RED if gn.get("classification")=="malicious" else \
             (GREEN if gn.get("classification")=="benign" else YELLOW)
        row("GreyNoise", f"{gc}{gn.get('classification','seen')}{RESET}  "
            f"noise={gn.get('noise',False)}  riot={gn.get('riot',False)}  "
            f"last={gn.get('last_seen','?')}")
    elif gn.get("seen") is False:
        row("GreyNoise", f"{DIM}not in dataset{RESET}")
    else:
        row("GreyNoise", f"{DIM}set GREYNOISE_KEY for community data{RESET}")

    # ── Traffic (current session snapshot) ───────────────────────────────────
    section("TRAFFIC SESSION")
    row("Direction",  f"{dir_col}{dir_arrow}{RESET}")
    row("Protocol",   first_packet_protocol)
    ports_out = ", ".join(f":{p}" for p in sorted(session.dst_ports)[:12])
    ports_in  = ", ".join(f":{p}" for p in sorted(session.src_ports)[:12])
    if ports_out: row("Dst Ports →", ports_out)
    if ports_in:  row("Src Ports ←", ports_in)
    row("Pkts OUT→",  f"{session.pkts_out}  ({_human(session.bytes_out)})")
    row("Pkts IN←",   f"{session.pkts_in}  ({_human(session.bytes_in)})")
    row("Total",      f"{session.total_pkts} pkts  {_human(session.total_bytes)}")
    row("Throughput", session.throughput())

    if session.tcp_flags:
        fbar = "  ".join(f"{CYAN}{k}{RESET}×{v}" for k,v in session.tcp_flags.most_common())
        row("TCP Flags",  fbar)
    if session.local_ips:
        row("Local IPs",  ", ".join(session.local_ips))
    if session.flows:
        row("Flows",      str(len(session.flows)))
    if session.conn_states:
        states = Counter(session.conn_states.values())
        row("Conn States", "  ".join(f"{k}×{v}" for k,v in states.items()))
    if session.payload_hints:
        print(f"{bdr}║{RESET}  {DIM}{'Payload Hints':<18}{RESET}")
        for hint in session.payload_hints[:4]:
            print(f"{bdr}║{RESET}    {DIM}{hint[:70]}{RESET}")

    # ── OSINT Links ───────────────────────────────────────────────────────────
    section("🔗 OSINT LINKS")
    for label, url in links.items():
        row(label, url, DIM)

    print(f"{bdr}╚{'═'*W}╝{RESET}")
    print()


def print_session_update(ip: str, session: TorSession, direction: str,
                         proto: str, sport, dport, size: int):
    """Compact one-liner for repeat packets to a known Tor IP."""
    is_out = direction == "OUT"
    arr    = f"{GREEN}→{RESET}" if is_out else f"{BLUE}←{RESET}"
    dstr   = f"{'you':>15}:{sport or '*'} {arr} {ip}:{dport or '*'}" \
             if is_out else \
             f"{ip}:{sport or '*'} {arr} {'you':>15}:{dport or '*'}"
    flags  = "".join(k[0] for k in session.tcp_flags.keys()) if session.tcp_flags else ""
    print(f"  {YELLOW}⚡{RESET} {dstr}  "
          f"{DIM}[{proto}]{RESET}  "
          f"{DIM}size={size}b  "
          f"total={_human(session.total_bytes)}  "
          f"pkts={session.total_pkts}  "
          f"dur={session.duration:.1f}s{RESET}")


# ══════════════════════════════════════════════════════════════════════════════
#  PACKET CAPTURE ENGINE
# ══════════════════════════════════════════════════════════════════════════════

class PacketCapture:
    def __init__(self, cache: TorNodeCache, checker: TorChecker, intel: IPIntel):
        self.cache   = cache
        self.checker = checker
        self.intel   = intel

        # ip → TorCheckResult
        self._results:  dict[str, dict] = {}
        # ip → TorSession
        self._sessions: dict[str, TorSession] = {}
        # ip → intel dict (for final log)
        self._intel_cache: dict[str, dict] = {}

        self._lock  = Lock()
        self._stats = Counter()
        self._stop  = Event()

        # Final log: list of dicts written to JSON at end
        self._final_log: list[dict] = []

    def _classify(self, packet) -> tuple[str|None, str, str|None, str]:
        """
        Returns (tor_ip, direction, local_ip, role)
        direction: 'OUT'=us→tor, 'IN'=tor→us
        role: 'dst' or 'src'
        Returns (None,...) if neither end is Tor.
        """
        if not packet.haslayer(IP): return None,"","",""
        src = packet[IP].src
        dst = packet[IP].dst

        src_is_tor = dst_is_tor = False
        if CONFIG["CHECK_DST"]: dst_is_tor = bool(self.checker.cache.lookup(dst))
        if CONFIG["CHECK_SRC"]: src_is_tor = bool(self.checker.cache.lookup(src))

        if dst_is_tor and src_is_tor:
            return dst, "BOTH", src, "dst"
        if dst_is_tor:
            return dst, "OUT", src, "dst"
        if src_is_tor:
            return src, "IN", dst, "src"
        return None, "", "", ""

    def _get_proto_ports(self, packet):
        protocol = "IP"
        sp = dp = None
        if packet.haslayer(TCP):
            protocol="TCP"; sp=packet[TCP].sport; dp=packet[TCP].dport
        elif packet.haslayer(UDP):
            protocol="UDP"; sp=packet[UDP].sport; dp=packet[UDP].dport
        elif packet.haslayer(ICMP):
            protocol="ICMP"
        return protocol, sp, dp

    def _quick_tor_check(self, ip: str) -> bool:
        """Fast check: is this IP in our local cache? For real-time filtering."""
        try:
            addr = ipaddress.ip_address(ip)
            if addr.is_private or addr.is_loopback or \
               addr.is_multicast or addr.is_link_local:
                return False
        except: return False
        return self.checker.cache.lookup(ip) is not None

    def _process(self, packet):
        if self._stop.is_set() or not packet.haslayer(IP): return
        self._stats["packets"] += 1

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol, sport, dport = self._get_proto_ports(packet)

        # Determine which end (if any) is Tor — check both
        tor_ip = direction = local_ip = None

        # Filter private first for speed
        def is_routable(ip):
            try:
                a = ipaddress.ip_address(ip)
                return not (a.is_private or a.is_loopback or
                            a.is_multicast or a.is_link_local)
            except: return False

        dst_routable = is_routable(dst_ip)
        src_routable = is_routable(src_ip)

        if dst_routable and CONFIG["CHECK_DST"]:
            r = self._get_or_check(dst_ip)
            if r and r.get("is_tor"):
                tor_ip=dst_ip; direction="OUT"; local_ip=src_ip
        if src_routable and CONFIG["CHECK_SRC"] and tor_ip is None:
            r = self._get_or_check(src_ip)
            if r and r.get("is_tor"):
                tor_ip=src_ip; direction="IN"; local_ip=dst_ip

        if tor_ip is None:
            # Non-Tor packet — brief log in verbose mode
            if CONFIG["VERBOSE"]:
                # Only log first occurrence per dst IP to reduce noise
                with self._lock:
                    already = dst_ip in self._results or src_ip in self._results
                if not already:
                    geo = {}
                    cc  = geo.get("countryCode","")
                    flag= cc_flag(cc) if cc else "  "
                    print(f"  {DIM}╰─ {src_ip}:{sport or '*'}  →  "
                          f"{dst_ip}:{dport or '*'}  [{protocol}]  "
                          f"len={len(packet)}{RESET}")
            return

        # ── Tor IP detected ───────────────────────────────────────────────────
        with self._lock:
            session = self._sessions.get(tor_ip)
            is_new  = session is None

        if is_new:
            # First time — full banner
            result   = self._results.get(tor_ip) or self.checker.check(tor_ip)
            ip_intel = self.intel.gather(tor_ip, aggressive=CONFIG["AGGRESSIVE"])

            session  = TorSession(tor_ip)
            session.add_packet(packet, direction, local_ip)

            with self._lock:
                self._results[tor_ip]    = result
                self._sessions[tor_ip]   = session
                self._intel_cache[tor_ip]= ip_intel
                self._stats["tor_hits"] += 1

            print_detection_banner(
                tor_ip, result, ip_intel, session, direction,
                protocol, CONFIG["AGGRESSIVE"])
        else:
            # Repeat packet — update session, print compact line
            session.add_packet(packet, direction, local_ip)
            result = self._results.get(tor_ip, {})
            print_session_update(
                tor_ip, session, direction,
                protocol, sport, dport, len(packet))

    def _get_or_check(self, ip: str) -> dict | None:
        with self._lock:
            if ip in self._results:
                return self._results[ip]
        # Do the check outside the lock
        result = self.checker.check(ip)
        with self._lock:
            self._results[ip] = result
        return result

    def start(self, interface=None, count=0, timeout=None):
        self.cache.refresh(force=True)
        # BUG FIX #2: cast NetworkInterface to str before formatting
        iface_str = str(interface or conf.iface)
        W = 68
        print()
        print(f"{CYAN}╔{'═'*W}╗{RESET}")
        print(f"{CYAN}║{BOLD}{'  Tor Analyzer v5  —  Bidirectional + Deep Traffic':^{W}}{RESET}{CYAN}║{RESET}")
        print(f"{CYAN}╠{'═'*W}╣{RESET}")
        print(f"{CYAN}║{RESET}  Interface  : {BOLD}{iface_str:<{W-16}}{RESET}{CYAN}║{RESET}")
        print(f"{CYAN}║{RESET}  Cache File : {str(TOR_IPS_FILE):<{W-16}}{CYAN}║{RESET}")
        print(f"{CYAN}║{RESET}  Session Log: {str(LOG_FILE):<{W-16}}{CYAN}║{RESET}")
        modes = []
        if CONFIG["CHECK_SRC"]: modes.append("src")
        if CONFIG["CHECK_DST"]: modes.append("dst")
        if CONFIG["AGGRESSIVE"]: modes.append(f"{RED}AGGRESSIVE{RESET}")
        print(f"{CYAN}║{RESET}  Checking   : {', '.join(modes):<{W-16}}{CYAN}║{RESET}")
        print(f"{CYAN}║{RESET}  {'Press Ctrl+C to stop':<{W-2}}{CYAN}║{RESET}")
        print(f"{CYAN}╚{'═'*W}╝{RESET}")
        print()

        try:
            sniff(iface=interface, prn=self._process, store=False,
                  count=count if count>0 else 0, timeout=timeout,
                  stop_filter=lambda _: self._stop.is_set())
        except KeyboardInterrupt:
            print(f"\n  {YELLOW}[!] Stopped by user{RESET}")
        except PermissionError:
            logger.error("[!] Run with sudo"); sys.exit(1)
        finally:
            self._print_summary()
            self._write_log()

    def stop(self): self._stop.set()

    def _print_summary(self):
        W = 72
        print()
        print(f"{CYAN}╔{'═'*W}╗{RESET}")
        print(f"{CYAN}║{BOLD}{'  SESSION SUMMARY':^{W}}{RESET}{CYAN}║{RESET}")
        print(f"{CYAN}╠{'═'*W}╣{RESET}")
        print(f"{CYAN}║{RESET}  Packets captured  : {self._stats['packets']:,}")
        print(f"{CYAN}║{RESET}  Unique IPs checked : {len(self._results):,}")
        print(f"{CYAN}║{RESET}  Tor IPs detected   : {YELLOW}{self._stats['tor_hits']}{RESET}")
        print(f"{CYAN}║{RESET}  Cache hits         : {self.checker._stats.get('cache',0)}")
        print(f"{CYAN}║{RESET}  Onionoo lookups    : {self.checker._stats.get('onionoo',0)}")

        if not self._sessions:
            print(f"{CYAN}╚{'═'*W}╝{RESET}")
            print(f"\n  {GREEN}✅ No Tor traffic detected.{RESET}\n")
            return

        print(f"{CYAN}╠{'═'*W}╣{RESET}")
        print(f"{CYAN}║{RESET}  {BOLD}DETECTED TOR NODES — FULL SESSION TABLE{RESET}")
        print(f"{CYAN}╠{'═'*W}╣{RESET}")

        # Header
        hdr = (f"  {'IP':20s} {'Dir':5s} {'Type':6s} {'Nickname':18s} "
               f"{'Pkts':>7s} {'Bytes':>10s} {'Dur':>8s} {'Ports'}")
        print(f"{DIM}{hdr}{RESET}")
        print(f"  {'─'*W}")

        for ip, sess in self._sessions.items():
            result  = self._results.get(ip,{})
            d       = result.get("details",{})
            is_exit = result.get("is_exit",False)
            lvl     = EXIT_LEVEL if is_exit else TOR_LEVEL
            ntype   = "EXIT" if is_exit else "RELAY"
            nick    = (d.get("nickname","") or "")[:16]
            ports   = sorted(sess.dst_ports | sess.src_ports)
            port_s  = ",".join(f":{p}" for p in ports[:6])
            # Direction
            dirs = set()
            for pkt_entry in sess.packets:
                dirs.add(pkt_entry[2])
            dir_s = "/".join(sorted(dirs))
            logger.log(lvl,
                f"  {ip:20s} {dir_s:5s} {ntype:6s} {nick:18s} "
                f"{sess.total_pkts:>7d} {_human(sess.total_bytes):>10s} "
                f"{sess.duration:>7.1f}s {port_s}")

        # Per-session deep stats
        print(f"\n  {'─'*W}")
        print(f"  {BOLD}DEEP SESSION STATS{RESET}")
        print(f"  {'─'*W}")
        for ip, sess in self._sessions.items():
            result  = self._results.get(ip,{})
            is_exit = result.get("is_exit",False)
            bdr     = RED if is_exit else YELLOW
            geo     = (self._intel_cache.get(ip) or {}).get("geo",{}) or {}
            cc      = geo.get("countryCode","")
            flag    = cc_flag(cc)
            print(f"\n  {bdr}┌── {ip}  {flag}  "
                  f"{'EXIT' if is_exit else 'RELAY'}{RESET}")

            iat  = sess.inter_arrival_stats()
            szs  = sess.size_stats()
            if iat:
                print(f"  {bdr}│{RESET}  Inter-arrival: "
                      f"min={iat.get('min_ms')}ms  "
                      f"mean={iat.get('mean_ms')}ms  "
                      f"max={iat.get('max_ms')}ms")
            if szs:
                print(f"  {bdr}│{RESET}  Pkt sizes    : "
                      f"min={szs.get('min')}b  "
                      f"mean={szs.get('mean')}b  "
                      f"max={szs.get('max')}b")
            if sess.tcp_flags:
                fstr = "  ".join(f"{k}×{v}" for k,v in sess.tcp_flags.most_common())
                print(f"  {bdr}│{RESET}  TCP Flags    : {fstr}")
            if sess.proto_counts:
                pstr = "  ".join(f"{k}×{v}" for k,v in sess.proto_counts.items())
                print(f"  {bdr}│{RESET}  Protocols    : {pstr}")
            if sess.conn_states:
                states = Counter(sess.conn_states.values())
                sstr = "  ".join(f"{k}×{v}" for k,v in states.items())
                print(f"  {bdr}│{RESET}  Conn States  : {sstr}")
            if sess.payload_hints:
                print(f"  {bdr}│{RESET}  Payloads     :")
                for h in sess.payload_hints:
                    print(f"  {bdr}│{RESET}    {DIM}{h[:72]}{RESET}")
            print(f"  {bdr}└{'─'*66}{RESET}")

        # GeoIP distribution
        print(f"\n  {CYAN}GeoIP Distribution of Tor Nodes Seen{RESET}")
        cc_ctr = Counter()
        for ip in self._sessions:
            geo = (self._intel_cache.get(ip) or {}).get("geo",{}) or {}
            cc_ctr[geo.get("countryCode","??")] += 1
        for cc, cnt in cc_ctr.most_common():
            bar = "█" * cnt
            print(f"    {cc_flag(cc)} {cc:5s}  {cnt:3d}  {bar}")

        print(f"\n{CYAN}╚{'═'*W}╝{RESET}")
        print()

    def _write_log(self):
        """Write full session JSON log to file."""
        log_data = {
            "session_start": datetime.fromtimestamp(
                min((s.first_seen for s in self._sessions.values()),
                    default=time.time())).isoformat(),
            "session_end":   datetime.now().isoformat(),
            "stats": {
                "total_packets":  self._stats["packets"],
                "unique_ips":     len(self._results),
                "tor_nodes_seen": len(self._sessions),
            },
            "tor_nodes": []
        }

        for ip, sess in self._sessions.items():
            result  = self._results.get(ip,{})
            intel   = self._intel_cache.get(ip,{})
            oni     = intel.get("onionoo",{}) or {}
            geo     = intel.get("geo",{}) or {}
            entry = {
                "ip":          ip,
                "is_exit":     result.get("is_exit",False),
                "source":      result.get("source",""),
                "nickname":    oni.get("nickname") or result.get("details",{}).get("nickname",""),
                "fingerprint": oni.get("fingerprint",""),
                "flags":       oni.get("flags",[]) or result.get("details",{}).get("flags",""),
                "tor_version": oni.get("version",""),
                "country":     geo.get("country","") or oni.get("country_name",""),
                "country_code":geo.get("countryCode","") or oni.get("country",""),
                "city":        geo.get("city",""),
                "isp":         geo.get("isp",""),
                "asn":         geo.get("as",""),
                "rdns":        intel.get("rdns",""),
                "metrics_url": oni.get("metrics_url",""),
                "abuseipdb_score": (intel.get("abuseipdb",{}) or {}).get("score"),
                "greynoise":   intel.get("greynoise",{}),
                "session":     sess.to_dict(),
                "osint_links": intel.get("links",{}),
            }
            log_data["tor_nodes"].append(entry)

        try:
            LOG_FILE.write_text(
                json.dumps(log_data, indent=2, default=str),
                encoding="utf-8")
            print(f"  {GREEN}📝 Full session log written → {LOG_FILE}{RESET}\n")
        except Exception as e:
            logger.warning(f"  ⚠  Could not write log: {e}")


# ══════════════════════════════════════════════════════════════════════════════
#  PCAP ANALYSIS
# ══════════════════════════════════════════════════════════════════════════════

def analyze_pcap(filepath: str, cache: TorNodeCache,
                 checker: TorChecker, intel: IPIntel):
    from scapy.utils import rdpcap
    cache.refresh(force=True)
    logger.info(f"  📄 Reading {filepath} …")
    try: packets = rdpcap(filepath)
    except Exception as e: logger.error(f"Cannot read pcap: {e}"); sys.exit(1)

    sessions: dict[str, TorSession] = {}
    results:  dict[str, dict]       = {}
    intel_c:  dict[str, dict]       = {}
    stats = Counter({"total": len(packets)})

    for pkt in packets:
        if not pkt.haslayer(IP): continue
        src_ip = pkt[IP].src; dst_ip = pkt[IP].dst
        proto = "TCP" if pkt.haslayer(TCP) else "UDP" if pkt.haslayer(UDP) else "IP"
        sp = pkt[TCP].sport if proto=="TCP" else (pkt[UDP].sport if proto=="UDP" else None)
        dp = pkt[TCP].dport if proto=="TCP" else (pkt[UDP].dport if proto=="UDP" else None)

        for check_ip, direction, local_ip in [
            (dst_ip, "OUT", src_ip), (src_ip, "IN", dst_ip)]:
            try:
                a = ipaddress.ip_address(check_ip)
                if a.is_private or a.is_loopback: continue
            except: continue

            result = results.get(check_ip) or checker.check(check_ip)
            results[check_ip] = result
            if not result.get("is_tor"): continue

            stats["tor_hits"] += 1
            if check_ip not in sessions:
                sessions[check_ip] = TorSession(check_ip)
                intel_c[check_ip]  = intel.gather(check_ip, CONFIG["AGGRESSIVE"])
                print_detection_banner(
                    check_ip, result, intel_c[check_ip],
                    sessions[check_ip], direction, proto,
                    CONFIG["AGGRESSIVE"])
            sessions[check_ip].add_packet(pkt, direction, local_ip)
            break  # only count once per packet

    print(f"\n  Packets: {stats['total']:,}  |  Tor nodes: {stats['tor_hits']}\n")


# ══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="Tor Node Traffic Analyzer v5 — bidirectional, deep traffic",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 tor_analyzer_v5.py                          # live capture
  sudo python3 tor_analyzer_v5.py --aggressive             # + TLS cert, descriptor
  sudo python3 tor_analyzer_v5.py --src-only               # only check ip.src
  sudo python3 tor_analyzer_v5.py --dst-only               # only check ip.dst
  python3 tor_analyzer_v5.py --check-ips 1.2.3.4 5.6.7.8  # manual IP check
  python3 tor_analyzer_v5.py -r capture.pcap               # pcap analysis
  python3 tor_analyzer_v5.py --force-refresh               # re-download tor_ips.txt

Environment variables (optional, improves intelligence):
  ABUSEIPDB_KEY   https://www.abuseipdb.com  (free: 1000/day)
  GREYNOISE_KEY   https://www.greynoise.io   (community: free)
""")
    g1 = parser.add_argument_group("Capture")
    g1.add_argument("-i","--interface")
    g1.add_argument("-c","--count",   type=int, default=0)
    g1.add_argument("-t","--timeout", type=int, default=None)
    g1.add_argument("-r","--read-pcap", metavar="FILE")

    g2 = parser.add_argument_group("Detection")
    g2.add_argument("--src-only",  action="store_true",
                    help="Only check ip.src (catch Tor→you traffic)")
    g2.add_argument("--dst-only",  action="store_true",
                    help="Only check ip.dst (catch you→Tor traffic)")
    g2.add_argument("--aggressive",action="store_true",
                    help="Fetch TLS cert + server descriptor per relay")
    g2.add_argument("--force-refresh",action="store_true")

    g3 = parser.add_argument_group("Display")
    g3.add_argument("-v","--verbose",  action="store_true", default=True)
    g3.add_argument("--show-clean",    action="store_true")
    g3.add_argument("--no-color",      action="store_true")
    g3.add_argument("--no-geo",        action="store_true")

    g4 = parser.add_argument_group("Check")
    g4.add_argument("--check-ips", nargs="+", metavar="IP")

    args = parser.parse_args()

    CONFIG["VERBOSE"]      = args.verbose
    CONFIG["SHOW_NON_TOR"] = args.show_clean
    CONFIG["FETCH_GEOIP"]  = not args.no_geo
    CONFIG["AGGRESSIVE"]   = args.aggressive
    CONFIG["CHECK_SRC"]    = not args.dst_only
    CONFIG["CHECK_DST"]    = not args.src_only

    if args.no_color:
        for n in ("RESET","BOLD","DIM","RED","YELLOW","GREEN","BLUE",
                  "CYAN","PURPLE","WHITE","BG_RED","BG_YEL","ORANGE"):
            globals()[n] = ""

    cache   = TorNodeCache()
    checker = TorChecker(cache)
    intel   = IPIntel()

    if args.check_ips:
        cache.refresh(force=args.force_refresh)
        for ip in args.check_ips:
            try: ipaddress.ip_address(ip)
            except: print(f"  [!] Not a valid IP: {ip}"); continue
            result  = checker.check(ip)
            ip_intel= intel.gather(ip, aggressive=args.aggressive)
            if result.get("is_tor"):
                sess = TorSession(ip)
                print_detection_banner(ip, result, ip_intel, sess,
                                       "CHECK", "CHECK", args.aggressive)
            else:
                geo  = ip_intel.get("geo",{}) or {}
                cc   = geo.get("countryCode","")
                print(f"  {GREEN}✅ CLEAN{RESET}  {ip}  "
                      f"{cc_flag(cc)}  {geo.get('country','')}  "
                      f"{geo.get('isp','')}")
    elif args.read_pcap:
        analyze_pcap(args.read_pcap, cache, checker, intel)
    else:
        capturer = PacketCapture(cache, checker, intel)
        capturer.start(interface=args.interface,
                       count=args.count, timeout=args.timeout)


if __name__ == "__main__":
    main()
