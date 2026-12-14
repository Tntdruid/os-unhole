#!/usr/local/bin/python3
"""Spørger unhole-serverne, om de virker, og genindlæser firewallen, når svaret er et andet end sidst.
Finder også de andre adresser, især IPv6, på de maskiner, der er undtaget.

check   hvert minut fra cron
apply   efter nye indstillinger: genindlæser altid
status  viser seneste kontrol uden at ændre noget
"""
import fcntl
import ipaddress
import json
import os
import secrets
import socket
import struct
import subprocess
import sys
import syslog
import time
import xml.etree.ElementTree as ElementTree
from concurrent.futures import ThreadPoolExecutor

CONFIG = "/conf/config.xml"
STATE = "/var/run/unhole.json"
RELOAD = ["/usr/local/etc/rc.filter_configure"]
TRIES, TIMEOUT = 3, 1.5
REMEMBER = 86400     # så længe huskes en adresse, efter firewallen sidst så den


def settings():
    node = ElementTree.parse(CONFIG).find("./OPNsense/unhole/general")
    text = lambda name: ((node.findtext(name) if node is not None else "") or "").strip()
    return {"enabled": text("enabled") == "1", "mode": text("mode") or "redirect",
            "servers": [s for s in text("servers").split(",") if s],
            "exempt": [s for s in text("exempt").split(",") if s]}


def probe(ip, port=53):
    """Spørg efter rodserverne. Det svar kommer fra Unbound, så både unhole og Unbound skal virke."""
    error = ""
    for _ in range(TRIES):
        query = secrets.token_bytes(2) + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + b"\0" + struct.pack("!2H", 2, 1)
        start = time.monotonic()
        try:
            with socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(TIMEOUT)
                s.connect((ip, port))
                s.send(query)
                reply = s.recv(4096)
        except socket.timeout:
            error = "intet svar"
            continue
        except OSError as e:
            error = e.strerror or str(e)
            time.sleep(0.2)
            continue
        if len(reply) >= 12 and reply[:2] == query[:2] and reply[2] & 0x80 and not reply[3] & 15 and reply[6:8] != b"\0\0":
            return {"ip": ip, "up": True, "ms": round((time.monotonic() - start) * 1000)}
        error = "svarer med en fejl"
    return {"ip": ip, "up": False, "error": error}


def output(*command):
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=10, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def neighbours():
    """Maskiner på firewallens egne net som (adresse, netkort). Netkortet er MAC-adresse og interface."""
    found = []
    for line in output("/usr/sbin/arp", "-an").splitlines():        # ? (10.10.1.1) at bc:24:11:00:00:01 on igc1 expires in ...
        word = line.split()
        if len(word) > 5 and word[2] == "at" and word[4] == "on":
            found.append((word[1].strip("()"), word[3], word[5]))
    for line in output("/usr/sbin/ndp", "-an").splitlines():        # fd00::1 bc:24:11:00:00:01 igc1 23h59m58s S R
        word = line.split()
        if len(word) > 2:
            found.append((word[0], word[1], word[2]))
    return [(ip, (mac, interface)) for ip, mac, interface in found if mac.count(":") == 5 and "%" not in ip]


def same_machines(addresses):
    """Alle andre adresser på de maskiner, der har en af adresserne eller ligger i et af nettene."""
    nets = [ipaddress.ip_network(a, strict=False) for a in addresses]
    known = [(ip, card, any(ipaddress.ip_address(ip) in net for net in nets)) for ip, card in neighbours()]
    cards = {card for _, card, listed in known if listed}
    return {ip for ip, card, listed in known if card in cards and not listed}


def load():
    try:
        with open(STATE, encoding="utf-8") as f:
            state = json.load(f)
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def save(state):
    tmp = STATE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f)
    os.replace(tmp, STATE)


def active(servers, up):
    """Samme valg som unhole_targets() i unhole.inc: den første, der svarer, pr. IP-version."""
    out = {}
    for ip in servers:
        if ip in up:
            out.setdefault(":" in ip, ip)
    return list(out.values())


def run(force, port=53):
    conf, old = settings(), load()
    if not conf["enabled"]:
        result = {"time": int(time.time()), "up": [], "servers": []}
        seen = {}
    else:
        with ThreadPoolExecutor(8) as pool:
            servers = list(pool.map(lambda ip: probe(ip, port), conf["servers"]))
        result = {"time": int(time.time()), "up": [s["ip"] for s in servers if s["up"]], "servers": servers}
        # En adresse kan mangle i firewallens tabel et øjeblik, så de huskes. Nye indstillinger starter forfra.
        result["for"] = sorted(conf["servers"] + conf["exempt"])
        seen = old.get("also", {}) if old.get("for") == result["for"] else {}
        result["also"] = {ip: t for ip, t in seen.items() if 0 <= time.time() - t < REMEMBER}
        result["also"].update(dict.fromkeys(same_machines(result["for"]), int(time.time())))
    # Var sidste kontrol for gammel, har firewallen set bort fra den og skal have besked igen
    fresh = abs(time.time() - old.get("time", 0)) < 600
    before = active(conf["servers"], old.get("up", [])) if fresh else []
    now = active(conf["servers"], result["up"])
    save(result)
    new = sorted(set(result.get("also", {})) - set(seen)) if now else []
    if force or before != now or new:
        if force or before != now:
            syslog.syslog(syslog.LOG_NOTICE, "unhole: DNS sendes nu til %s" % (" og ".join(now) or "ingen, reglerne er taget ud"))
        if new:
            syslog.syslog(syslog.LOG_NOTICE, "unhole: undtager også %s" % ", ".join(new))
        subprocess.run(RELOAD, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def status():
    conf, state = settings(), load()
    known = {s.get("ip"): s for s in state.get("servers", [])} if abs(time.time() - state.get("time", 0)) < 600 else {}
    servers = [known.get(ip, {"ip": ip, "up": False, "error": "ikke kontrolleret endnu"}) for ip in conf["servers"]]
    return {"enabled": conf["enabled"], "mode": conf["mode"], "servers": servers,
            "also": sorted(state.get("also", {})) if known else [],
            "active": active(conf["servers"], [s["ip"] for s in servers if s["up"]]) if conf["enabled"] else []}


def main(action):
    if action in ("check", "apply"):
        with open(STATE + ".lock", "w", encoding="utf-8") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | (fcntl.LOCK_NB if action == "check" else 0))
            except BlockingIOError:
                return      # den forrige kontrol er ikke færdig
            run(action == "apply")
    if action in ("apply", "status"):
        print(json.dumps(status()))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "status")
