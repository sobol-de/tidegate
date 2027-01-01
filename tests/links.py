#!/usr/bin/env python3
"""Integrationstest für die Internetanschlüsse: DHCP, feste Adresse und PPPoE.

  Anbieter (isp) --- wan0 [ Firewall ] lan0 --- 10.0.0.2 (lan)

Der Anbieter ist nachgestellt: dnsmasq für DHCP, pppoe-server für die Einwahl.
Aufruf als root im Projektordner: python3 tests/links.py"""
import json, os, shutil, subprocess, sys, tempfile, time

PPP = "ppp" + str(100 + __import__("functools").reduce(lambda h, b: ((h ^ b) * 16777619) & 0xffffffff, b"wan0", 2166136261) % 900) # wie pppName
PFX, BIN, bad = "hwl", os.path.abspath("tidegate"), 0
CAPS = "-all," + ",".join("+" + c[4:].lower() for l in open("deploy/tidegate.service") if l.startswith("CapabilityBoundingSet=") for c in l.strip().split("=")[1].split())
def sh(c, check=True): return subprocess.run(c, shell=True, check=check, capture_output=True, text=True)
def ns(n, c, check=True): return sh(f"ip netns exec {PFX}{n} {c}", check)
def look(c): return sh("ip netns exec " + PFX + "fw sh -c '" + c + "'", False).stdout
def ok(name, cond, info=""):
    global bad
    bad += not cond
    print(("OK      " if cond else "FEHLER  ") + name, "" if cond else info, flush=True)
SRV = ("import socket,sys\ns=socket.create_server(('0.0.0.0',int(sys.argv[1])))\nwhile 1:\n c,a=s.accept();c.sendall(a[0].encode());c.close()")
def get(n, ip, port, src=""):
    return ns(n, f"""python3 -c "import socket;s=socket.create_connection(('{ip}',{port}),2);s.settimeout(2);print(s.recv(99).decode())" """, False).stdout.strip() or None
API = r'''
import sys,json,http.client,ssl
c=http.client.HTTPSConnection(sys.argv[5],8443,timeout=float(sys.argv[4]),context=ssl._create_unverified_context())
p,ck,extra=sys.argv[1],sys.argv[2],json.loads(sys.argv[3]);b=sys.stdin.read()
c.request("POST" if b else "GET","/"+p,b or None,{"Cookie":ck,**extra})
r=c.getresponse();print(json.dumps([r.status,r.getheader("Set-Cookie"),r.read().decode()]))
'''
cookie, host = "", "10.0.0.1"
def api(path, body=None, wait=60):
    r = subprocess.run(["ip", "netns", "exec", PFX + "lan", "python3", "-c", API, path, cookie, "{}", str(wait), host], input="" if body is None else json.dumps(body), capture_output=True, text=True)
    if r.returncode: return 0, None, None
    s, c, t = json.loads(r.stdout)
    if s == 403 and "reauth" in t and api("api/reauth", {"password": "nur-fuer-den-test"})[0] == 200: return api(path, body, wait)
    return s, c, (json.loads(t) if t[:1] in "{[" and t else t)
def login():
    global cookie
    s, c, _ = api("api/login", {"password": "nur-fuer-den-test"}); cookie = c.split(";")[0] if c else ""; return s == 200
def put(c):
    r = api("api/apply", c)
    return r[0] == 200 and api("api/confirm", {})[0] == 200 or r[2]
def link(): return next((x for x in api("api/state")[2]["links"] if x["interface"] == "wan0"), {})
def until(f, t=40):
    for _ in range(t * 2):
        if f(): return True
        time.sleep(.5)
    return False
procs = []
def bg(n, *a, **k):
    p = subprocess.Popen(["ip", "netns", "exec", PFX + n, *a], stdout=k.pop("out", subprocess.DEVNULL), stderr=subprocess.STDOUT, **k); procs.append(p); return p
def clean():
    for p in procs: p.kill()
    for n in ("isp", "fw", "lan"): sh(f"ip netns pids {PFX}{n} | xargs -r kill -9", False); sh(f"ip netns del {PFX}{n}", False)
clean()
try:
    for n in ("isp", "fw", "lan"): sh(f"ip netns add {PFX}{n}"); ns(n, "ip link set lo up")
    for n, c in (("isp", "wan0"), ("lan", "lan0")):
        sh(f"ip link add {PFX}{n}0 netns {PFX}{n} type veth peer name {c} netns {PFX}fw"); ns(n, f"ip link set {PFX}{n}0 up"); ns("fw", f"ip link set {c} up")
    I = PFX + "isp0"
    for x in (f"ip addr add 203.0.113.1/24 dev {I}", "ip addr add 192.0.2.1/32 dev lo", "sysctl -qw net.ipv4.ip_forward=1"): ns("isp", x)
    ns("lan", f"ip addr add 10.0.0.2/24 dev {PFX}lan0"); ns("lan", "ip route add default via 10.0.0.1"); ns("fw", "ip addr add 10.0.0.1/24 dev lan0")
    bg("isp", "python3", "-c", SRV, "80"); bg("lan", "python3", "-c", SRV, "8080")
    d = tempfile.mkdtemp(); os.chmod(d, 0o711)
    # pppd und udhcpc rufen das Programm ohne die Sonderrechte von root auf. In einem
    # privaten Ordner wie /home/runner könnten sie es nicht starten.
    BIN = shutil.copy(BIN, d + "/tidegate"); os.chmod(BIN, 0o755)
    dn = lambda: bg("isp", "dnsmasq", "-k", "--conf-file=/dev/null", "--pid-file=", "--no-resolv", "--no-hosts", "--address=/example.test/198.51.100.7", f"--dhcp-leasefile={d}/isp.leases", "--dhcp-range=203.0.113.50,203.0.113.59,2m", "--dhcp-authoritative", f"--dhcp-option=6,203.0.113.1", out=open(d + "/isp.log", "a"))
    dhcpd = dn()
    sh(f"{BIN} -dir {d} init wan0 lan0")
    subprocess.run([BIN, "-dir", d, "passwd"], input="nur-fuer-den-test\n", text=True, check=True, stderr=subprocess.DEVNULL)
    if subprocess.run(["id", "tidegate-web"], capture_output=True).returncode: sh("useradd --system --user-group --no-create-home --shell /usr/sbin/nologin tidegate-web")
    os.makedirs(d + "/web"); shutil.chown(d + "/web", "tidegate-web", "tidegate-web")
    log = open(d + "/log", "w")
    core = bg("fw", "setpriv", "--groups", "0," + str(__import__("grp").getgrnam("tidegate-web").gr_gid), "--no-new-privs", "--bounding-set", CAPS, BIN, "-dir", d, "-sock", d + "/run/core.sock", "-confirm", "4s", "serve", out=log)
    bg("fw", "setpriv", "--reuid=tidegate-web", "--regid=tidegate-web", "--clear-groups", "--bounding-set=-all", "--no-new-privs", BIN, "-dir", "/nirgends", "-sock", d + "/run/core.sock", "-webdir", d + "/web", "web", out=log)
    until(lambda: api("api/ping", wait=2)[0] == 200); ok("Anmeldung", login())
    cfg = api("api/state")[2]["config"]
    cfg["services"] = [dict(interface="lan0", dhcp=True, start="10.0.0.100", end="10.0.0.120", hours=1)]
    dns = lambda srv, name: ns("lan", f"""python3 -c "
import socket
q=b'\\x12\\x34\\1\\0\\0\\1'+bytes(6)+b''.join(bytes([len(p)])+p.encode() for p in '{name}'.split('.'))+b'\\0\\0\\1\\0\\1'
s=socket.socket(2,2);s.settimeout(3);s.sendto(q,('{srv}',53));r=s.recv(999);print(socket.inet_ntoa(r[-4:]) if r[7] else 'leer')" """, False).stdout.strip()
    def mk(*l):
        c = json.loads(json.dumps(cfg)); c["links"] = list(l); return c
    base = dict(interface="wan0", mode="dhcp", address="", gateway="", user="", password="", vlan=0, mtu=0, dns=[])

    # Automatisch per DHCP
    ok("DHCP eingeschaltet", put(mk(base)) is True)
    ok("Adresse vom Anbieter", until(lambda: link().get("up")) and link()["address"].startswith("203.0.113.5"), link())
    ok("LAN erreicht das Internet", get("lan", "192.0.2.1", 80) == link()["address"].split("/")[0])
    ok("DNS-Server vom Anbieter", link()["dns"] == ["203.0.113.1"] and until(lambda: dns("10.0.0.1", "example.test") == "198.51.100.7", 5), (link(), dns("10.0.0.1", "example.test"), open("/run/tidegate/links/resolv.conf").read(), open(d + "/log").read()[-1500:]))
    first = link()["address"]
    ok("neu verbinden", api("api/reconnect", {"interface": "wan0"})[0] == 200 and until(lambda: link()["up"]) and link()["address"] == first)
    ok("neu verbinden nur mit bekanntem Namen", api("api/reconnect", {"interface": "lan0"})[0] == 400 and api("api/reconnect", {"interface": "x;id"})[0] == 400)
    ns("isp", f"ip link set {I} down"); ok("Kabel gezogen wird gemeldet", until(lambda: "Kabel" in link()["error"], 5), link()); ns("isp", f"ip link set {I} up")
    ok("nach dem Einstecken wieder da", until(lambda: link()["up"] and get("lan", "192.0.2.1", 80), 10))

    # Feste Adresse
    fest = dict(base, mode="static", address="203.0.113.20/24", gateway="203.0.113.1", dns=["203.0.113.1"], mtu=1400)
    ok("feste Adresse eingestellt", put(mk(fest)) is True)
    ok("LAN geht mit fester Adresse hinaus", get("lan", "192.0.2.1", 80) == "203.0.113.20", look("ip a; ip r"))
    ok("alte Adresse ist weg, MTU stimmt", first not in ns("fw", "ip addr show wan0").stdout and "mtu 1400" in ns("fw", "ip link show wan0").stdout)
    ok("genau eine Standardroute", ns("fw", "ip route").stdout.count("default") == 1, ns("fw", "ip route").stdout)
    ns("fw", "ip addr flush dev wan0"); ok("verlorene Adresse kommt von selbst zurück", until(lambda: get("lan", "192.0.2.1", 80) == "203.0.113.20", 6))
    ok("Überschneidung mit dem LAN abgelehnt", api("api/apply", mk(dict(fest, address="10.0.0.9/24", gateway="10.0.0.8")))[0] == 400 and link()["up"])

    # Zurückrollen ohne Bestätigung (20 s bei dieser Einstellung)
    ok("falsches Gateway angewendet", api("api/apply", mk(dict(fest, address="203.0.113.21/24", gateway="203.0.113.99")))[0] == 200)
    ok("damit geht nichts", get("lan", "192.0.2.1", 80) is None)
    ok("rollt von selbst zurück", until(lambda: get("lan", "192.0.2.1", 80) == "203.0.113.20", 40))

    # LAN-Adresse ändern: neue Adresse, neu anmelden, bestätigen
    lan = dict(base, interface="lan0", mode="static", address="10.7.0.1/24")
    c = mk(fest, lan)
    ok("LAN-Adresse ohne passenden DHCP-Bereich abgelehnt", api("api/apply", c)[0] == 400)
    c["services"][0].update(start="10.7.0.100", end="10.7.0.120")
    api("api/apply", c, 6); host = "10.7.0.1"
    ns("lan", f"ip addr add 10.7.0.2/24 dev {PFX}lan0"); ns("lan", "ip route replace default via 10.7.0.1")
    ok("Oberfläche unter der neuen LAN-Adresse", until(login, 10))
    ok("dort bestätigt", api("api/confirm", {})[0] == 200)
    ok("LAN geht aus dem neuen Netz hinaus", get("lan", "192.0.2.1", 80) == "203.0.113.20")
    c = mk(fest, dict(lan, address="10.0.0.1/24")); api("api/apply", c, 6); host = "10.0.0.1"
    ok("und zurück", until(login, 10) and api("api/confirm", {})[0] == 200); ns("lan", "ip route replace default via 10.0.0.1")
    lan["address"] = "10.0.0.1/24"

    # PPPoE auf VLAN 7
    if sh("unshare -n true; test -e /dev/ppp || mknod /dev/ppp c 108 0; modprobe pppoe; grep -q PPPoE /proc/net/protocols || test -e /proc/net/pppoe", False).returncode:
        print("ÜBERSPRUNGEN  PPPoE: Kernel dieses Rechners kann kein PPPoE")
    else:
        pw = 'ge"heim\\ #1$(id)'
        os.makedirs("/etc/ppp", exist_ok=True)
        esc = pw.replace("\\", "\\\\").replace('"', '\\"')
        open("/etc/ppp/chap-secrets", "a").write(f'"0012#0001@anbieter.example" * "{esc}" *\n')
        open(d + "/server.opt", "w").write("auth\nrequire-chap\nms-dns 203.0.113.1\nmtu 1492\nmru 1492\nlcp-echo-interval 2\nlcp-echo-failure 3\nlogfile " + d + "/server.log\n")
        ns("isp", f"ip link add link {I} name {I}.7 type vlan id 7"); ns("isp", f"ip link set {I}.7 up")
        def server(): return bg("isp", "pppoe-server", "-F", "-k", "-I", I + ".7", "-L", "100.64.0.1", "-R", "100.64.0.50", "-O", d + "/server.opt")
        srv = server()
        pp = dict(base, mode="pppoe", user="0012#0001@anbieter.example", password=pw, vlan=7)
        ok("PPPoE eingeschaltet", put(mk(pp, lan)) is True)
        up = until(lambda: link().get("up")); ok("Einwahl steht", up, str(link()) + open(d + "/log").read()[-1500:])
        ok("Adresse und Gegenstelle", link()["address"] == "100.64.0.50/32" and link()["gateway"] == "100.64.0.1", link())
        ok("LAN erreicht das Internet über die Einwahl", get("lan", "192.0.2.1", 80) == "100.64.0.50", look("ip a; ip r"))
        ok("DNS-Server aus der Einwahl", until(lambda: dns("10.0.0.1", "example.test") == "198.51.100.7", 6), link())
        ns("lan", "ip route flush cache"); big = ns("fw", f"ip link show {PPP}").stdout
        ok("MTU 1492", "mtu 1492" in big)
        ok("von außen ist alles zu", ns("isp", "timeout 2 bash -c '</dev/tcp/100.64.0.50/8443'", False).returncode != 0)
        s = json.dumps(api("api/state")[2]); ok("Passwort steht in keiner Antwort", "ge\\\\\\\"heim" not in s and "heim\\\\" not in s and "ge\\\"heim" not in s)
        ok("Passwort steht nicht in der Prozessliste", "heim" not in sh("ps axww -o args | grep [p]ppd", False).stdout and oct(os.stat("/run/tidegate/links/wan0.conf").st_mode)[-3:] == "600")
        q = mk(dict(pp, password="", mtu=1480), lan); ok("leeres Passwortfeld behält das alte", put(q) is True and until(lambda: link()["up"]) and "mtu 1480" in ns("fw", f"ip link show {PPP}").stdout, link())
        sh("pkill -9 -x pppd"); srv.kill(); sh(f"ip netns pids {PFX}isp | xargs -r ps -o pid=,comm= -p | awk '/pppoe-server|pppoe$/{{print $1}}' | xargs -r kill -9", False)
        ok("Abbruch wird erkannt", until(lambda: not link()["up"], 15), link())
        ok("Meldung nennt Modem und VLAN", until(lambda: "VLAN" in link()["error"], 60), str(link()) + open(d + "/log").read()[-800:])
        srv = server(); ok("wählt sich von selbst neu ein", until(lambda: link()["up"] and get("lan", "192.0.2.1", 80) == link()["address"].split("/")[0], 90), link())
        ok("falsches Passwort wird erklärt", put(mk(dict(pp, password="falsch"), lan)) is True and until(lambda: "Benutzername oder Passwort" in link()["error"], 40), str(link()) + open(d + "/log").read()[-1500:])
        # Einwahl als SD-WAN-Anschluss
        q = mk(pp, lan); q["sdwan"] = dict(enabled=True, mode="failover", checks=["192.0.2.1"], policies=[], uplinks=[dict(name="DSL", interface="wan0", gateway="", weight=1)])
        ok("SD-WAN über PPPoE", put(q) is True and until(lambda: link()["up"]) and until(lambda: (lambda u: u["interface"] == "wan0" and u["up"] and u["active"])(api("api/state")[2]["uplinks"][0]), 40), api("api/state")[2]["uplinks"])
        ok("Verkehr läuft über SD-WAN und Einwahl", until(lambda: (get("lan", "192.0.2.1", 80) or "").startswith("100.64.0.5"), 10))
        api("api/reconnect", {"interface": "wan0"}); ok("SD-WAN überlebt das Neuverbinden", until(lambda: link()["up"] and get("lan", "192.0.2.1", 80), 60), look("ip rule; ip r; ip r s t 100"))
        # Gegenstelle vergibt Adressen aus unserem LAN (TG-04)
        srv.kill(); sh("pkill -9 -x pppd"); sh(f"ip netns pids {PFX}isp | xargs -r ps -o pid=,comm= -p | awk '/pppoe-server|pppoe$/{{print $1}}' | xargs -r kill -9", False)
        ok("Abbruch vor dem Konflikt", until(lambda: not link()["up"], 15))
        srv = bg("isp", "pppoe-server", "-F", "-k", "-I", I + ".7", "-L", "10.0.0.77", "-R", "10.0.0.50", "-O", d + "/server.opt")
        ok("Adresse aus dem eigenen LAN wird abgelehnt", until(lambda: "überschneidet" in link()["error"], 90), link())
        ok("und bleibt nicht im Kernel", "10.0.0.50" not in look("ip a; ip r") and "10.0.0.77" not in look("ip r") and get("fw", "10.0.0.2", 8080) == "10.0.0.1", look("ip a; ip r"))
        ok("PPPoE wieder aus", put(mk(lan)) is True and until(lambda: ns("fw", f"ip link show {PPP}", False).returncode != 0 and ns("fw", "ip link show wan0.7", False).returncode != 0, 5))
    ok("WAN wieder beim System, nichts bleibt liegen", put(mk(lan)) is True and "default" not in ns("fw", "ip route").stdout and "inet " not in ns("fw", "ip addr show wan0").stdout and "mtu 1500" in ns("fw", "ip link show wan0").stdout)
    if bad: print(open(d + "/log").read()[-3000:])
finally:
    clean()
print("Alles in Ordnung" if not bad else f"{bad} Fehler")
sys.exit(bad > 0)
