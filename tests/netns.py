#!/usr/bin/env python3
"""Integrationstest: echter Verkehr durch drei Netzwerk-Namespaces.

  wan-Client 203.0.113.2 --- [ Firewall .1 | 10.0.0.1 ] --- 10.0.0.2 lan-Client

Aufruf als root im Projektordner: python3 tests/netns.py
Verändert das Netz des Hosts nicht."""
import json, os, shutil, subprocess, sys, tempfile, time

PFX = "hwt"
BIN = os.path.abspath("tidegate")
bad = 0
CAPS = "-all," + ",".join("+" + c[4:].lower() for l in open("deploy/tidegate.service") if l.startswith("CapabilityBoundingSet=") for c in l.strip().split("=")[1].split())

def sh(c, check=True):
    return subprocess.run(c, shell=True, check=check, capture_output=True, text=True)
def ns(n, c, check=True): return sh(f"ip netns exec {PFX}{n} {c}", check)
def ok(name, cond):
    global bad
    bad += not cond
    print(("OK      " if cond else "FEHLER  ") + name)

SRV = ("import socket,sys\ns=socket.create_server(('0.0.0.0',int(sys.argv[1])))\n"
       "while 1:\n c,a=s.accept();c.sendall(a[0].encode());c.close()")
def get(n, ip, port):
    """Verbindet und gibt die Quelladresse zurück, die der Server sieht."""
    r = ns(n, f"""python3 -c "import socket;s=socket.create_connection(('{ip}',{port}),1);s.settimeout(1);print(s.recv(99).decode())" """, False)
    return r.stdout.strip() or None

API = r'''
import sys,json,http.client,ssl
c=http.client.HTTPSConnection("10.0.0.1",8443,timeout=float(sys.argv[4]),context=ssl._create_unverified_context())
p,ck,extra=sys.argv[1],sys.argv[2],json.loads(sys.argv[3]);b=sys.stdin.read()
c.request("POST" if b else "GET","/"+p,b or None,{"Cookie":ck,**extra})
r=c.getresponse();print(json.dumps([r.status,r.getheader("Set-Cookie"),r.read().decode()]))
'''
cookie = ""
def api(path, body=None, where="lan", extra=None, ck=None, wait=15):
    r = subprocess.run(["ip", "netns", "exec", PFX + where, "python3", "-c", API, path, cookie if ck is None else ck, json.dumps(extra or {}), str(wait)],
                       input="" if body is None else json.dumps(body), capture_output=True, text=True)
    if r.returncode: return (0, None, None)
    s, c, t = json.loads(r.stdout)
    if s == 403 and "reauth" in t: # der Test dauert auf langsamen Rechnern länger als 15 Minuten
        if api("api/reauth", {"password": "nur-fuer-den-test"}, where)[0] == 200: return api(path, body, where, extra, ck, wait)
    return s, c, (json.loads(t) if t[:1] in "{[" and t else t)

procs = []
def clean():
    for p in procs: p.kill()
    for n in ("wan", "fw", "lan", "w2"): sh(f"ip netns pids {PFX}{n} | xargs -r kill -9", False)
    for n in ("wan", "fw", "lan", "w2"): sh(f"ip netns del {PFX}{n}", False)
clean()
try:
    for n in ("wan", "fw", "lan"):
        sh(f"ip netns add {PFX}{n}"); ns(n, "ip link set lo up")
    for n, cl, gw in (("wan", "203.0.113.2/24", "203.0.113.1/24"), ("lan", "10.0.0.2/24", "10.0.0.1/24")):
        sh(f"ip link add {PFX}{n}0 netns {PFX}{n} type veth peer name {n}0 netns {PFX}fw")
        ns(n, f"ip addr add {cl} dev {PFX}{n}0"); ns(n, f"ip link set {PFX}{n}0 up")
        ns("fw", f"ip addr add {gw} dev {n}0"); ns("fw", f"ip link set {n}0 up")
        ns(n, f"ip route add default via {gw.split('/')[0]}")
    for n, port in (("wan", 80), ("wan", 81), ("lan", 8080), ("lan", 9999), ("fw", 7000)):
        procs.append(subprocess.Popen(["ip", "netns", "exec", PFX + n, "python3", "-c", SRV, str(port)]))
    for n, port in (("wan", 80), ("wan", 81), ("lan", 8080), ("lan", 9999), ("fw", 7000)):
        for _ in range(50): # warten, bis die Testserver bereit sind
            if get(n, "127.0.0.1", port): break
            time.sleep(.2)
    d = tempfile.mkdtemp()
    sh(f"{BIN} -dir {d} init wan0 lan0")
    subprocess.run([BIN, "-dir", d, "passwd"], input="nur-fuer-den-test\n", text=True, check=True, stderr=subprocess.DEVNULL)
    log = open(d + "/log", "w")
    if subprocess.run(["id", "tidegate-web"], capture_output=True).returncode: sh("useradd --system --user-group --no-create-home --shell /usr/sbin/nologin tidegate-web")
    WEB = "tidegate-web"
    os.chmod(d, 0o711); os.makedirs(d + "/web"); shutil.chown(d + "/web", WEB, WEB); os.chmod(d + "/web", 0o700)
    def serve():
        # dieselben Rechte wie im systemd-Dienst
        p = subprocess.Popen(["ip", "netns", "exec", PFX + "fw", "setpriv", "--groups", "0," + str(__import__("grp").getgrnam("tidegate-web").gr_gid), "--no-new-privs", "--bounding-set", CAPS, BIN, "-dir", d, "-sock", d + "/run/core.sock", "-confirm", "4s", "serve"], stderr=log)
        procs.append(p)
        # Webprozess als fremder Benutzer ohne Rechte, wie im systemd-Dienst
        w = subprocess.Popen(["ip", "netns", "exec", PFX + "fw", "setpriv", "--reuid", WEB, "--regid", WEB, "--clear-groups", "--bounding-set=-all", "--no-new-privs", BIN, "-dir", "/nirgends", "-sock", d + "/run/core.sock", "-webdir", d + "/web", "web"], stderr=log)
        procs.append(w)
        for _ in range(50): # bis beide Prozesse antworten oder der Kern sich beendet
            time.sleep(.2)
            if p.poll() is not None or api("api/ping")[0] == 200: break
        return p
    fw = serve()

    ok("LAN erreicht WAN, Quelle ist per NAT ersetzt", get("lan", "203.0.113.2", 80) == "203.0.113.1")
    ns("wan", "ip route replace 10.0.0.0/24 via 203.0.113.1")
    ok("WAN erreicht LAN nicht", get("wan", "10.0.0.2", 8080) is None)
    ok("WAN erreicht Weboberfläche nicht", ns("wan", "timeout 2 bash -c '</dev/tcp/203.0.113.1/8443'", False).returncode != 0)
    ok("Dienst auf der Firewall ist auch aus dem LAN zu", get("lan", "10.0.0.1", 7000) is None)

    ok("API ohne Anmeldung gesperrt", api("api/state")[0] == 401)
    ok("falsches Passwort abgelehnt", api("api/login", {"password": "falsch"})[0] == 403)
    s, c, _ = api("api/login", {"password": "nur-fuer-den-test"})
    ok("Anmeldung", s == 200)
    cookie = c.split(";")[0]
    st = api("api/state")[2]; cfg = st["config"]
    ok("Zähler zählt Treffer", st["counters"]["lanout"]["packets"] >= 1)
    ok("fremde Herkunft (CSRF) abgelehnt", api("api/apply", cfg, extra={"Origin": "https://boese.example", "Sec-Fetch-Site": "cross-site"})[0] == 403)

    new = json.loads(json.dumps(cfg))
    new["rules"].insert(0, dict(id="b81", enabled=True, action="reject", source="lannetz", destination="", protocol="tcp", ports="81", log=True, comment="81 zu", **{"from": "lan"}, to="wan"))
    new["aliases"] = [dict(name="lannetz", addresses=["10.0.0.0/24", "10.0.0.2"])]
    new["portForwards"] = [dict(id="web", enabled=True, source="", protocol="tcp", port=8000, targetIP="10.0.0.2", targetPort=8080, comment="", **{"from": "wan"})]
    ok("vor der Änderung ist Port 81 offen", get("lan", "203.0.113.2", 81) is not None)
    ok("Änderung angewendet", api("api/apply", new)[0] == 200)
    ok("bestätigt", api("api/confirm", {})[0] == 200)
    time.sleep(4.5)
    ok("Regel sperrt Port 81", get("lan", "203.0.113.2", 81) is None)
    ok("Port 80 geht weiter", get("lan", "203.0.113.2", 80) is not None)
    ok("Portfreigabe erreicht den LAN-Rechner", get("wan", "203.0.113.1", 8000) == "203.0.113.2")
    ok("Ziel der Portfreigabe ist direkt weiter gesperrt", get("wan", "10.0.0.2", 8080) is None)
    ok("anderer LAN-Port bleibt zu", get("wan", "203.0.113.1", 9999) is None)

    out = json.loads(json.dumps(new))
    out["zones"][0]["management"], out["zones"][1]["management"] = True, False
    api("api/apply", out)
    ok("ausgesperrt: LAN kommt nicht mehr an die Oberfläche", api("api/state", wait=2)[0] == 0)
    time.sleep(4)
    ok("automatisch zurückgerollt", api("api/state")[0] == 200 and api("api/state")[2]["config"] == new)

    v = json.loads(json.dumps(new))
    v["vlans"] = [dict(parent="lan0", id=20, address="10.0.20.1/24")]
    v["zones"].append(dict(name="gast", interfaces=["lan0.20"], management=False, masquerade=False))
    v["rules"].append(dict(id="gast", enabled=True, action="accept", source="", destination="", protocol="any", ports="", log=False, comment="", **{"from": "gast"}, to="wan"))
    r = api("api/apply", v)
    if "not supported" in str(r[2]).lower() or "unknown device type" in str(r[2]).lower():
        print("ÜBERSPRUNGEN  VLAN: Kernel dieses Rechners kann keine VLANs")
        ok("nach VLAN-Fehler gilt der alte Stand", api("api/state")[2]["config"] == new)
    else:
        ok("VLAN angelegt", r[0] == 200); api("api/confirm", {})
        ns("lan", f"ip link add link {PFX}lan0 name v20 type vlan id 20"); ns("lan", "ip addr add 10.0.20.2/24 dev v20"); ns("lan", "ip link set v20 up")
        ns("lan", "ip route add 203.0.113.0/24 via 10.0.20.1")
        ok("Gast-VLAN erreicht WAN", get("lan", "203.0.113.2", 80) == "203.0.113.1")
        ns("lan", "ip route del 203.0.113.0/24")
        api("api/apply", new); api("api/confirm", {})
        ok("VLAN wieder entfernt", ns("fw", "ip link show lan0.20", False).returncode != 0)

    # Gefälschte Absender: Die Regel erlaubt LAN-Adressen aus jeder Zone
    sp = json.loads(json.dumps(new))
    sp["rules"].insert(0, dict(id="spf", enabled=True, action="accept", source="10.0.0.0/24", destination="", protocol="udp", ports="5555", log=False, comment="", **{"from": "any"}, to="lan"))
    api("api/apply", sp); api("api/confirm", {})
    ns("wan", "ip addr add 10.0.0.77/32 dev lo"); ns("wan", "ip route replace 10.0.0.2/32 via 203.0.113.1")
    def udp(src):
        p = subprocess.Popen(["ip", "netns", "exec", PFX + "lan", "python3", "-c", "import socket;s=socket.socket(2,2);s.bind(('0.0.0.0',5555));s.settimeout(3);print(s.recv(9).decode())"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True); time.sleep(1.5)
        ns("wan", f"""python3 -c "import socket;s=socket.socket(2,2);s.bind(('{src}',0));s.sendto(b'hallo',('10.0.0.2',5555))" """)
        return p.communicate()[0].strip()
    ok("gefälschte LAN-Adresse aus dem WAN wird verworfen", udp("10.0.0.77") == "")
    sp["rules"][0]["source"] = ""; api("api/apply", sp); api("api/confirm", {})
    ok("Gegenprobe: echte Adresse kommt durch", udp("203.0.113.2") == "hallo")
    ns("wan", "ip addr del 10.0.0.77/32 dev lo"); ns("wan", "ip route del 10.0.0.2/32")
    ok("fremder Benutzer kommt nicht an den Kern", b"200" not in subprocess.run(["setpriv", "--reuid=65534", "--clear-groups", "python3", "-c", f"import socket;s=socket.socket(1);s.connect('{d}/run/core.sock');s.send(b'GET /api/ping HTTP/1.0\\r\\n\\r\\n');print(s.recv(80))"], capture_output=True).stdout)
    api("api/apply", new); api("api/confirm", {})

    # DHCP und DNS
    procs.append(subprocess.Popen(["ip", "netns", "exec", PFX + "wan", "dnsmasq", "-k", "--conf-file=/dev/null", "--pid-file=", "--no-resolv", "--no-hosts", "--address=/example.test/198.51.100.7"], stderr=subprocess.DEVNULL))
    def dns(n, server, name):
        code = ("import socket,struct,sys\nq=b'\\x12\\x34\\x01\\x00\\x00\\x01'+bytes(6)+b''.join(bytes([len(p)])+p.encode() for p in '%s'.split('.'))+b'\\0\\0\\1\\0\\1'\n"
                "s=socket.socket(2,2);s.settimeout(2);s.sendto(q,('%s',53));r=s.recv(999)\nprint(socket.inet_ntoa(r[-4:]) if r[7] else 'leer')") % (name, server)
        r = subprocess.run(["ip", "netns", "exec", PFX + n, "python3", "-c", code], capture_output=True, text=True)
        return r.stdout.strip() or None
    def put(c):
        r = api("api/apply", c)
        return r[0] == 200 and api("api/confirm", {})[0] == 200 or r[2]
    sv = json.loads(json.dumps(new))
    sv["services"] = [dict(interface="lan0", dhcp=True, start="10.0.0.100", end="10.0.0.120", hours=1)]
    sv["dns"] = dict(domain="heim", upstreams=["203.0.113.2"])
    sv["hosts"] = [dict(name="nas", ip="10.0.0.50", mac="")]
    ok("DNS ist vorher zu", dns("lan", "10.0.0.1", "nas.heim") is None)
    ok("DHCP/DNS eingeschaltet", put(sv) is True)
    lease = lambda: (lambda r: r.stdout + r.stderr)(ns("lan", f"busybox udhcpc -i {PFX}lan0 -n -q -t 3 -s /bin/true", False))
    ok("DHCP vergibt eine Adresse aus dem Bereich", "lease of 10.0.0.1" in lease())
    l = api("api/state")[2]["leases"]
    ok("Gerät steht in der Liste", len(l) == 1 and 100 <= int(l[0]["ip"].split(".")[3]) <= 120)
    ok("DNS kennt feste Geräte", dns("lan", "10.0.0.1", "nas.heim") == "10.0.0.50")
    ok("DNS kennt Tidegate", dns("lan", "10.0.0.1", "tidegate.heim") == "10.0.0.1")
    ok("DNS fragt den Server im Internet", dns("lan", "10.0.0.1", "example.test") == "198.51.100.7")
    ok("DNS ist von außen zu", dns("wan", "203.0.113.1", "nas.heim") is None)
    sv["hosts"].append(dict(name="tablet", ip="10.0.0.77", mac=l[0]["mac"]))
    ok("feste Zuordnung gespeichert", put(sv) is True)
    ok("Gerät bekommt seine feste Adresse", "lease of 10.0.0.77" in lease())
    pid = sh("pgrep -f 'dnsmasq --keep-in-foreground'").stdout.split()[0]
    sh("kill -9 " + pid); time.sleep(3.2)
    ok("DNS kommt nach einem Absturz von selbst wieder", dns("lan", "10.0.0.1", "nas.heim") == "10.0.0.50")
    b = json.loads(json.dumps(sv)); b["services"][0]["end"] = "10.0.9.9"
    ok("falscher DHCP-Bereich wird abgelehnt", api("api/apply", b)[0] == 400)

    # VPN: Der Client sitzt im WAN
    k = api("api/wgkeys", {})[2]
    vp = json.loads(json.dumps(sv))
    vp["wireguard"] = dict(enabled=True, address="10.9.0.1/24", port=51820, endpoint="", peers=[dict(name="Handy", publicKey=k["public"], address="10.9.0.2", enabled=True)])
    vp["zones"].append(dict(name="vpn", interfaces=["wg0"], management=False, masquerade=False))
    vp["rules"].append(dict(id="vpnlan", enabled=True, action="accept", source="", destination="", protocol="any", ports="", log=False, comment="", **{"from": "vpn"}, to="lan"))
    vp["services"].append(dict(interface="wg0", dhcp=False, start="", end="", hours=0))
    r = put(vp)
    if r is not True and "device type" in str(r).lower():
        print("ÜBERSPRUNGEN  VPN: weder Kernelmodul noch wireguard-go vorhanden")
    else:
        ok("VPN eingeschaltet", r is True)
        pub = api("api/state")[2]["vpn"]["publicKey"]
        if ns("wan", "ip link add wgc0 type wireguard", False).returncode:
            subprocess.run(["ip", "netns", "exec", PFX + "wan", "wireguard-go", "wgc0"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(.5)
        conf = f"[Interface]\nPrivateKey = {k['private']}\n[Peer]\nPublicKey = {pub}\nEndpoint = 203.0.113.1:51820\nAllowedIPs = 10.9.0.0/24, 10.0.0.0/24\n"
        subprocess.run(["ip", "netns", "exec", PFX + "wan", "wg", "setconf", "wgc0", "/dev/stdin"], input=conf, text=True, check=True)
        ns("wan", "ip addr add 10.9.0.2/24 dev wgc0"); ns("wan", "ip link set wgc0 up"); ns("wan", "ip route replace 10.0.0.0/24 dev wgc0")
        ok("VPN-Gerät erreicht das LAN durch den Tunnel", get("wan", "10.0.0.2", 8080) == "10.9.0.2")
        ok("VPN-Gerät kann DNS nutzen", dns("wan", "10.9.0.1", "nas.heim") == "10.0.0.50")
        ok("VPN-Gerät kommt nicht an die Verwaltung", ns("wan", "timeout 2 bash -c '</dev/tcp/10.9.0.1/8443'", False).returncode != 0)
        s = api("api/state")[2]
        p = s["vpn"]["peers"].get(k["public"], {})
        ok("Status zeigt letzten Kontakt und Datenmenge", p.get("handshake", 0) > 0 and p.get("received", 0) > 0)
        ok("private Schlüssel stehen in keiner Antwort", k["private"] not in json.dumps(s) and open(d + "/wg.key").read().strip() not in json.dumps(s))
        vp["wireguard"]["peers"][0]["enabled"] = False
        put(vp); time.sleep(.3)
        ok("gesperrtes VPN-Gerät kommt nicht mehr durch", get("wan", "10.0.0.2", 8080) is None)
        ok("VPN lässt sich ausschalten", put(sv) is True and ns("fw", "ip link show wg0", False).returncode != 0)
    ns("wan", "ip route replace 10.0.0.0/24 via 203.0.113.1")

    def rule(i, f, t): return dict(id=i, enabled=True, action="accept", source="", destination="", protocol="any", ports="", log=False, comment="", **{"from": f}, to=t)
    # Hairpin: Die Portfreigabe geht auch aus dem LAN über die öffentliche Adresse
    ok("Portfreigabe funktioniert auch aus dem LAN", get("lan", "203.0.113.1", 8000) == "10.0.0.1")
    ok("LAN-Adresse der Firewall bleibt davon unberührt", get("lan", "10.0.0.1", 8000) is None)

    # Live-Ansicht
    get("wan", "203.0.113.1", 4444); get("lan", "203.0.113.2", 81); time.sleep(1.5)
    ev = api("api/live")[2]; ev = json.loads(ev) if isinstance(ev, str) else ev
    ok("Live-Ansicht zeigt gesperrtes Paket ohne Regel", any(e["port"] == 4444 and e["src"] == "203.0.113.2" and e["in"] == "wan0" and e["rule"] == "" for e in ev))
    ok("Live-Ansicht nennt die sperrende Regel", any(e["port"] == 81 and e["rule"] == "b81" and e["action"] == "reject" and e["out"] == "wan0" for e in ev))

    # Blocklisten (Liste liegt schon im Zwischenspeicher)
    import hashlib
    url = "https://listen.example/a.txt"; os.makedirs(d + "/blocklists", exist_ok=True)
    open(f"{d}/blocklists/{hashlib.sha256(url.encode()).hexdigest()[:16]}.txt", "w").write("example.test\n")
    bl = json.loads(json.dumps(sv)); bl["dns"].update(block=True, blockLists=[url], allow=[])
    ok("Blockliste eingeschaltet", put(bl) is True and api("api/state")[2]["block"]["domains"] == 1)
    ok("gesperrte Domain wird nicht aufgelöst", dns("lan", "10.0.0.1", "example.test") in ("leer", None))
    ok("eigene Geräte gehen weiter", dns("lan", "10.0.0.1", "nas.heim") == "10.0.0.50")
    bl["dns"]["allow"] = ["example.test"]; put(bl)
    ok("Ausnahme hebt die Sperre auf", dns("lan", "10.0.0.1", "example.test") == "198.51.100.7")

    # IPv6
    if not os.path.exists("/proc/net/if_inet6"):
        print("ÜBERSPRUNGEN  IPv6: auf diesem Rechner abgeschaltet")
        x = json.loads(json.dumps(sv)); x["ipv6"] = dict(enabled=True, nat=True); x["services"][0]["address6"] = "fd12:3456:789a:1::1/64"
        r = api("api/apply", x)
        ok("IPv6 ohne Unterstützung wird sauber abgelehnt", r[0] == 400 and get("lan", "203.0.113.2", 80) is not None)
        json.dump(x, open(d + "/v6.json", "w"))
    else:
        SRV6 = SRV.replace("('0.0.0.0',int(sys.argv[1]))", "('::',int(sys.argv[1])),family=socket.AF_INET6")
        ns("wan", f"ip -6 addr add fd99::2/64 dev {PFX}wan0 nodad"); ns("fw", "ip -6 addr add fd99::1/64 dev wan0 nodad"); ns("wan", "ip -6 route add fd12::/16 via fd99::1")
        procs.append(subprocess.Popen(["ip", "netns", "exec", PFX + "wan", "python3", "-c", SRV6, "8086"])); procs.append(subprocess.Popen(["ip", "netns", "exec", PFX + "lan", "python3", "-c", SRV6, "8086"]))
        v6 = json.loads(json.dumps(sv)); v6["ipv6"] = dict(enabled=True, nat=False); v6["services"][0]["address6"] = "fd12:3456:789a:1::1/64"
        ok("IPv6 eingeschaltet", put(v6) is True)
        a6 = ""
        for _ in range(20):
            time.sleep(1); a6 = next((x.split()[1].split("/")[0] for x in ns("lan", f"ip -6 -o addr show dev {PFX}lan0 scope global").stdout.replace("inet6", "\n6").split("\n") if "fd12" in x), "")
            if a6 and "tentative" not in ns("lan", f"ip -6 addr show dev {PFX}lan0").stdout: break
        ok("Gerät bekommt automatisch eine IPv6-Adresse", a6.startswith("fd12:3456:789a:1:"))
        ok("LAN erreicht das Internet per IPv6", (get("lan", "fd99::2", 8086) or "").startswith("fd12:"))
        ok("LAN ist per IPv6 von außen zu", get("wan", a6, 8086) is None)
        v6["ipv6"]["nat"] = True; put(v6)
        ok("IPv6-NAT ersetzt die Quelle", get("lan", "fd99::2", 8086) == "fd99::1")
        ok("IPv6 wieder aus", put(sv) is True and get("lan", "fd99::2", 8086) is None)

    # Benachrichtigungen: Webhook zu einem Rechner im LAN
    HOOK = ("import http.server,sys\nclass H(http.server.BaseHTTPRequestHandler):\n def do_POST(s):\n  b=s.rfile.read(int(s.headers['Content-Length'])).decode();open(sys.argv[1],'a').write(b);s.send_response(200);s.end_headers()\n"
            "http.server.HTTPServer(('0.0.0.0',8095),H).serve_forever()")
    hook = d + "/hook.txt"; open(hook, "w").close()
    procs.append(subprocess.Popen(["ip", "netns", "exec", PFX + "lan", "python3", "-c", HOOK, hook], stderr=subprocess.DEVNULL)); time.sleep(1.5)
    nc = dict(email={}, webhook=dict(enabled=True, url="http://10.0.0.2:8095/x", format="json"), events=["login", "service"])
    ok("Webhook gespeichert", api("api/notify", nc)[0] == 200 and api("api/state")[2]["notify"]["config"]["webhook"]["enabled"])
    ok("Testnachricht kommt an", api("api/notify/test", {})[2] == {"webhook": ""} and "Testnachricht" in open(hook).read())
    for _ in range(5): # nach dem dritten Fehler bremst Tidegate
        while api("api/login", {"password": "falsch"})[0] == 429: time.sleep(.5)
    ok("Rateversuche werden gebremst", api("api/login", {"password": "nur-fuer-den-test"})[0] == 429)
    ns("lan", f"ip addr add 10.0.0.3/24 dev {PFX}lan0")
    other = ("import http.client,ssl,json;c=http.client.HTTPSConnection('10.0.0.1',8443,timeout=15,context=ssl._create_unverified_context(),source_address=('10.0.0.3',0));"
             "c.request('POST','/api/login',json.dumps(dict(password='nur-fuer-den-test')));print(c.getresponse().status)")
    ok("andere Geräte können sich weiter anmelden", subprocess.run(["ip", "netns", "exec", PFX + "lan", "python3", "-c", other], capture_output=True, text=True).stdout.strip() == "200")
    ns("lan", f"ip addr del 10.0.0.3/24 dev {PFX}lan0")
    while api("api/login", {"password": "nur-fuer-den-test"})[0] == 429: time.sleep(.5)
    for _ in range(20):
        if "Falsche Anmeldungen" in open(hook).read(): break
        time.sleep(.5)
    ok("falsche Anmeldungen werden gemeldet", open(hook).read().count('"event":"login"') == 1)
    ok("Benachrichtigungen ohne Anmeldung nicht änderbar", api("api/notify", nc, ck="")[0] == 401)

    # Backup und Versionen
    ok("Backup braucht das Passwort der Oberfläche", api("api/backup", {"password": "backup-passwort-1"})[0] == 403)
    f = api("api/backup", {"password": "backup-passwort-1", "login": "nur-fuer-den-test"})[2]
    old = open(d + "/wg.key").read()
    ok("Backup ist verschlüsselt", "wg.key" not in json.dumps(f) and api("api/restore", dict(password="falsch-falsch-falsch", file=f))[0] == 400)
    open(d + "/wg.key", "w").write(json.loads(json.dumps(api("api/wgkeys", {})[2]))["private"] + "\n")
    ok("Backup zurückgespielt", api("api/restore", dict(password="backup-passwort-1", file=f))[0] == 200 and api("api/confirm", {})[0] == 200 and open(d + "/wg.key").read() == old)
    h = api("api/state")[2]["history"]
    ok("ältere Versionen sind abrufbar", len(h) > 3 and api("api/history/" + h[1])[0] == 200 and api("api/history/..%2fauth.json")[0] == 404)

    # Zweiter Faktor
    import base64, hmac, struct
    def code(sec, off=0):
        x = hmac.new(sec, struct.pack(">Q", int(time.time()) // 30 + off), "sha1").digest(); o = x[-1] & 15
        return "%06d" % ((struct.unpack(">I", x[o:o + 4])[0] & 0x7fffffff) % 10**6)
    pw = "nur-fuer-den-test"
    sec = base64.b32decode(api("api/totp/start", {})[2]["secret"])
    if time.time() % 30 > 12: time.sleep(30 - time.time() % 30) # beide Codes brauchen denselben Zeitschritt
    s, ck, r = api("api/totp/enable", dict(password=pw, code=code(sec, -1)))
    ok("zweiter Faktor eingeschaltet", s == 200)
    if s != 200: print("       ", s, r)
    ok("alte Sitzungen sind abgemeldet", api("api/state")[0] == 401)
    r = api("api/login", {"password": pw})
    ok("Passwort allein reicht nicht mehr", r[0] == 403 and r[2]["needCode"])
    c1 = code(sec); s, ck, _ = api("api/login", {"password": pw, "code": c1})
    ok("Anmeldung mit Code", s == 200); cookie = ck.split(";")[0]
    ok("derselbe Code geht kein zweites Mal", api("api/login", {"password": pw, "code": c1})[0] == 403)
    sh(f"{BIN} -dir {d} 2fa-off"); s, ck, _ = api("api/login", {"password": pw})
    ok("Notausgang 2fa-off", s == 200); cookie = ck.split(";")[0]
    s, ck, _ = api("api/password", dict(password=pw, new="ein-neues-passwort"))
    ok("Passwort geändert", s == 200 and api("api/login", {"password": pw})[0] == 403); cookie = ck.split(";")[0]

    # OpenVPN: Der Client sitzt im WAN
    ov = json.loads(json.dumps(sv))
    ov["openvpn"] = dict(enabled=True, address="10.8.0.1/24", proto="udp", port=1194, endpoint="", clients=[dict(id="laptop1", name="Laptop", address="10.8.0.5", enabled=True)])
    ov["zones"].append(dict(name="ovpn", interfaces=["ovpn0"], management=False, masquerade=False))
    ov["rules"].append(rule("ovlan", "ovpn", "lan"))
    ok("OpenVPN eingeschaltet", put(ov) is True)
    z = api("api/ovpncert", {"id": "laptop1"})[2]
    def client(cert, name):
        f = f"{d}/{name}.ovpn"
        open(f, "w").write("client\ndev ovc0\ndev-type tun\nproto udp4\nremote 203.0.113.1 1194\nnobind\ndisable-dco\nremote-cert-tls server\nverify-x509-name tidegate-server name\nroute 10.0.0.0 255.255.255.0\nverb 3\nconnect-retry 1 1\n"
            + "".join(f"<{t}>\n{cert[k]}</{t}>\n" for t, k in (("ca", "ca"), ("cert", "cert"), ("key", "key"), ("tls-crypt", "tlsCrypt"))))
        p = subprocess.Popen(["ip", "netns", "exec", PFX + "wan", "openvpn", "--config", f], stdout=open(f"{d}/{name}.log", "w"), stderr=subprocess.STDOUT)
        procs.append(p)
        for _ in range(60):
            time.sleep(.1)
            if "Initialization Sequence Completed" in open(f"{d}/{name}.log").read(): return p
        return p
    ns("wan", "ip route del 10.0.0.0/24")
    o = client(z, "laptop")
    ok("OpenVPN-Gerät erreicht das LAN durch den Tunnel", get("wan", "10.0.0.2", 8080) == "10.8.0.5")
    ok("OpenVPN-Gerät kommt nicht an die Verwaltung", ns("wan", "timeout 2 bash -c '</dev/tcp/10.8.0.1/8443'", False).returncode != 0)
    for _ in range(14):
        time.sleep(1); s = "laptop1" in api("api/state")[2]["vpn"]["ovpn"]
        if s: break
    ok("OpenVPN läuft ohne Root-Rechte", "nobody" in sh("ps -eo user,args | grep [o]penvpn.conf", False).stdout)
    ok("Status zeigt das OpenVPN-Gerät", s)
    o.kill(); o.wait(); time.sleep(.3)
    new = api("api/ovpncert", {"id": "laptop1"})[2]; time.sleep(1)
    o = client(z, "alt"); ok("ersetztes OpenVPN-Zertifikat gilt nicht mehr", "Completed" not in open(d + "/alt.log").read()); o.kill(); o.wait()
    o = client(new, "neu"); ok("das neue gilt", get("wan", "10.0.0.2", 8080) == "10.8.0.5"); o.kill(); o.wait(); time.sleep(.3)
    o = client(api("api/ovpncert", {"id": "fremd"})[2], "fremd")
    ok("Zertifikat ohne eingetragenes Gerät wird abgewiesen", "Completed" not in open(d + "/fremd.log").read())
    o.kill(); o.wait()

    # Standort per WireGuard: Die Gegenstelle im WAN hat das Netz 10.50.0.0/24
    k = api("api/wgkeys", {})[2]
    ww = json.loads(json.dumps(sv))
    ww["sites"] = [dict(id="buero", name="Büro", enabled=True, type="wireguard", endpoint="203.0.113.2:51821", networks=["10.50.0.0/24"], localNetworks=[], publicKey=k["public"], localID="", remoteID="", psk="")]
    ww["zones"].append(dict(name="standorte", interfaces=["wg1"], management=False, masquerade=False))
    ww["rules"] += [rule("s1", "lan", "standorte"), rule("s2", "standorte", "lan")]
    r = put(ww)
    if r is not True and "device type" in str(r).lower():
        print("ÜBERSPRUNGEN  WireGuard-Standort: weder Kernelmodul noch wireguard-go vorhanden")
    else:
        ok("WireGuard-Standort eingerichtet", r is True)
        ns("wan", "ip link del wgc0", False)
        if ns("wan", "ip link add wgs0 type wireguard", False).returncode:
            subprocess.run(["ip", "netns", "exec", PFX + "wan", "wireguard-go", "wgs0"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(.5)
        conf = f"[Interface]\nPrivateKey = {k['private']}\nListenPort = 51821\n[Peer]\nPublicKey = {api('api/state')[2]['vpn']['publicKey']}\nEndpoint = 203.0.113.1:51821\nAllowedIPs = 10.0.0.0/24\nPersistentKeepalive = 1\n"
        subprocess.run(["ip", "netns", "exec", PFX + "wan", "wg", "setconf", "wgs0", "/dev/stdin"], input=conf, text=True, check=True)
        for x in ("ip addr add 10.50.0.1/24 dev lo", "ip link set wgs0 up", "ip route replace 10.0.0.0/24 dev wgs0 src 10.50.0.1"): ns("wan", x)
        time.sleep(6)
        ok("LAN erreicht den Standort, ohne NAT", get("lan", "10.50.0.1", 80) == "10.0.0.2")
        ok("Standort erreicht das LAN", get("wan", "10.0.0.2", 8080) == "10.50.0.1")
        ok("Status zeigt den Standort als verbunden", api("api/state")[2]["vpn"]["sites"]["buero"]["up"])
        ok("Standort entfernt", put(sv) is True and "10.50" not in ns("fw", "ip route").stdout)
        ns("wan", "ip link del wgs0", False)

    # SD-WAN: zweiter Anschluss, dasselbe Ziel 192.0.2.1 ist über beide erreichbar
    sh(f"ip netns add {PFX}w2"); ns("w2", "ip link set lo up")
    sh(f"ip link add {PFX}w20 netns {PFX}w2 type veth peer name wan1 netns {PFX}fw")
    for x in (f"ip addr add 198.51.100.2/24 dev {PFX}w20", f"ip link set {PFX}w20 up", "ip addr add 192.0.2.1/32 dev lo", "ip addr add 192.0.2.77/32 dev lo"): ns("w2", x)
    ns("wan", "ip addr add 192.0.2.1/32 dev lo")
    for x in ("ip addr add 198.51.100.1/24 dev wan1", "ip link set wan1 up", "ip route add default via 203.0.113.2 dev wan0 metric 100", "ip route add default via 198.51.100.2 dev wan1 metric 200"): ns("fw", x)
    for port in (80, 81): procs.append(subprocess.Popen(["ip", "netns", "exec", PFX + "w2", "python3", "-c", SRV, str(port)]))
    A, B = "203.0.113.1", "198.51.100.1"
    sd = json.loads(json.dumps(sv))
    sd["rules"] = [x for x in sd["rules"] if x["id"] != "b81"]
    sd["zones"][0]["interfaces"].append("wan1")
    sd["sdwan"] = dict(enabled=True, mode="failover", checks=["192.0.2.1"], policies=[dict(id="p81", enabled=True, name="81 über B", source="", destination="", protocol="tcp", ports="81", uplink="wan1")],
        uplinks=[dict(name="A", interface="wan0", gateway="", weight=1), dict(name="B", interface="wan1", gateway="", weight=1)])
    ok("SD-WAN eingeschaltet", put(sd) is True)
    ok("normaler Verkehr nimmt den ersten Anschluss", get("lan", "192.0.2.1", 80) == A)
    ok("Regel lenkt Port 81 über den zweiten", get("lan", "192.0.2.1", 81) == B)
    r = ns("w2", f"""python3 -c "import socket;s=socket.create_connection(('{B}',8000),2,('192.0.2.77',0));s.settimeout(2);print(s.recv(99).decode())" """, False)
    ok("Portfreigabe über den zweiten Anschluss antwortet auf demselben Weg", r.stdout.strip() == "192.0.2.77")
    u = api("api/state")[2]["uplinks"]
    ok("Status zeigt beide Anschlüsse", [x["up"] for x in u] == [True, True] and u[0]["active"] and not u[1]["active"])
    ns("wan", f"ip link set {PFX}wan0 down")
    t = time.time()
    while get("lan", "192.0.2.1", 80) != B and time.time() - t < 25: time.sleep(.3)
    t = time.time() - t
    ok(f"Ausfall: Verkehr läuft nach {t:.0f} s über den zweiten Anschluss", t < 15)
    ns("wan", f"ip link set {PFX}wan0 up"); ns("wan", "ip route replace default via 203.0.113.1"); ns("fw", "ip route replace default via 203.0.113.2 dev wan0 metric 100"); time.sleep(14)
    ok("Anschluss kommt zurück und wird wieder benutzt", get("lan", "192.0.2.1", 80) == A)
    ns("w2", f"ip link set {PFX}w20 down"); time.sleep(12)
    ok("Regel weicht aus, wenn ihr Anschluss ausfällt", get("lan", "192.0.2.1", 81) == A)
    ns("w2", f"ip link set {PFX}w20 up"); ns("fw", "ip route replace default via 198.51.100.2 dev wan1 metric 200"); time.sleep(14)
    sd["sdwan"]["mode"] = "balance"; sd["sdwan"]["policies"] = []
    put(sd); seen = {get("lan", "192.0.2.1", 80) for _ in range(24)}
    ok("Lastverteilung nutzt beide Anschlüsse", seen == {A, B})
    log2 = json.dumps(api("api/state")[2]["audit"], ensure_ascii=False)
    ok("Protokoll nennt Ausfall und Rückkehr", "A ist ausgefallen" in log2 and "A ist wieder da" in log2)
    put(sv)
    ok("SD-WAN hinterlässt nichts", not any(x in ns("fw", "ip rule; ip route").stdout for x in ("fwmark", "suppress", "187")))

    # IPsec: Aushandlung mit einem zweiten strongSwan
    ipsec = dict(id="zentrale", name="Zentrale", enabled=True, type="ipsec", endpoint="203.0.113.2", networks=["10.60.0.0/24"], localNetworks=["10.0.0.0/24"], publicKey="", localID="tidegate", remoteID="zentrale", psk='geheim"} test 1234')
    kern = sh("unshare -n ip link add ipsec0 type xfrm if_id 42", False).returncode == 0
    def charon(n, sock):
        cf = f"{d}/{n}.strongswan"; open(cf, "w").write("charon-systemd {\n plugins { vici { socket = unix://%s } }\n journal { default = -1 }\n filelog { l { path = %s/%s.charon\n default = 1\n flush_line = yes } }\n}\n" % (sock, d, n))
        procs.append(subprocess.Popen(["ip", "netns", "exec", PFX + n, "env", "STRONGSWAN_CONF=" + cf, "charon-systemd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)); time.sleep(1.5)
    charon("wan", d + "/peer.vici")
    pc = f"{d}/peer.conf"; open(pc, "w").write("""connections { t { version = 2
 proposals = aes256gcm16-prfsha384-ecp384
 local { auth = psk
 id = zentrale
 }
 remote { auth = psk
 id = tidegate
 }
 children { n { local_ts = 10.60.0.0/24
 remote_ts = 10.0.0.0/24
 esp_proposals = aes256gcm16-ecp384
 } } } }
secrets { ike { id-1 = tidegate
 id-2 = zentrale
 secret = "geheim\\"} test 1234"
 } }
""")
    r = ns("wan", f"swanctl --load-all --noprompt --file {pc} --uri unix://{d}/peer.vici", False)
    if r.returncode: print(r.stdout, r.stderr)
    # eigene Seite: Konfiguration aus Tidegate
    json.dump(dict(json.load(open(d + "/config.json")), sites=[ipsec]), open(d + "/i.json", "w"))
    os.makedirs(d + "/i", exist_ok=True); os.rename(d + "/i.json", d + "/i/config.json")
    open(d + "/own.conf", "w").write(sh(f"{BIN} -dir {d}/i ipsec").stdout)
    charon("fw", "/var/run/charon.vici")
    if kern:
        sx = json.loads(json.dumps(sv)); sx["sites"] = [ipsec]
        sx["zones"].append(dict(name="zentrale", interfaces=["ipsec0"], management=False, masquerade=False))
        sx["rules"].append(rule("z1", "lan", "zentrale"))
        ns("wan", "ip addr add 10.60.0.1/24 dev lo")
        ok("IPsec-Standort eingerichtet", put(sx) is True)
    else:
        print("ÜBERSPRUNGEN  IPsec-Datenverkehr: Kernel dieses Rechners kann kein IPsec")
        # Eingang für die Aushandlung öffnen, sonst nur Regeln von Tidegate
        ns("fw", "nft insert rule inet tidegate input udp dport { 500, 4500 } accept")
        r = ns("fw", f"swanctl --load-all --noprompt --file {d}/own.conf", False)
        ok("strongSwan nimmt die erzeugte Konfiguration an", r.returncode == 0)
    time.sleep(3)
    ok("IPsec-Anmeldung klappt (IKE_SA steht)", "IKE_SA site-zentrale" in open(d + "/fw.charon").read() and "established" in open(d + "/fw.charon").read())
    if kern:
        ok("LAN erreicht den IPsec-Standort durch den Tunnel, ohne NAT", get("lan", "10.60.0.1", 80) == "10.0.0.2")
        ok("ohne Regel kommt der IPsec-Standort nicht ins LAN", ns("wan", """python3 -c "import socket;s=socket.create_connection(('10.0.0.2',8080),2,('10.60.0.1',0));print(s.recv(99))" """, False).returncode != 0)
        sx["rules"].append(rule("z2", "zentrale", "lan")); put(sx)
        ok("mit Regel erreicht der IPsec-Standort das LAN", "10.60.0.1" in ns("wan", """python3 -c "import socket;s=socket.create_connection(('10.0.0.2',8080),3,('10.60.0.1',0));print(s.recv(99))" """, False).stdout)
        put(sv)
    x = json.loads(json.dumps(sv)); x["sites"] = [dict(ipsec, enabled=False)]
    put(x); s = json.dumps(api("api/state")[2])
    ok("IPsec-Schlüssel verlässt die Firewall nicht", "test 1234" not in s and "test 1234" in open(d + "/config.json").read())
    x["sites"][0]["psk"] = ""; x["sites"][0]["name"] = "Neu"; put(x)
    ok("leeres Schlüsselfeld behält den alten Schlüssel", "test 1234" in open(d + "/config.json").read())
    put(sv)

    fw.kill(); fw.wait()
    ok("Regeln gelten weiter, wenn das Programm abstürzt", get("wan", "10.0.0.2", 8080) is None and get("lan", "203.0.113.2", 80) is not None)
    open(d + "/config.json", "w").write("{kaputt")
    fw = serve()
    ok("kaputte Konfiguration sperrt alles", fw.poll() not in (None, 0) and get("lan", "203.0.113.2", 80) is None)
finally:
    clean()
print("\nAlles bestanden." if not bad else f"\n{bad} Fehler.")
sys.exit(bool(bad))
