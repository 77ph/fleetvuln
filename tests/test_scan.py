"""An external scan (scan.py): what the operator's scanner saw from the internet decides reach where it covered the
port. Open wins over the host's own view; closed or filtered makes a public listener 'filtered'; anything else
changes nothing."""
import time
import unittest

from helpers import HUMAN, TempDir, make_db

from fleetvuln import config, inventory, scan
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM, loads


def nmap(addr="203.0.113.86", ports=(("tcp", 443, "open"), ("tcp", 6379, "filtered")), extra="closed",
         services="1-1000,6379", start=None):
    rows = "".join(f'<port protocol="{p}" portid="{n}"><state state="{s}" reason="x"/></port>' for p, n, s in ports)
    ex = f'<extraports state="{extra}" count="997"/>' if extra else ""
    fam = "ipv6" if ":" in addr else "ipv4"
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n'
            f'<nmaprun scanner="nmap" start="{int(start or time.time()) - 60}" version="7.98">'
            f'<scaninfo type="syn" protocol="tcp" numservices="1001" services="{services}"/>'
            f'<host><status state="up"/><address addr="{addr}" addrtype="{fam}"/>'
            f'<ports>{ex}{rows}</ports></host></nmaprun>').encode()


def host_text(listeners, addr="203.0.113.86"):
    lines = ["#fleetvuln-inventory 1", "M\thostname\tsyn-scan", "M\tmachine_id\tmid-syn-scan", "M\tos.id\tdebian",
             "M\tos.version_id\t12", f"M\taddresses\t{addr}", "M\texposure\t1"]
    lines += [f"S\ttcp\t{a}\t{p}\t{exe}\t{exe.rsplit('/', 1)[-1]}\t-\t-" for a, p, exe in listeners]
    return "\n".join(lines) + "\n"


class ParseTest(unittest.TestCase):
    def test_states(self):
        r = scan.parse_nmap(nmap(ports=(("tcp", 443, "open"), ("tcp", 6379, "filtered"), ("tcp", 8443, "open|filtered"))))
        e = r["addresses"]["203.0.113.86"]
        st = {p: scan.port_state(e, "tcp", p) for p in (443, 6379, 8443, 22, 5432)}
        # 22 is in range and unlisted: the extraports state; 5432 was not scanned; open|filtered decides nothing
        self.assertEqual(st, {443: "open", 6379: "closed", 8443: "", 22: "closed", 5432: ""})
        self.assertEqual(scan.port_state(e, "udp", 53), "")

    def test_refused(self):
        for bad in (b"<nmaprun/>",                                      # no start time
                    b"<x start='1797365244'/>",                         # not nmap
                    b"<nmaprun start='1797365244'",                     # not well-formed
                    b'<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY a "aaaa">]><nmaprun start="1797365244">&a;'
                    b"</nmaprun>"):
            with self.assertRaises(scan.ScanError):
                scan.parse_nmap(bad)


class ReachTest(unittest.TestCase):
    def setUp(self):
        self.tmp = TempDir()
        self.db = make_db(self.tmp.__enter__())
        config.apply(self.db, {"hosts": [{"id": "syn-scan"}]}, HUMAN)

    def tearDown(self):
        self.tmp.__exit__(None, None, None)

    def listeners(self):
        from fleetvuln.exposure import host_exposure
        f = self.db.one("SELECT facts FROM hosts WHERE id='syn-scan'")["facts"]
        return {x["port"]: (x["reach"], x.get("scan", "").split(" ")[0]) for x in host_exposure(f)["listeners"]}

    def test_open_and_closed(self):
        inventory.ingest_text(self.db, host_text([("0.0.0.0", 443, "/usr/sbin/nginx"),
                                                  ("0.0.0.0", 6379, "/usr/bin/redis-server"),
                                                  ("0.0.0.0", 9100, "/usr/bin/node_exporter"),
                                                  ("127.0.0.1", 22, "/usr/sbin/sshd")]), SYSTEM, host_id="syn-scan")
        res = scan.import_scan(self.db, nmap(), HUMAN)
        self.assertEqual((res["hosts"], res["unmatched"]), (["syn-scan"], []))
        self.assertEqual(self.listeners(), {443: ("public", "open"), 6379: ("filtered", "closed"),
                                            9100: ("public", ""),     # not in the scanned range
                                            22: ("loopback", "")})    # never judged

    def test_nat_forward(self):
        # the host only has a private address; the operator scans the public address NAT forwards to it
        inventory.ingest_text(self.db, host_text([("0.0.0.0", 443, "/usr/sbin/nginx")], addr="fd00::86"), SYSTEM,
                              host_id="syn-scan")
        self.assertEqual(self.listeners()[443][0], "private")
        res = scan.import_scan(self.db, nmap(addr="198.51.100.86"), HUMAN)
        self.assertEqual((res["hosts"], res["unmatched"]), ([], ["198.51.100.86"]))
        scan.import_scan(self.db, nmap(addr="198.51.100.86"), HUMAN, host="syn-scan")
        self.assertEqual(self.listeners()[443], ("public", "open"))

    def test_stale_and_older(self):
        inventory.ingest_text(self.db, host_text([("0.0.0.0", 6379, "/usr/bin/redis-server")]), SYSTEM,
                              host_id="syn-scan")
        res = scan.import_scan(self.db, nmap(start=time.time() - 40 * 86400), HUMAN)
        self.assertTrue(res["stale"])
        self.assertEqual(self.listeners()[6379], ("public", ""))
        scan.import_scan(self.db, nmap(), HUMAN)
        scan.import_scan(self.db, nmap(ports=(("tcp", 6379, "open"),), start=time.time() - 86400), HUMAN)
        self.assertEqual(self.listeners()[6379], ("filtered", "closed"))   # the older scan did not replace it

    def test_survives_inventory_and_vantage(self):
        inventory.ingest_text(self.db, host_text([("0.0.0.0", 6379, "/usr/bin/redis-server")]), SYSTEM,
                              host_id="syn-scan")
        scan.import_scan(self.db, nmap(), HUMAN)
        inventory.ingest_text(self.db, host_text([("0.0.0.0", 6379, "/usr/bin/redis-server")]), SYSTEM,
                              host_id="syn-scan")
        self.assertEqual(self.listeners()[6379], ("filtered", "closed"))
        with self.assertRaises(scan.ScanError):
            scan.import_scan(self.db, nmap(), HUMAN, vantage="internal")

    def test_finding(self):
        # nginx stays open, so the host is still internet-facing and each finding says whether it is reached
        text = host_text([("0.0.0.0", 443, "/usr/sbin/nginx"), ("0.0.0.0", 6379, "/usr/bin/redis-server")]).replace(
            "\t-\t-\n", "\tredis-server\tredis\n") + "A\tredis\toff\t/usr/bin/redis-server\tno-password\n"
        inventory.ingest_text(self.db, text, SYSTEM, host_id="syn-scan")
        runner.correlate(self.db, log=lambda m: None)

        def reach():
            r = self.db.one("SELECT explanation FROM findings WHERE vuln_id='FV-EXPOSURE-REDIS'")
            return loads(r["explanation"])["reachability"]
        self.assertEqual(reach()["state"], "reachable")
        scan.import_scan(self.db, nmap(), HUMAN)
        runner.correlate(self.db, log=lambda m: None)
        self.assertEqual(reach()["state"], "unreachable")
        self.assertIn("an external scan from the internet on", reach()["why"])


if __name__ == "__main__":
    unittest.main()
