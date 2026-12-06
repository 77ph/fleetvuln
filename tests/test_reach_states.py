"""Reachability states (docs/reachability.md): a missing fact never makes anything unreachable."""
import json
import unittest

import helpers  # noqa: F401  (puts the repository on sys.path)
from fleetvuln import policy
from fleetvuln.exposure import kernel_modules_named, COUNTS_AS_REACHABLE, STATES, reach_state

NET = {"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
LOCAL = {"cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}
ADJ = {"cvss_vector": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
NGINX = {"proto": "tcp", "address": "0.0.0.0", "port": 443, "exe": "/usr/sbin/nginx", "process": "nginx",
         "package": "nginx-core"}


def host(facts=None, label="internet", listeners=(NGINX,)):
    f = {"exposure": {"listeners": list(listeners), "addresses": ["203.0.113.41"]}}
    if facts is not None:
        f.update(facts)
    return {"id": "syn-states", "labels": json.dumps({"exposure": label}), "facts": json.dumps(f)}


def comp(name, source=None, cls="package"):
    return {"name": name, "source_name": source or name, "upstream": source or name, "class": cls, "path": None}


class ReachStatesTest(unittest.TestCase):
    def test_states(self):
        h = host()
        self.assertEqual(reach_state(h, comp("nginx-core", "nginx"), NET)[0], "reachable")
        self.assertEqual(reach_state(h, comp("libssl3", "openssl"), NET)[0], "reachable")
        self.assertEqual(reach_state(h, comp("sudo"), LOCAL)[0], "conditional")      # needs a foothold
        self.assertIn("foothold", reach_state(h, comp("sudo"), LOCAL)[1])
        self.assertEqual(reach_state(h, comp("bluez"), ADJ)[0], "conditional")
        self.assertEqual(reach_state(h, comp("linux-image", "linux", "kernel"), {"cvss_vector": None})[0],
                         "conditional")
        self.assertEqual(reach_state(h, comp("openssh-client", "openssh"), NET)[0], "unreachable")
        self.assertEqual(reach_state(h, comp("libxml2"), NET)[0], "conditional")     # parses what an app hands it
        self.assertEqual(reach_state(h, comp("bash"), NET)[0], "unreachable")
        self.assertEqual(reach_state(host(label="internal"), comp("nginx-core", "nginx"), NET)[0], "not-exposed")

    def test_kernel_subsystem(self):
        """An AV:N kernel flaw is reachable from the internet only in code that takes network input."""
        h, k = host(), comp("linux-image", "linux", "kernel")
        lead = "In the Linux kernel, the following vulnerability has been resolved:\n\n"

        def state(text):
            return reach_state(h, k, dict(NET, summary=lead + text))

        self.assertEqual(state("tcp: fix a use-after-free in tcp_v4_rcv")[0], "reachable")
        self.assertEqual(state("net: hns3: fix an overflow")[0], "reachable")
        self.assertEqual(state("ksmbd: fix an out-of-bounds read")[0], "reachable")       # remote before fs/
        st, why = state("drm/amd/display: fix a NULL dereference")
        self.assertEqual(st, "conditional")
        self.assertIn("foothold", why)
        self.assertIn("drm/amd/display", why)
        self.assertEqual(state("ext4: fix a double free")[0], "conditional")
        self.assertEqual(state("wifi: mac80211: fix a race")[0], "conditional")
        self.assertIn("adjacent", state("Bluetooth: hci_event: fix a leak")[1])
        # unknown prefix or another description format: the CVSS vector stands
        self.assertEqual(state("crypto: algif_aead - revert")[0], "reachable")
        self.assertEqual(reach_state(h, k, dict(NET, summary="A flaw in the kernel"))[0], "reachable")
        self.assertEqual(reach_state(h, k, NET)[0], "reachable")

    def test_kernel_smb_and_rdma_modules(self):
        """The SMB client is cifs, the server ksmbd; an RDMA target is its own module, not the ib_core stack under it."""
        k = comp("linux-image", "linux", "kernel")
        lead = "In the Linux kernel, the following vulnerability has been resolved:\n\n"
        client = dict(NET, summary=lead + "smb: client: validate the length of a DFS referral")
        server = dict(NET, summary=lead + "smb: server: fix a use-after-free in session setup")
        isert = dict(NET, summary=lead + "IB/isert: fix a use-after-free in the login path")
        core = dict(NET, summary=lead + "RDMA/core: fix a use-after-free in cm_id handling")
        web = host({"kmod.cifs": "absent", "kmod.ksmbd": "loadable", "kmod.ib_core": "loaded",
                    "kmod.ib_isert": "loadable"})
        self.assertEqual(reach_state(web, k, client)[0], "unreachable")
        self.assertEqual(reach_state(web, k, server)[0], "conditional")
        self.assertEqual(reach_state(web, k, isert)[0], "conditional")   # ib_core loaded is not an iSER target
        self.assertEqual(reach_state(web, k, core)[0], "reachable")
        # RTRS and RNBD are block transports over RDMA, each its own module: absent on a host without RDMA storage
        rtrs = dict(NET, summary=lead + "RDMA/rtrs-srv: fix integer underflow in process_read and process_write")
        rnbd = dict(NET, summary=lead + "block/rnbd-srv: fix a use-after-free on session close")
        nordma = host({"kmod.ib_core": "loaded", "kmod.rtrs_server": "absent", "kmod.rnbd_server": "absent"})
        self.assertEqual(reach_state(nordma, k, rtrs)[0], "unreachable")
        self.assertEqual(reach_state(nordma, k, rnbd)[0], "unreachable")
        self.assertEqual(reach_state(host({"kmod.rtrs_server": "loadable"}), k, rtrs)[0], "conditional")
        self.assertEqual(reach_state(host({"kmod.rtrs_server": "loaded"}), k, rtrs)[0], "reachable")
        self.assertEqual(kernel_modules_named(rtrs["summary"]), ("rtrs_server",))
        self.assertEqual(kernel_modules_named(lead + "RDMA/rtrs: fix the path count"), ("rtrs_core",))
        self.assertEqual(kernel_modules_named(lead + "rnbd-clt: fix a leak"), ("rnbd_client",))
        self.assertEqual(reach_state(host({"kmod.cifs": "loaded"}), k, client)[0], "reachable")
        # a bare 'smb:' may be either side: the vector stands
        self.assertEqual(reach_state(web, k, dict(NET, summary=lead + "smb: fix a leak"))[0], "reachable")

    def test_kernel_network_module(self):
        """Network code in a module the host has not loaded cannot be reached by a packet from outside."""
        k = comp("linux-image", "linux", "kernel")
        lead = "In the Linux kernel, the following vulnerability has been resolved:\n\n"
        sctp = dict(NET, summary=lead + "sctp: fix a use-after-free in sctp_sf_do_5_1D_ce")
        ceph = dict(NET, summary=lead + "libceph: fix an out-of-bounds read in the messenger")
        self.assertEqual(reach_state(host(), k, sctp)[0], "reachable")                 # no fact: the vector stands
        self.assertEqual(reach_state(host({"kmod.sctp": "loaded"}), k, sctp)[0], "reachable")
        self.assertEqual(reach_state(host({"kmod.sctp": "builtin"}), k, sctp)[0], "reachable")
        st, why = reach_state(host({"kmod.sctp": "loadable"}), k, sctp)
        self.assertEqual(st, "conditional")
        self.assertIn("not loaded", why)
        self.assertEqual(reach_state(host({"kmod.sctp": "loadable-blacklisted"}), k, sctp)[0], "conditional")
        self.assertEqual(reach_state(host({"kmod.sctp": "blocked"}), k, sctp)[0], "unreachable")
        self.assertEqual(reach_state(host({"kmod.libceph": "loadable"}), k, ceph)[0], "conditional")
        self.assertEqual(reach_state(host({"kmod.libceph": "loaded"}), k, ceph)[0], "reachable")
        # a module named only in passing (a caller, a related driver) is not where the flaw is: core IPv4/IPv6
        # stay reachable whatever that module's state
        v6 = dict(NET, summary=lead + "ipv6: do not let ipv6_find_hdr() return an offset past the packet end\n\n"
                  "openvswitch and nf_conntrack call it")
        v4 = dict(NET, summary=lead + "ipv4: free inet_opt after an RCU grace period\n\nas dccp and sctp do")
        quiet = host({"kmod.openvswitch": "loadable", "kmod.dccp": "loadable", "kmod.sctp": "loadable"})
        self.assertEqual(reach_state(quiet, k, v6)[0], "reachable")
        self.assertEqual(reach_state(quiet, k, v4)[0], "reachable")
        ovs = dict(NET, summary=lead + "net: openvswitch: fix a use-after-free in the flow table")
        self.assertEqual(reach_state(quiet, k, ovs)[0], "conditional")
        # another description format has no fix path: nothing is gated, the vector stands
        self.assertEqual(reach_state(quiet, k, dict(NET, summary="A flaw in SCTP allows a remote crash"))[0],
                         "reachable")

    def test_unknown_is_unverified_not_unreachable(self):
        # PHP behind nginx without the wiring facts (older collector): counted, but marked unverified
        state, why = reach_state(host(), comp("php7.4-fpm", "php7.4"), NET)
        self.assertEqual(state, "unverified")
        self.assertIn("not known", why)
        self.assertIn(state, COUNTS_AS_REACHABLE)
        anon = {"proto": "tcp", "address": "0.0.0.0", "port": 22}  # collector without root: no process
        self.assertEqual(reach_state(host(listeners=(anon,)), comp("openssh-server", "openssh"), NET)[0],
                         "unverified")
        self.assertEqual(set(STATES) - {"reachable", "unverified", "conditional", "unreachable"}, {"not-exposed"})

    def test_policy_reach_condition(self):
        ctx = {"reachable": lambda: (False, "needs a foothold", "conditional")}
        self.assertTrue(policy.cond_holds({"reach": ["conditional", "reachable"]}, ctx))
        self.assertFalse(policy.cond_holds({"reach": "reachable"}, ctx))
        errs = policy.validate_policy({"defaults": {"priority_rules": [{"if": {"reach": "maybe"}, "priority": "P1"}]}})
        self.assertTrue(any("reach must be" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
