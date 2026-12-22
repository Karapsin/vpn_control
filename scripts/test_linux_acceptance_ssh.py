"""Offline checks for private SSH acceptance fixtures. No SSH processes or live network."""

import json
from pathlib import Path, PurePosixPath
import sys
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts/integration"), str(ROOT / "agent_tools")]
import linux_acceptance_ssh as ssh
from linux_acceptance_ssh_peer import response


class Checks(unittest.TestCase):
    def test_both_routes_use_the_same_ssh_peer(self):
        session = MagicMock()
        with patch.object(ssh, "Peer", side_effect=LookupError("peer")) as peer:
            for route in ("direct", "mcp"):
                session.request = dict(route=route, caseId="C20")
                with self.assertRaisesRegex(LookupError, "peer"):
                    ssh.exercise(session)
            session.request["route"] = "preview"
            with self.assertRaises(AssertionError):
                ssh.exercise(session)
            self.assertEqual(peer.call_count, 2)

    def test_import_must_leave_the_earlier_settings_draft_stale(self):
        peer = MagicMock()
        peer.root = PurePosixPath("/private")
        s = peer.s
        s.x.return_value = "120"
        s.data.side_effect = lambda *args: (
            {"present": True} if args[0] == "ssh" else
            {"ssh.port": 28723 if any(c.args == (611, 594) for c in s.click.call_args_list) else 28722}
        )
        with patch.object(ssh, "seat_environment"), patch.object(ssh.time, "sleep"):
            with self.assertRaisesRegex(AssertionError, "stale SSH"):
                ssh.gui_import(peer)
        peer.connect.assert_not_called()

    def test_gui_ssh_route_must_survive_restart_before_first_connection(self):
        peer = MagicMock()
        s = peer.s
        s.data.side_effect = lambda *args: {"ssh.port": 28723 if s.cold.called else 28722}
        peer.connect.side_effect = AssertionError("premature connection")
        with patch.object(ssh, "seat_environment"), patch.object(ssh, "configure"):
            with self.assertRaisesRegex(AssertionError, "cold SSH"):
                ssh.routes(peer)
        peer.connect.assert_not_called()

    def test_ssh_import_never_types_into_a_background_or_replaced_picker(self):
        from linux_acceptance_desktop_gui import GraphicalChecks
        from linux_acceptance_desktop_session import Unknown

        for new_focus, reason in (("111", "native picker not focused"), ("333", "key picker focus")):
            with self.subTest(new_focus=new_focus):
                peer = MagicMock()
                peer.root = PurePosixPath("/private")
                s = peer.s
                s.window, s.window_owner.pid = "111", 123
                s.frontend.pid = 123
                s.wait_picker = lambda: GraphicalChecks.wait_picker(s)
                focus = iter(("111", "222", "222") if new_focus == "333" else ())

                def query(*args):
                    if args[:2] == ("xdotool", "search"):
                        return "222"
                    if args == ("xdotool", "getactivewindow"):
                        return next(focus, new_focus)
                    if args == ("xdotool", "getwindowpid", "222"):
                        return "123"
                    self.assertEqual(args, ("xprop", "-id", "222", "_NET_WM_WINDOW_TYPE"))
                    return "_NET_WM_WINDOW_TYPE(ATOM) = _NET_WM_WINDOW_TYPE_DIALOG"

                s.x.side_effect = query
                s.act.side_effect = AssertionError("sent key to the wrong window")
                with patch.object(ssh, "seat_environment"), patch("time.sleep"):
                    with self.assertRaisesRegex((AssertionError, Unknown), reason):
                        ssh.gui_import(peer)
                s.act.assert_not_called()
                s.type_value.assert_not_called()

    def test_dismiss_failed_import_before_requesting_a_different_key(self):
        peer = MagicMock()
        peer.root = PurePosixPath("/private")
        s = peer.s
        s.x.return_value = "120"
        s.data.return_value = {"present": True}
        with patch.object(ssh, "seat_environment"), patch.object(ssh.time, "sleep"):
            ssh.gui_import(peer)
        events = [(call[0], call[1]) for call in s.mock_calls if call[0] in ("click", "type_value")]
        first = events.index(("type_value", ("/private/malformed",)))
        second = events.index(("type_value", ("/private/replacement",)))
        self.assertEqual(events[first + 1:second], [
            ("click", (536, 594)), ("click", (786, 118)), ("click", (594, 143)),
            ("click", (310, 379)), ("type_value", ("28723",)), ("click", (443, 491)),
        ])
        peer.connect.assert_called_once_with("vpn")

    def test_wait_for_kernel_to_retire_veth_after_namespace_removal(self):
        peer = object.__new__(ssh.Peer)
        peer.s, peer.root, peer.jobs = MagicMock(), MagicMock(), []
        peer.guard, peer.ip = MagicMock(), MagicMock(return_value=b"")
        peer.src, peer.ns, peer.inode = "vc-test-s", "vc-test", 7
        with patch.object(ssh, "Path") as path, patch.object(ssh.time, "sleep"):
            (path.return_value / peer.ns).stat.return_value.st_ino = peer.inode
            path.return_value.exists.side_effect = [True, False]
            peer.close()
            self.assertEqual(path.return_value.exists.call_count, 2)
            self.assertEqual(peer.ip.call_count, 2)

    def test_remote_rule_matches_only_the_controlled_port(self):
        for mode in ("proxy", "vpn"):
            cfg = json.loads(ssh.custom_profile(mode)["custom_config_json"])
            rule, = cfg["route"]["rule_set"]
            self.assertEqual(rule["url"], f"http://{ssh.HOST}:28446/rules/{mode}")
            self.assertEqual(json.loads(response("/rules/" + mode))["rules"],
                             [{"ip_cidr": ["198.51.100.42/32"], "port": [28445]}])
        self.assertIsNone(response("/rules/unknown"))

    def test_retained_key_fragments_are_refused(self):
        fragment = b"fixture" * 10
        keys = [b"start\n" + fragment + b"\nend"]
        ssh.reject_exposure(b"safe metadata", keys)
        for body in (fragment, b"-----BEGIN OPENSSH PRIVATE KEY-----"):
            with self.assertRaises(AssertionError):
                ssh.reject_exposure(body, keys)

    def test_runtime_needs_local_management_and_two_proxy_hops(self):
        endpoint = dict(tag=ssh.SSH, type="ssh", server=ssh.ADDRESS, server_port=28722)
        proxy = dict(tag="proxy", detour=ssh.EGRESS)
        egress = dict(tag=ssh.EGRESS, detour=ssh.SSH, udp_over_tcp=dict(enabled=True, version=2))
        inbound = dict(tag="active-verify-in", listen="127.0.0.1")
        cfg = dict(outbounds=[endpoint, proxy, egress], inbounds=[inbound])
        ssh.topology(cfg, False)
        for item, field in [(proxy, "detour"), (egress, "detour"), (inbound, "listen"), (endpoint, "server")]:
            with patch.dict(item, {field: "other"}), self.assertRaises(AssertionError):
                ssh.topology(cfg, False)


if __name__ == "__main__":
    unittest.main()
