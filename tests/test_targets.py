import unittest

from portscope.services import TOP_100
from portscope.targets import SpecError, expand_targets, parse_ports


class ParsePortsTest(unittest.TestCase):
    def test_list_and_range(self):
        self.assertEqual(parse_ports("22,80,8000-8002"), [22, 80, 8000, 8001, 8002])

    def test_reversed_range_and_duplicates(self):
        self.assertEqual(parse_ports("25-23,24"), [23, 24, 25])

    def test_presets(self):
        self.assertEqual(len(parse_ports("top100")), 100)
        self.assertIn(443, parse_ports("web"))
        self.assertEqual(len(parse_ports("all")), 65535)

    def test_top100_has_no_duplicates(self):
        self.assertEqual(len(TOP_100), len(set(TOP_100)))

    def test_invalid(self):
        for bad in ("0", "70000", "abc", "1-99999", ""):
            with self.subTest(bad=bad), self.assertRaises(SpecError):
                parse_ports(bad)


class ExpandTargetsTest(unittest.TestCase):
    def test_single_ip(self):
        self.assertEqual([t.ip for t in expand_targets(["10.0.0.1"])], ["10.0.0.1"])

    def test_cidr(self):
        ips = [t.ip for t in expand_targets(["192.168.1.0/30"])]
        self.assertEqual(ips, ["192.168.1.1", "192.168.1.2"])

    def test_cidr_single_host(self):
        self.assertEqual([t.ip for t in expand_targets(["10.1.1.1/32"])], ["10.1.1.1"])

    def test_short_range(self):
        ips = [t.ip for t in expand_targets(["10.0.0.5-7"])]
        self.assertEqual(ips, ["10.0.0.5", "10.0.0.6", "10.0.0.7"])

    def test_full_range(self):
        ips = [t.ip for t in expand_targets(["10.0.0.254-10.0.1.1"])]
        self.assertEqual(ips, ["10.0.0.254", "10.0.0.255", "10.0.1.0", "10.0.1.1"])

    def test_hostname_uses_resolver(self):
        targets = expand_targets(["example.test"], resolver=lambda name: "203.0.113.7")
        self.assertEqual((targets[0].ip, targets[0].name), ("203.0.113.7", "example.test"))

    def test_duplicates_removed(self):
        self.assertEqual(len(expand_targets(["10.0.0.1", "10.0.0.0/30"])), 2)

    def test_errors(self):
        def fail(_):
            raise OSError("nope")
        for bad in (["10.0.0.0/8"], ["10.0.0.9-1"], ["no.such.host"], []):
            with self.subTest(bad=bad), self.assertRaises(SpecError):
                expand_targets(bad, resolver=fail)


if __name__ == "__main__":
    unittest.main()
