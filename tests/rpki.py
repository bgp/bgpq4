"""Exercise the IRRd object query with a loopback WHOIS server."""

import json
import os
import socket
import subprocess
import threading
import unittest


def route(prefix, limit, origin="AS7195", source="RPKI"):
    kind = "route6" if ":" in prefix else "route"
    return (f"{kind}: {prefix}\norigin: {origin}\nmax-length: {limit}\n"
            f"source: {source}  # Trust Anchor: test\n\n")


class MaxLength(unittest.TestCase):
    def query(self, reply, *args, valid=True):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(4)
            addr = "127.0.0.1:%d" % listener.getsockname()[1]
            request = []

            def serve():
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(3)
                    request.append(conn.makefile("rb").readline().strip())
                    conn.sendall((reply + "\n").encode())

            server = threading.Thread(target=serve)
            server.start()
            result = subprocess.run(["./bgpq4", "-h", addr, "-Q", *args, "AS7195"],
                                    text=True, capture_output=True, timeout=5,
                                    env=dict(os.environ, IRRD_SOURCES=""))
            server.join()
        family = "route6" if "-6" in args else "route"
        self.assertEqual(request, [f"-s RPKI -T {family} -i origin AS7195".encode()])
        self.assertEqual(result.returncode == 0, valid, result.stderr)
        if not valid:
            self.assertEqual(result.stdout, "")
        return result.stdout

    def test_ipv4(self):
        data = route("192.0.2.0/24", 28) + route("198.51.100.0/24", 24)
        out = self.query(data)
        self.assertIn("192.0.2.0/24 le 28", out)
        self.assertIn("198.51.100.0/24\n", out)
        self.assertIn("192.0.2.0/24 le 26", self.query(data, "-m", "26"))

    def test_ipv6(self):
        out = self.query(route("2001:db8::/32", 64), "-6")
        self.assertIn("2001:db8::/32 le 64", out)

    def test_formats(self):
        data = route("192.0.2.0/24", 28).replace(
            "origin:", "remarks: test\n                continued\norigin:"
        ).replace("\n", "\r\n")
        self.assertIn("upto /28", self.query(data, "-Jz"))
        self.assertIn("{24,28}", self.query(data, "-b"))
        self.assertIn("le 28", self.query(data, "-X"))
        self.assertIn("prefixlen 24 - 28", self.query(data, "-B"))
        out = json.loads(self.query(data, "-j", "-S", "RPKI"))
        self.assertEqual(out["NN"][0]["less-equal"], 28)

    def test_duplicate(self):
        a, b = (route("192.0.2.0/24", n) for n in (26, 28))
        for data in [a + b, b + a]:
            self.assertIn("192.0.2.0/24 le 28", self.query(data))

    def test_nested(self):
        data = route("192.0.2.0/24", 25) + route("192.0.2.128/25", 27)
        out = self.query(data)
        self.assertIn("192.0.2.0/24 le 25", out)
        self.assertIn("192.0.2.128/25 le 27", out)

    def test_option_conflicts(self):
        for opts in [["-R", "30"], ["-r", "25"], ["-A"], ["-S", "RADB"],
                     ["-J"], ["AS2914"], ["AS-TEST"]]:
            result = subprocess.run(["./bgpq4", "-Q", *opts, "AS7195"],
                                    capture_output=True, timeout=3)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(result.stdout)

    def test_bad_objects(self):
        good = route("192.0.2.0/24", 26)
        for bad in [route("192.0.2.0/24", n) for n in (23, 33, "26x")] + [
            good.replace("AS7195", "AS2914"), good.replace("RPKI", "RADB"),
            good.replace("max-length: 26\n", ""), good.rstrip(), good[:-1], "%% ERROR: query failed\n",
            route("2001:db8::/32", 48), route("192.0.2.1/24", 26),
        ]:
            with self.subTest(bad=bad):
                self.query(good + bad, valid=False)
        self.query("", valid=False)


if __name__ == "__main__":
    unittest.main()
