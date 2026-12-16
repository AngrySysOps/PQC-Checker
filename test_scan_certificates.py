import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import scan_certificates as scanner
import endpoint_tls


class CertificateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.path = Path(cls.temp.name)
        cls.openssl = shutil.which("openssl")
        if not cls.openssl:
            raise unittest.SkipTest("OpenSSL required")

        def cmd(*args):
            subprocess.run([cls.openssl, *args], cwd=cls.path, check=True,
                           capture_output=True, timeout=30)

        for name, curve in [("root", "secp384r1"), ("issuer", "prime256v1"), ("leaf", "secp384r1")]:
            cmd("ecparam", "-name", curve, "-genkey", "-noout", "-out", name + ".key")
            cmd("req", "-new", "-key", name + ".key", "-subj", "/CN=" + name,
                "-out", name + ".csr")
        (cls.path / "root.cnf").write_text("[req]\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\n[ext]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
        cmd("req", "-new", "-x509", "-key", "root.key", "-subj", "/CN=root",
            "-days", "1", "-sha256", "-config", "root.cnf", "-out", "root.pem")
        (cls.path / "issuer.ext").write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
        (cls.path / "leaf.ext").write_text("basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n")
        for name, issuer in [("issuer", "root"), ("leaf", "issuer")]:
            cmd("x509", "-req", "-in", name + ".csr", "-CA", issuer + ".pem",
                "-CAkey", issuer + ".key", "-CAcreateserial", "-days", "1",
                "-sha256", "-extfile", name + ".ext", "-out", name + ".pem")
        cmd("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=rsa", "-keyout", "rsa.key", "-out", "rsa.pem")
        (cls.path / "chain.pem").write_text((cls.path / "leaf.pem").read_text() +
                                           (cls.path / "issuer.pem").read_text())

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def local_server(self, maximum_version=None):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if maximum_version:
            context.maximum_version = maximum_version
        context.load_cert_chain(str(self.path / "chain.pem"), str(self.path / "leaf.key"))
        listener = socket.socket()
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(0.2)
        port = listener.getsockname()[1]
        stop = threading.Event()

        def serve():
            while not stop.is_set():
                try:
                    conn, _ = listener.accept()
                    with conn:
                        conn.settimeout(2)
                        with context.wrap_socket(conn, server_side=True) as tls:
                            tls.recv(1)
                except (OSError, ssl.SSLError):
                    pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        def finish():
            stop.set()
            thread.join(timeout=3)
        self.addCleanup(finish)
        return "127.0.0.1:" + str(port)

    def modern_server(self):
        # macOS's system Python can be linked against an older LibreSSL without
        # TLS 1.3. Use the actual modern CLI for TLS 1.3 integration coverage.
        binary = endpoint_tls.select_openssl()
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        proc = subprocess.Popen([binary, "s_server", "-accept", "127.0.0.1:" + str(port),
                                 "-cert", str(self.path / "leaf.pem"),
                                 "-cert_chain", str(self.path / "issuer.pem"),
                                 "-key", str(self.path / "leaf.key"), "-quiet"],
                                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        def finish():
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
            proc.stdin.close()
            proc.stderr.close()
        self.addCleanup(finish)
        for _ in range(50):
            if proc.poll() is not None:
                self.fail("OpenSSL test server exited: " + proc.stderr.read().decode(errors="replace"))
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    return "localhost:" + str(port)
            except OSError:
                time.sleep(0.02)
        self.fail("OpenSSL test server did not start")

    def test_curves_and_rsa_are_public_key_properties(self):
        for name, expected in [("root", "P-384"), ("issuer", "P-256"), ("leaf", "P-384"), ("rsa", "RSA")]:
            cert = scanner.describe_certificate((self.path / (name + ".pem")).read_text(), 0, self.openssl)
            self.assertEqual(cert["key_type"], expected)
            self.assertEqual(len(cert["sha256"]), 64)
            self.assertFalse(cert["expired"])
        issuer = scanner.describe_certificate((self.path / "issuer.pem").read_text(), 1, self.openssl)
        self.assertTrue(issuer["is_ca"])
        leaf = scanner.describe_certificate((self.path / "leaf.pem").read_text(), 0, self.openssl)
        self.assertIn("DNS:localhost", leaf["subject_alternative_names"])

    def test_actual_tls_p384_leaf_p256_ca_root_omitted(self):
        result = scanner.scan(self.local_server(), self.openssl)
        self.assertEqual(result["status"], "certificates_observed", result)
        self.assertEqual(result["leaf_key_type"], "P-384")
        self.assertFalse(result["p256_leaf_observed"])
        self.assertTrue(result["p256_ca_observed"])
        self.assertEqual(result["chain_assessment"], "P256_CA_PRESENTED_REVIEW_REQUIRED")
        self.assertEqual(len(result["certificates"]), 2)

    def test_leaf_only_is_not_a_pass(self):
        output = subprocess.CompletedProcess([], 0, (self.path / "leaf.pem").read_text(), "")
        original = scanner.run
        def intercept(args, *rest, **kwargs):
            return output if args[1] == "s_client" else original(args, *rest, **kwargs)
        with patch.object(scanner, "run", side_effect=intercept):
            result = scanner.scan("example.com", self.openssl)
        self.assertEqual(result["chain_assessment"], "NO_P256_CA_OBSERVED_FULL_PATH_UNKNOWN")

    def test_timeout_without_certificate_is_error(self):
        with patch.object(scanner, "run", side_effect=subprocess.TimeoutExpired([], 1)):
            result = scanner.scan("example.com", self.openssl)
        self.assertEqual(result["status"], "error")
        self.assertTrue(result["capture_timed_out"])
        self.assertEqual(result["p256_ca_observed"], "unknown")

    def test_cli_writes_evidence_and_keeps_failed_endpoints(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            endpoints = folder / "endpoints.txt"
            endpoints.write_text(self.local_server() + "\nhttps://invalid:0\n")
            out = folder / "reports"
            proc = subprocess.run([sys.executable, scanner.__file__, str(endpoints), "--certificates-only", "--out", str(out)],
                                  capture_output=True, text=True, timeout=20)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            report = json.loads((out / "report.json").read_text())
            self.assertEqual(report["endpoints"][0]["leaf_key_type"], "P-384")
            self.assertEqual(report["endpoints"][1]["status"], "error")
            self.assertTrue((out / "0001-presented-chain.pem").exists())
            self.assertTrue((out / "endpoints.csv").exists())
            self.assertTrue((out / "certificates.csv").exists())

    def test_cli_single_and_csv_inputs(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            for mode in ["single", "csv", "positional_csv"]:
                with self.subTest(mode=mode):
                    endpoint = self.local_server()
                    source = folder / (mode + ".csv")
                    host, port = endpoint.rsplit(":", 1)
                    source.write_text("fqdn,port\n{},{}\n".format(host, port))
                    inputs = ([endpoint] if mode == "single" else
                              ["--csv", str(source)] if mode == "csv" else [str(source)])
                    out = folder / mode
                    proc = subprocess.run([sys.executable, scanner.__file__, *inputs, "--certificates-only", "--out", str(out)],
                                          capture_output=True, text=True, timeout=20)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    report = json.loads((out / "report.json").read_text())
                    self.assertTrue(report["endpoints"][0]["p256_ca_observed"])

    def test_expanded_assessment_real_tls_and_custom_trust(self):
        binary = endpoint_tls.select_openssl()
        caps = endpoint_tls.client_capabilities(binary)
        if "-brief" not in caps["flags"]["s_client"]:
            self.skipTest("modern OpenSSL needed for active probes")
        endpoint = self.modern_server()
        result = scanner.scan(endpoint, binary, 2, caps,
                              {"ca_file": self.path / "root.pem", "cipher_scan": "none", "budget": 30})
        tls = result["tls_assessment"]
        self.assertEqual(tls["verification"]["status"], "verified_for_selected_trust_store", tls)
        self.assertEqual(tls["verification"]["hostname"], "match")
        self.assertIn("TLSv1.2", tls["accepted_protocols"])
        self.assertIn("TLSv1.3", tls["accepted_protocols"])
        self.assertIn("P-256", tls["accepted_tls13_groups"])
        self.assertEqual(result["negotiated_protocol"], "TLSv1.3")
        hybrid = next(p for p in tls["probes"] if p["offer"] == "X25519MLKEM768")
        if "X25519MLKEM768" in caps["local_group_catalog"]:
            self.assertEqual(hybrid["status"], "accepted", hybrid)
            self.assertTrue(tls["hybrid_observed"])

    def test_verify_identity_and_missing_issuer_are_separate(self):
        caps = endpoint_tls.client_capabilities(endpoint_tls.select_openssl())
        pems = [(self.path / "leaf.pem").read_text(), (self.path / "issuer.pem").read_text()]
        mismatch = endpoint_tls.verify_certificates(pems, "wrong.example", caps, self.path / "root.pem")
        self.assertEqual(mismatch["hostname"], "mismatch")
        self.assertEqual(mismatch["status"], "verification_failed")
        missing = endpoint_tls.verify_certificates(pems[:1], "localhost", caps, self.path / "root.pem")
        self.assertEqual(missing["hostname"], "match")
        self.assertEqual(missing["status"], "verification_failed")
        self.assertIn(20, missing["error_codes"])
        supplied = endpoint_tls.verify_certificates(pems[:1], "localhost", caps, self.path / "root.pem", self.path / "issuer.pem")
        self.assertEqual(supplied["status"], "verified_for_selected_trust_store")

    def test_probe_rejects_tls13_on_tls12_only_server(self):
        caps = endpoint_tls.client_capabilities(endpoint_tls.select_openssl())
        endpoint = self.local_server(ssl.TLSVersion.TLSv1_2)
        address, sni = scanner.parse_endpoint(endpoint)
        spec = {"id": "tls13", "kind": "protocol", "offer": "TLSv1.3", "flags": ["-tls1_3"]}
        result = endpoint_tls.probe(endpoint, address, sni, caps, spec, 3)
        self.assertEqual(result["status"], "peer_rejected_combination", result)

    def test_expanded_cli_report_is_complete_and_has_no_session_secrets(self):
        endpoint = self.modern_server()
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "report"
            response = subprocess.run([sys.executable, scanner.__file__, endpoint, "--out", str(out),
                                       "--ca-file", str(self.path / "root.pem"), "--timeout", "2"],
                                      capture_output=True, text=True, timeout=30)
            self.assertEqual(response.returncode, 0, response.stderr)
            contents = (out / "report.json").read_text()
            report = json.loads(contents)
            self.assertEqual(report["scanner_version"], "2.0")
            endpoint_report = report["endpoints"][0]
            self.assertEqual(endpoint_report["identity_and_trust"], "verified_for_selected_trust_store")
            self.assertEqual(endpoint_report["negotiated_protocol"], "TLSv1.3")
            self.assertEqual(len(endpoint_report["tls_assessment"]["probes"]), 40)
            self.assertTrue((out / "probes.csv").exists())
            summary = (out / "summary.md").read_text()
            self.assertIn("| TLS 1.3 in use | Yes |", summary)
            self.assertIn(summary, response.stdout)
            self.assertTrue((out / "summary.csv").exists())
            self.assertNotIn("Resumption PSK:", contents)
            self.assertNotIn("Master-Key:", contents)

    def test_probe_limit_records_skipped_work(self):
        caps = endpoint_tls.client_capabilities(endpoint_tls.select_openssl())
        endpoint = self.local_server().replace("127.0.0.1", "localhost")
        address, sni = scanner.parse_endpoint(endpoint)
        result = endpoint_tls.assess(endpoint, address, sni, [(self.path / "leaf.pem").read_text()], caps,
                                     max_probes=1, timeout=2)
        self.assertEqual(result["attempted_probe_connections"], 1)
        self.assertGreater(sum(p["status"] == "not_tested_budget" for p in result["probes"]), 0)


class InputTests(unittest.TestCase):
    def test_summary_separates_certificate_from_exchange(self):
        result = {"endpoint": "example.com", "certificates": [{"key_type": "RSA", "key_bits": "2048"}],
                  "tls_assessment": {"probes": [{"id": "default", "status": "accepted", "negotiated": {
                      "protocol": "TLSv1.3", "key_exchange": "X25519, 253 bits", "cipher": "TLS_AES_256_GCM_SHA384"}}]}}
        row = scanner.discovery_summary(result)
        self.assertEqual(row["TLS 1.3 in use"], "Yes")
        self.assertEqual(row["1. Key establishment"], "Classical")
        self.assertEqual(row["2. Certificate key / size"], "RSA ≤2048")
        self.assertEqual(row["3. Data encryption"], "AES-256-GCM")
        result["tls_assessment"]["probes"][0]["negotiated"]["key_exchange"] = "X25519MLKEM768"
        self.assertEqual(scanner.discovery_summary(result)["1. Key establishment"], "Hybrid X25519")
        result["tls_assessment"]["probes"][0]["status"] = "negotiated_then_failed"
        row = scanner.discovery_summary(result)
        self.assertEqual(row["TLS 1.3 in use"], "Unknown")
        self.assertEqual(row["1. Key establishment"], "Unknown")
        self.assertEqual(row["3. Data encryption"], "Unknown")

    def test_summary_failure_and_certificate_only_are_unknown(self):
        row = scanner.discovery_summary({"endpoint": "example.com", "error": "no certificate"})
        self.assertEqual(row["2. Certificate key / size"], "Unknown")
        self.assertIn("Scan error", row["Comments"])
        self.assertIn("Hybrid support not established", row["Comments"])
        row = scanner.discovery_summary({"endpoint": "example.com", "certificates": [{"key_type": "P-384"}]})
        self.assertEqual(row["2. Certificate key / size"], "ECDSA P-384")
        self.assertEqual(row["TLS 1.3 in use"], "Unknown")

    def test_binary_server_output_does_not_abort_assessment(self):
        # A server negotiating h2 can emit binary settings without an HTTP request.
        args = [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'\\xff\\x00TLS')"]
        self.assertIn("TLS", endpoint_tls.command(args).stdout)
        self.assertIn("TLS", scanner.run(args).stdout)

    def test_tls_parser_and_no_secret_evidence(self):
        text = "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\nPeer Temp Key: X25519MLKEM768, 1216 bits\nSignature type: rsa_pss_rsae_sha256\nResumption PSK: SECRET\nMaster-Key: SECRET2\n"
        info = endpoint_tls.extract_handshake(text)
        self.assertEqual(info["key_exchange"], "X25519MLKEM768, 1216 bits")
        self.assertNotIn("SECRET", endpoint_tls.safe_evidence(text))
        self.assertEqual(endpoint_tls.classify_probe(text, 0), "accepted")
        self.assertEqual(endpoint_tls.classify_probe(text, 1), "negotiated_then_failed")

    def test_tls13_cipher_capabilities_include_nondefault_suites(self):
        caps = endpoint_tls.client_capabilities(endpoint_tls.select_openssl())
        if caps["version"].startswith("OpenSSL 3."):
            self.assertIn("TLS_AES_128_CCM_SHA256", caps["local_cipher_catalog"])

    def test_client_unavailable_is_not_server_rejection(self):
        self.assertEqual(endpoint_tls.classify_probe("Call to SSL_CONF_cmd(-groups, unknown) failed", 1), "client_unavailable")
        self.assertEqual(endpoint_tls.classify_probe("no ciphers available", 1), "client_unavailable")
        self.assertEqual(endpoint_tls.classify_probe("tlsv1 alert protocol version", 1), "peer_rejected_combination")
        self.assertEqual(endpoint_tls.classify_probe("", None, True), "timeout")
    def test_single_endpoint_input(self):
        self.assertEqual(scanner.read_targets("example.com:8443"), ["example.com:8443"])

    def test_csv_input_and_positional_csv(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "input.csv"
            source.write_text('\ufeffFQDN,Port,Owner\n"example.com",8443,"Example, Team"\nother.example,,Other\nexample.com,8443,Duplicate\n,,\n')
            expected = ["example.com:8443", "other.example"]
            self.assertEqual(scanner.read_targets(csv_file=source), expected)
            self.assertEqual(scanner.read_targets(str(source)), expected)

    def test_custom_csv_column_and_invalid_ports(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "input.csv"
            source.write_text("hostname\nexample.com\n")
            self.assertEqual(scanner.read_targets(csv_file=source, column="hostname"), ["example.com"])
            with self.assertRaises(ValueError):
                scanner.read_targets(csv_file=source)
            for row in ["example.com,0", "example.com:443,8443", "example.com,70000"]:
                source.write_text("fqdn,port\n" + row + "\n")
                with self.assertRaises(ValueError):
                    scanner.read_targets(csv_file=source)

    def test_endpoint_formats(self):
        self.assertEqual(scanner.parse_endpoint("https://example.com:8443/path"), ("example.com:8443", "example.com"))
        self.assertEqual(scanner.parse_endpoint("[::1]:443"), ("[::1]:443", None))
        for value in ["https://example.com:0", "example.com:65536", "http://example.com", "https://u:p@example.com", "-connect", "bad host"]:
            with self.assertRaises(ValueError, msg=value):
                scanner.parse_endpoint(value)

    def test_csv_formula_escaping(self):
        for value in ["=1+1", " @SUM(1)", "+cmd", "-cmd"]:
            self.assertTrue(scanner.csv_safe(value).startswith("'"))


if __name__ == "__main__":
    unittest.main()
