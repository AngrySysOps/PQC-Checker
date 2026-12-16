"""Bounded TLS observations. No application discovery or global compliance verdicts."""
import datetime
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

TLS13_SUITES = ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256",
                "TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_8_SHA256"]


def command(args, data="", timeout=10):
    return subprocess.run(args, input=data, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout,
                          env={**os.environ, "LC_ALL": "C"})


def select_openssl(explicit=None):
    """Prefer the newest installed OpenSSL; never install/download software."""
    if explicit:
        candidate = shutil.which(explicit)
        if not candidate:
            raise ValueError("requested OpenSSL executable not found")
        return candidate
    candidates = [shutil.which("openssl"), shutil.which("openssl3"),
                  "/opt/homebrew/opt/openssl@3/bin/openssl",
                  "/usr/local/opt/openssl@3/bin/openssl"]
    found = []
    for candidate in dict.fromkeys(c for c in candidates if c):
        if not Path(candidate).is_file():
            continue
        try:
            version = command([candidate, "version"]).stdout.strip()
            match = re.search(r"^OpenSSL (\d+)\.(\d+)\.(\d+)", version)
            score = tuple(map(int, match.groups())) if match else (0, 0, 0)
            found.append((score, candidate))
        except (OSError, subprocess.SubprocessError):
            continue
    if not found:
        raise ValueError("OpenSSL/LibreSSL executable not found")
    return max(found)[1]


def client_capabilities(binary):
    version = command([binary, "version"]).stdout.strip()
    commands = {}
    for name in ["s_client", "verify", "x509"]:
        response = command([binary, name, "-help"])
        commands[name] = response.stdout + response.stderr
    cipher_response = command([binary, "ciphers", "-v", "ALL:@SECLEVEL=0"])
    cipher_lines = cipher_response.stdout.splitlines() if not cipher_response.returncode else []
    # -cipher ALL does not expand the TLS 1.3 list. Explicitly ask for non-default
    # CCM suites too; defaults are not the same as compiled capabilities.
    extra_ciphers = command([binary, "ciphers", "-v", "-ciphersuites", ":".join(TLS13_SUITES), "ALL:@SECLEVEL=0"])
    if not extra_ciphers.returncode:
        cipher_lines += extra_ciphers.stdout.splitlines()
    ciphers = {}
    for line in cipher_lines:
        parts = line.split()
        if len(parts) >= 2:
            ciphers[parts[0]] = {"name": parts[0], "version": parts[1], "description": line}
    group_response = command([binary, "list", "-tls-groups"])
    groups = group_response.stdout.strip().split(":") if not group_response.returncode else []
    return {"executable": binary, "version": version,
            "flags": {name: sorted(set(re.findall(r"(?<!\w)-[A-Za-z0-9_]+", text)))
                      for name, text in commands.items()},
            "local_cipher_catalog": ciphers, "local_group_catalog": groups,
            "default_trust_store": "Selected OpenSSL's configured trust sources, not necessarily the browser or OS store"}


def extract_handshake(text):
    def field(pattern, default=None):
        match = re.search(pattern, text, re.M | re.I)
        return match.group(1).strip() if match else default
    protocol = field(r"^Protocol version:\s*(.+)") or field(r"^\s*Protocol\s*:\s*(\S+)")
    cipher = field(r"^Ciphersuite:\s*(.+)") or field(r"^\s*Cipher\s*:\s*(\S+)")
    if not cipher:
        cipher = field(r"^(?:New|Reused),\s*[^,]+,\s*Cipher is\s*(\S+)")
    if not protocol:
        protocol = field(r"^(?:New|Reused),\s*([^,]+),\s*Cipher is")
    if cipher in ["(NONE)", "0000"]:
        cipher = None
    group = field(r"^(?:Peer|Server) Temp Key:\s*(.+)") or field(r"^Negotiated TLS1\.3 group:\s*(.+)")
    return {
        "protocol": protocol, "cipher": cipher, "key_exchange": group,
        "handshake_signature": field(r"^(?:Signature type|Peer signature type):\s*(.+)"),
        "signature_digest": field(r"^(?:Hash used|Peer signing digest):\s*(.+)"),
        "alpn": field(r"^ALPN protocol:\s*(.+)") or ("none" if "No ALPN negotiated" in text else None),
        "verify_message": field(r"^Verification(?: error)?:\s*(.+)") or field(r"^\s*Verify return code:\s*(.+)"),
        "ocsp_stapling": ("not_sent" if "OCSP response: no response sent" in text else
                          "response_observed_not_validated" if "OCSP Response Data:" in text else "not_observed"),
    }


def safe_evidence(text):
    """Retain diagnostic/negotiation lines, never session secrets or session tickets."""
    patterns = [r"^CONNECTION ESTABLISHED", r"^Protocol version:", r"^Ciphersuite:",
                r"^(Peer|Server) Temp Key:", r"^Negotiated TLS", r"^(Hash used|Signature type|Peer signing digest|Peer signature type):",
                r"^Verification", r"^\s*Verify return code:", r"^ALPN protocol:", r"^No ALPN",
                r"^OCSP response:", r"^\s*OCSP Response Status:", r"^\s*Cert Status:",
                r"^verify error:", r"^error ", r"^Error ", r"^.*:error:",
                r"^.*[Uu]nknown option", r"^.*[Uu]nrecognized flag", r"^.*[Uu]nable to",
                r"^.*[Cc]onnection refused", r"^.*[Nn]ame or service not known",
                r"^.*nodename nor servname", r"^.*BIO_lookup", r"^.*connect:errno",
                r"^.*Call to SSL_CONF_cmd", r"^.*no cipher match"]
    selected = [line[:1000] for line in text.splitlines() if any(re.search(p, line) for p in patterns)]
    return "\n".join(selected)[:12000]


def classify_probe(text, returncode, timed_out=False):
    if timed_out:
        return "timeout"
    local_errors = ["unknown option", "unrecognized flag", "no cipher match", "no ciphers available",
                    "no protocols available", "cannot be set", "invalid command", "bad value",
                    "call to ssl_conf_cmd", "library has no ciphers", "unsupported protocol"]
    lower = text.lower()
    if any(error in lower for error in local_errors) and "alert protocol version" not in lower:
        return "client_unavailable"
    observed = extract_handshake(text)
    if observed["protocol"] and observed["cipher"] and "CONNECTION ESTABLISHED" in text:
        return "accepted" if returncode == 0 else "negotiated_then_failed"
    if re.search(r"alert (handshake failure|protocol version|insufficient security|certificate required)", lower):
        return "peer_rejected_combination"
    if any(error in lower for error in ["connection refused", "connect:errno", "bio_lookup", "getaddrinfo", "network is unreachable"]):
        return "connection_error"
    return "inconclusive"


def build_probe_catalog(caps, cipher_scan="common"):
    """Finite catalog, not an assertion that all protocol/algorithm space was explored."""
    probes = [{"id": "default", "kind": "default", "offer": "client_defaults", "flags": []}]
    protocols = [("TLSv1", "-tls1"), ("TLSv1.1", "-tls1_1"), ("TLSv1.2", "-tls1_2"), ("TLSv1.3", "-tls1_3")]
    for version, flag in protocols:
        flags = [flag]
        # This is an isolated probe of legacy acceptance, not a global config change.
        if version != "TLSv1.3":
            flags += ["-cipher", "ALL:@SECLEVEL=0"]
        probes.append({"id": "protocol:" + version, "kind": "protocol", "offer": version, "flags": flags})
    groups = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024",
              "X25519", "P-256", "P-384", "P-521", "X448", "ffdhe2048", "ffdhe3072"]
    for group in groups:
        probes.append({"id": "group:" + group, "kind": "tls13_group", "offer": group,
                       "flags": ["-tls1_3", "-groups", group]})
    for cipher in TLS13_SUITES:
        probes.append({"id": "cipher13:" + cipher, "kind": "tls13_cipher", "offer": cipher,
                       "flags": ["-tls1_3", "-ciphersuites", cipher]})
    common = ["ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-ECDSA-AES256-GCM-SHA384",
              "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES128-GCM-SHA256",
              "ECDHE-RSA-CHACHA20-POLY1305", "ECDHE-ECDSA-CHACHA20-POLY1305",
              "DHE-RSA-AES256-GCM-SHA384", "AES256-GCM-SHA384", "AES128-GCM-SHA256",
              "ECDHE-RSA-AES256-SHA", "AES256-SHA", "DES-CBC3-SHA", "RC4-SHA"]
    local = caps["local_cipher_catalog"]
    ciphers = common if cipher_scan == "common" else ([] if cipher_scan == "none" else
              [name for name, info in local.items() if info["version"] != "TLSv1.3" and
               not any(word in name for word in ["PSK", "SRP", "ADH", "AECDH"])])
    for cipher in ciphers:
        probes.append({"id": "cipher12:" + cipher, "kind": "tls12_cipher", "offer": cipher,
                       "flags": ["-tls1_2", "-cipher", cipher + ":@SECLEVEL=0"]})
    # Signature scheme capability is independent of certificate public-key type.
    for sig in ["rsa_pss_rsae_sha256", "ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384", "ed25519", "mldsa65"]:
        probes.append({"id": "signature:" + sig, "kind": "tls13_signature", "offer": sig,
                       "flags": ["-tls1_3", "-sigalgs", sig]})
    return probes


def probe(endpoint, address, sni, caps, spec, timeout):
    start = time.monotonic()
    flags = set(caps["flags"]["s_client"])
    unsupported = [value for value in spec["flags"] if value.startswith("-") and value not in flags]
    result = {"id": spec["id"], "kind": spec["kind"], "offer": spec["offer"],
              "status": "client_unavailable", "endpoint": endpoint,
              "observed_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "elapsed_seconds": 0, "exit_code": None, "diagnostic": "", "negotiated": {}}
    if "-brief" not in flags or unsupported:
        result["diagnostic"] = "TLS client lacks flags: " + ", ".join(unsupported or ["-brief"])
        return result
    if spec["kind"].endswith("cipher") and spec["offer"] not in caps["local_cipher_catalog"]:
        result["diagnostic"] = "Cipher not in this client's local catalog"
        return result
    args = [caps["executable"], "s_client", "-connect", address, "-brief", "-no_ign_eof"]
    if sni:
        args += ["-servername", sni]
    if "-alpn" in flags:
        args += ["-alpn", "h2,http/1.1"]
    args += spec["flags"]
    result["command"] = args
    try:
        response = command(args, timeout=timeout)
        text = response.stdout + response.stderr
        result["exit_code"] = response.returncode
        result["status"] = classify_probe(text, response.returncode)
    except subprocess.TimeoutExpired as exc:
        text = "\n".join(v.decode(errors="replace") if isinstance(v, bytes) else v or "" for v in [exc.stdout, exc.stderr])
        result["status"] = "timeout"
    except OSError as exc:
        text = str(exc)
        result["status"] = "client_error"
    result["elapsed_seconds"] = round(time.monotonic() - start, 3)
    result["negotiated"] = extract_handshake(text)
    result["diagnostic"] = safe_evidence(text)
    return result


def verify_certificates(pems, host, caps, ca_file=None, intermediates=None, timeout=10):
    result = {"status": "not_checked", "hostname": "not_checked", "path": "not_checked",
              "trust_source": str(ca_file) if ca_file else "openssl_default_trust_store",
              "limitations": "No AIA fetching, revocation checking, browser-policy evaluation or trust-anchor algorithm inventory."}
    if not pems:
        result["diagnostic"] = "No leaf certificate"
        return result
    verify_flags = set(caps["flags"]["verify"])
    x509_flags = set(caps["flags"]["x509"])
    try:
        ipaddress.ip_address(host)
        identity_flag, check_flag = "-verify_ip", "-checkip"
    except ValueError:
        identity_flag, check_flag = "-verify_hostname", "-checkhost"
    with tempfile.TemporaryDirectory(prefix="pqc-certs-") as temp:
        folder = Path(temp)
        leaf = folder / "leaf.pem"
        leaf.write_text(pems[0])
        if check_flag in x509_flags:
            check = command([caps["executable"], "x509", "-in", str(leaf), "-noout", check_flag, host], timeout=timeout)
            check_text = check.stdout + check.stderr
            result["hostname"] = ("mismatch" if "does NOT match" in check_text else
                                  "match" if "does match" in check_text else "inconclusive")
        if identity_flag not in verify_flags:
            result["diagnostic"] = "Client cannot validate endpoint identity"
            return result
        args = [caps["executable"], "verify", "-purpose", "sslserver", identity_flag, host]
        if "-show_chain" in verify_flags:
            args += ["-show_chain"]
        if ca_file:
            args += ["-CAfile", str(ca_file)]
            for flag in ["-no-CApath", "-no-CAstore"]:
                if flag in verify_flags:
                    args += [flag]
            result["trust_bundle_sha256"] = hashlib.sha256(Path(ca_file).read_bytes()).hexdigest()
        untrusted = "\n".join(pems[1:])
        if intermediates:
            untrusted += "\n" + Path(intermediates).read_text()
            result["supplemental_intermediates_sha256"] = hashlib.sha256(Path(intermediates).read_bytes()).hexdigest()
        if untrusted.strip():
            chain = folder / "untrusted.pem"
            chain.write_text(untrusted)
            args += ["-untrusted", str(chain)]
        args += [str(leaf)]
        try:
            response = command(args, timeout=timeout)
        except subprocess.TimeoutExpired:
            result["status"] = "timeout"
            return result
        text = (response.stdout + response.stderr).replace(str(folder), "<temporary-certificates>")
        result["diagnostic"] = text[:12000]
        result["exit_code"] = response.returncode
        result["error_codes"] = sorted(set(map(int, re.findall(r"error (\d+) at", text))))
        result["status"] = "verified_for_selected_trust_store" if response.returncode == 0 else "verification_failed"
        result["path"] = "valid_with_identity_and_validity_checks" if response.returncode == 0 else "not_verified"
        if response.returncode == 0:
            result["hostname"] = "match"
    return result


def assess(endpoint, address, sni, pems, caps, timeout=8, budget=120,
           max_probes=64, cipher_scan="common", ca_file=None, intermediates=None):
    start = time.monotonic()
    # parse_endpoint already normalizes DNS names and brackets IPv6.
    host = sni or address.rsplit(":", 1)[0].strip("[]")
    verification = verify_certificates(pems, host, caps, ca_file, intermediates, timeout)
    results = []
    count = 0
    for spec in build_probe_catalog(caps, cipher_scan):
        remaining = budget - (time.monotonic() - start)
        if count >= max_probes or remaining <= 0:
            results.append({"id": spec["id"], "kind": spec["kind"], "offer": spec["offer"],
                            "endpoint": endpoint, "status": "not_tested_budget", "negotiated": {},
                            "diagnostic": "Probe-count or elapsed-time budget reached"})
            continue
        result = probe(endpoint, address, sni, caps, spec, min(timeout, remaining))
        results.append(result)
        if result.get("command"):
            count += 1
    default = next((p for p in results if p["id"] == "default"), {})
    return {"verification": verification, "probes": results,
            "default_negotiation": default.get("negotiated", {}),
            "accepted_protocols": [p["offer"] for p in results if p["kind"] == "protocol" and p["status"] == "accepted"],
            "accepted_tls13_groups": [p["offer"] for p in results if p["kind"] == "tls13_group" and p["status"] == "accepted"],
            "hybrid_observed": any(p["kind"] == "tls13_group" and "MLKEM" in p["offer"] and
                                    not p["offer"].startswith("MLKEM") and p["status"] == "accepted" for p in results),
            "attempted_probe_connections": count,
            "elapsed_seconds": round(time.monotonic() - start, 3),
            "coverage": "Finite client-conditioned probes. Rejection means this offered combination failed; absence is not proof of no support. "
                        "No backend/dependency discovery, exhaustive client profiles, revocation, SSLv2/SSLv3, STARTTLS, QUIC or authenticated application traffic."}
