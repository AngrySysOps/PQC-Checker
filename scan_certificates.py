#!/usr/bin/env python3
"""Assess endpoint certificates and bounded TLS capabilities; not a global PQC validator."""
import argparse
import concurrent.futures
import csv
import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
from urllib.parse import urlsplit
import endpoint_tls

PEM = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)
CURVES = {"prime256v1": "P-256", "secp256r1": "P-256",
          "1.2.840.10045.3.1.7": "P-256", "secp384r1": "P-384",
          "1.3.132.0.34": "P-384", "secp521r1": "P-521"}


def run(args, data=None, timeout=10):
    return subprocess.run(args, input=data, text=True, capture_output=True,
                          encoding="utf-8", errors="replace", timeout=timeout,
                          env={**os.environ, "LC_ALL": "C"})


def parse_endpoint(value):
    """Accept hostname[:port], bracketed IPv6, or an https:// URL."""
    value = value.strip()
    url = urlsplit(value if "://" in value else "//" + value)
    if url.scheme and url.scheme != "https":
        raise ValueError("only direct TLS is supported; use https:// or host:port")
    if url.username or url.password or url.query or url.fragment:
        raise ValueError("credentials, query strings and fragments are not endpoints")
    host = url.hostname
    port = url.port if url.port is not None else 443
    if not host or not 1 <= port <= 65535:
        raise ValueError("a hostname and valid port are required")
    host = host.encode("idna").decode("ascii")
    if host.startswith("-") or any(c.isspace() for c in host) or "\x00" in host:
        raise ValueError("invalid hostname")
    try:
        ipaddress.ip_address(host)
        sni = None
    except ValueError:
        sni = host
    address = "[{}]:{}".format(host, port) if ":" in host else "{}:{}".format(host, port)
    return address, sni


def describe_certificate(pem, index, openssl):
    proc = run([openssl, "x509", "-noout", "-text", "-subject", "-issuer",
                "-dates", "-nameopt", "RFC2253"], pem + "\n")
    if proc.returncode:
        raise ValueError("certificate could not be decoded: " + proc.stderr.strip()[:300])
    text = proc.stdout

    def field(pattern, default="unknown"):
        match = re.search(pattern, text, re.M)
        return match.group(1).strip() if match else default

    # Public-key algorithm and curve, NOT the signature hash or ephemeral TLS group.
    algorithm = field(r"Public Key Algorithm:\s*(.+)")
    curve = field(r"ASN1 OID:\s*(.+)", "")
    curve = CURVES.get(curve, curve or field(r"NIST CURVE:\s*(.+)", ""))
    if "rsa" in algorithm.lower():
        key_type = "RSA"
    elif algorithm == "id-ecPublicKey":
        key_type = curve or "EC (curve unknown)"
    else:
        key_type = algorithm
    subject = field(r"^subject\s*=\s*(.*)")
    issuer = field(r"^issuer\s*=\s*(.*)")
    ca_match = re.search(r"X509v3 Basic Constraints:[^\n]*\n\s*CA:(TRUE|FALSE)", text)
    is_ca = ca_match.group(1) == "TRUE" if ca_match else None
    role = "leaf" if index == 0 else ("CA" if is_ca else "additional_certificate")
    san_block = re.search(r"X509v3 Subject Alternative Name:[^\n]*\n(.*?)(?=\n\s*(?:X509v3|Signature Algorithm|Authority Information Access)|\n\s*\n|\Z)", text, re.S)
    sans = re.findall(r"(?:DNS|IP Address):[^,\n]+", san_block.group(1)) if san_block else []
    now = datetime.datetime.now(datetime.timezone.utc)
    validity = {}
    for label, pattern in [("not_before", r"^notBefore=(.*)"), ("not_after", r"^notAfter=(.*)")]:
        value = field(pattern)
        try:
            validity[label] = datetime.datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            validity[label] = None
    result = {
        "index": index, "role": role, "is_ca": is_ca,
        "subject": subject, "issuer": issuer, "key_type": key_type,
        "public_key_algorithm": algorithm, "curve": curve,
        "key_bits": field(r"(?:Public-Key|Public Key):\s*\((\d+) bit\)"),
        "signature_algorithm": field(r"Signature Algorithm:\s*(.+)"),
        "not_before": field(r"^notBefore=(.*)"), "not_after": field(r"^notAfter=(.*)"),
        "self_issued": subject == issuer,
        "subject_alternative_names": sans,
        "expired": now > validity["not_after"] if validity["not_after"] else None,
        "not_yet_valid": now < validity["not_before"] if validity["not_before"] else None,
        "days_until_expiry": int((validity["not_after"] - now).total_seconds() // 86400) if validity["not_after"] else None,
        "sha256": hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest(),
    }
    return result


def scan(endpoint, openssl="openssl", timeout=10, capabilities=None, assessment_options=None):
    result = {"endpoint": endpoint, "observed_at_utc": datetime.datetime.now(
        datetime.timezone.utc).isoformat(), "status": "error", "error": "",
        "leaf_key_type": "unknown", "p256_leaf_observed": "unknown",
        "p256_ca_observed": "unknown", "chain_assessment": "not_validated",
        "certificates": [], "chain_pem": "", "openssl_exit_code": None,
        "capture_timed_out": False}
    try:
        address, sni = parse_endpoint(endpoint)
        args = [openssl, "s_client", "-connect", address, "-showcerts", "-no_ign_eof"]
        if sni:
            args += ["-servername", sni]
        if capabilities:
            if "-status" in capabilities["flags"]["s_client"]:
                args += ["-status"]
            if "-alpn" in capabilities["flags"]["s_client"]:
                args += ["-alpn", "h2,http/1.1"]
        try:
            proc = run(args, "", timeout)
            output, stderr = proc.stdout, proc.stderr
            result["openssl_exit_code"] = proc.returncode
        except subprocess.TimeoutExpired as exc:
            def decode(value):
                return value.decode(errors="replace") if isinstance(value, bytes) else value or ""
            output, stderr = decode(exc.stdout), decode(exc.stderr)
            result["capture_timed_out"] = True
        certs = PEM.findall(output)
        if not certs:
            raise ValueError("no certificate received" + (" (timeout)" if result["capture_timed_out"] else "")
                             + ": " + stderr.strip()[-500:])
        result["chain_pem"] = "\n".join(certs) + "\n"
        result["certificates"] = [describe_certificate(p, i, openssl) for i, p in enumerate(certs)]
        info = result["certificates"]
        result.update(status="certificates_observed", leaf_key_type=info[0]["key_type"],
                      p256_leaf_observed=info[0]["key_type"] == "P-256",
                      p256_ca_observed=any(c["is_ca"] is True and c["key_type"] == "P-256" for c in info))
        result["chain_assessment"] = ("P256_CA_PRESENTED_REVIEW_REQUIRED" if result["p256_ca_observed"]
                                       else "NO_P256_CA_OBSERVED_FULL_PATH_UNKNOWN")
        result["collection_negotiation"] = endpoint_tls.extract_handshake(output + stderr)
        if capabilities:
            result["tls_assessment"] = endpoint_tls.assess(endpoint, address, sni, certs,
                                                           capabilities, timeout=timeout, **(assessment_options or {}))
            tls = result["tls_assessment"]
            result.update(negotiated_protocol=tls["default_negotiation"].get("protocol"),
                          negotiated_cipher=tls["default_negotiation"].get("cipher"),
                          negotiated_key_exchange=tls["default_negotiation"].get("key_exchange"),
                          negotiated_signature=tls["default_negotiation"].get("handshake_signature"),
                          identity_and_trust=tls["verification"]["status"],
                          hostname_check=tls["verification"]["hostname"],
                          hybrid_observed=tls["hybrid_observed"],
                          accepted_protocols="; ".join(tls["accepted_protocols"]),
                          accepted_tls13_groups="; ".join(tls["accepted_tls13_groups"]))
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        result["status"] = "error"
        result["error"] = str(exc)
    return result


def csv_safe(value):
    # Endpoint names and certificate fields are untrusted spreadsheet input.
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def write_csv(path, rows, fields):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows({k: csv_safe(v) for k, v in row.items()} for row in rows)


def read_targets(target=None, csv_file=None, column="fqdn"):
    if csv_file is not None:
        with Path(csv_file).open(newline="", encoding="utf-8-sig") as handle:
            reader = csv.DictReader(handle)
            if not reader.fieldnames:
                raise ValueError("CSV has no header")
            names = [name.strip().lower() for name in reader.fieldnames]
            if len(set(names)) != len(names):
                raise ValueError("CSV has duplicate column names")
            reader.fieldnames = names
            column = column.strip().lower()
            if column not in names:
                raise ValueError("CSV needs a '{}' header; use --column for a different name".format(column))
            values = []
            for row in reader:
                if None in row:
                    raise ValueError("CSV row {} has too many fields".format(reader.line_num))
                value = (row.get(column) or "").strip()
                if not value:
                    continue
                port = (row.get("port") or "").strip() if column != "port" else ""
                if port:
                    parsed = urlsplit(value if "://" in value else "//" + value)
                    if parsed.port is not None:
                        raise ValueError("CSV row {} has ports in both endpoint and port column".format(reader.line_num))
                    address, _ = parse_endpoint(value)
                    host = address.rsplit(":", 1)[0]
                    if not port.isdecimal() or not 1 <= int(port) <= 65535:
                        raise ValueError("CSV row {} has an invalid port".format(reader.line_num))
                    value = host + ":" + str(int(port))
                values.append(value)
    elif Path(target).is_file():
        source = Path(target)
        if source.suffix.lower() == ".csv":
            return read_targets(csv_file=source, column=column)
        values = [line.strip() for line in source.read_text(encoding="utf-8-sig").splitlines()
                  if line.strip() and not line.lstrip().startswith("#")]
    else:
        if target.lower().endswith((".txt", ".csv")):
            raise ValueError("input file not found: " + target)
        values = [target]
    values = list(dict.fromkeys(values))
    if not values:
        raise ValueError("endpoint list is empty")
    return values


def discovery_summary(result):
    """Spreadsheet-friendly observations, without turning unknowns into passes."""
    probes = result.get("tls_assessment", {}).get("probes", [])
    default = next((p for p in probes if p["id"] == "default"), {})
    negotiated = default.get("negotiated", {}) if default.get("status") == "accepted" else {}
    protocol = negotiated.get("protocol")
    group = negotiated.get("key_exchange") or ""
    cipher = negotiated.get("cipher") or ""
    key = "Unknown"
    hybrids = {"X25519MLKEM768": "Hybrid X25519", "SecP256r1MLKEM768": "Hybrid P-256",
               "SecP384r1MLKEM1024": "Hybrid P-384"}
    if group:
        key = next((label for name, label in hybrids.items() if name.lower() in group.lower()), None)
        if key is None:
            key = "Other PQ" if "mlkem" in group.lower() else (
                "Classical" if any(x in group.lower() for x in ("x25519", "x448", "p-", "secp", "ecdh", "dh," , "ffdhe")) else "Unknown")
    certs = result.get("certificates", [])
    cert = certs[0] if certs else {}
    family = cert.get("key_type", "unknown")
    bits = str(cert.get("key_bits", ""))
    cert_label = "Unknown"
    if family == "RSA" and bits.isdigit():
        cert_label = "RSA ≤2048" if int(bits) <= 2048 else "RSA ≥3072" if int(bits) >= 3072 else "Other"
    elif family in ("P-256", "P-384", "P-521"):
        cert_label = "ECDSA " + family
    elif family.upper() == "ED25519":
        cert_label = "Ed25519"
    elif family != "unknown":
        cert_label = "Other"
    encryption = "Unknown"
    if cipher:
        encryption = ("AES-256-GCM" if "AES_256_GCM" in cipher or "AES256-GCM" in cipher else
                      "AES-128-GCM" if "AES_128_GCM" in cipher or "AES128-GCM" in cipher else
                      "ChaCha20-Poly1305" if "CHACHA20" in cipher else "Other")
    notes = []
    if group:
        notes.append("Key exchange: " + group)
    if family == "RSA" and bits.isdigit():
        notes.append("Certificate: RSA-" + bits)
    hybrid_probes = [p for p in probes if p.get("offer") in hybrids]
    accepted = [p["offer"] for p in hybrid_probes if p["status"] == "accepted"]
    if accepted:
        notes.append("Hybrid offers accepted: " + ", ".join(accepted))
    elif len(hybrid_probes) == 3 and all(p["status"] == "peer_rejected_combination" for p in hybrid_probes):
        notes.append("Three hybrid ML-KEM offers rejected")
    else:
        notes.append("Hybrid support not established")
    if result.get("p256_ca_observed") is True:
        notes.append("P-256 CA presented: review required")
    if "TLSv1.2" in result.get("tls_assessment", {}).get("accepted_protocols", []):
        notes.append("TLS 1.2 also accepted")
    if result.get("identity_and_trust") not in (None, "verified_for_selected_trust_store"):
        notes.append("Trust: " + result["identity_and_trust"])
    if result.get("error"):
        notes.append("Scan error; see report.json")
    if any(p["status"] in ("client_unavailable", "timeout", "connection_error", "inconclusive", "not_tested_budget", "negotiated_then_failed") for p in probes):
        notes.append("Some probes inconclusive or untested; see report.json")
    return {"Endpoint": result["endpoint"], "TLS 1.3 in use": "Yes" if protocol == "TLSv1.3" else "No" if protocol else "Unknown",
            "1. Key establishment": key, "2. Certificate key / size": cert_label,
            "3. Data encryption": encryption, "Comments": "; ".join(notes)}


def format_summary(rows):
    def clean(value):
        return " ".join(str(value).split()).replace("|", "/")
    blocks = []
    for row in rows:
        blocks.append("## " + clean(row["Endpoint"]) + "\n\n| Field | Result |\n|---|---|\n" +
                      "\n".join("| " + field + " | " + clean(value) + " |" for field, value in row.items() if field != "Endpoint"))
    return "\n\n".join(blocks) + "\n\nObserved with this scanner client; not a whole-application PQC verdict.\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("target", nargs="?", help="single FQDN[:port]/HTTPS URL, or a .txt/.csv file")
    inputs.add_argument("--csv", dest="csv_file", type=Path, help="CSV with an fqdn column and optional port")
    parser.add_argument("--column", default="fqdn", help="CSV endpoint column name (default: fqdn)")
    parser.add_argument("--out", type=Path, required=True, help="new output directory (must not already exist)")
    parser.add_argument("--openssl", help="explicit TLS client; default selects newest installed OpenSSL")
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--certificates-only", action="store_true", help="skip additional active TLS probes")
    parser.add_argument("--cipher-scan", choices=["none", "common", "all-local"], default="common",
                        help="TLS1.2 cipher catalog to probe (default: common); TLS1.3 suite probes always run")
    parser.add_argument("--max-probes", type=int, default=64, help="additional connection limit per endpoint (1..256)")
    parser.add_argument("--endpoint-budget", type=float, default=120, help="seconds for verification/additional probes per endpoint")
    parser.add_argument("--ca-file", type=Path, help="approved PEM trust bundle; otherwise OpenSSL's default trust store")
    parser.add_argument("--intermediates", type=Path, help="supplemental PEM intermediates, not trust anchors")
    args = parser.parse_args()
    if not 1 <= args.workers <= 32 or args.timeout <= 0 or args.endpoint_budget <= 0 or not 1 <= args.max_probes <= 256:
        parser.error("workers must be 1..32, max-probes 1..256, and timeout/budget positive")
    for path in [args.ca_file, args.intermediates]:
        if path and not path.is_file():
            parser.error("certificate bundle not found: " + str(path))
    try:
        executable = endpoint_tls.select_openssl(args.openssl)
        caps = None if args.certificates_only else endpoint_tls.client_capabilities(executable)
        endpoints = read_targets(args.target, args.csv_file, args.column)
    except (OSError, ValueError, csv.Error) as exc:
        parser.error(str(exc))
    try:
        args.out.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        parser.error("output directory already exists; choose a fresh path")
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        options = dict(budget=args.endpoint_budget, max_probes=args.max_probes, cipher_scan=args.cipher_scan,
                       ca_file=args.ca_file, intermediates=args.intermediates)
        results = list(pool.map(lambda value: scan(value, executable, args.timeout, caps, options), endpoints))
    certificates = []
    probes = []
    for i, result in enumerate(results):
        pem = result.pop("chain_pem")
        if pem:
            name = "{:04d}-presented-chain.pem".format(i + 1)
            (args.out / name).write_text(pem)
            result["evidence_file"] = name
        certificates.extend({"endpoint": result["endpoint"], **cert} for cert in result["certificates"])
        probes.extend({**probe, **probe.get("negotiated", {})} for probe in result.get("tls_assessment", {}).get("probes", []))
    version = run([executable, "version"]).stdout.strip()
    (args.out / "report.json").write_text(json.dumps({
        "scanner_version": "2.0", "tls_client": version, "client_capabilities": caps,
        "scan_settings": {"certificates_only": args.certificates_only, "cipher_scan": args.cipher_scan,
                          "max_probes": args.max_probes, "endpoint_budget_seconds": args.endpoint_budget,
                          "probe_timeout_seconds": args.timeout, "workers": args.workers},
        "scope": "Direct TLS endpoint observations and finite client-conditioned probes. "
                 "Verification uses the selected OpenSSL trust store, not browser policy. "
                 "No application/dependency discovery, exhaustive coverage or global PQC verdict. "
                 "No automatic issuer fetching or revocation checking.",
        "endpoints": results}, indent=2) + "\n")
    write_csv(args.out / "endpoints.csv", results, ["endpoint", "observed_at_utc", "status",
              "leaf_key_type", "p256_leaf_observed", "p256_ca_observed", "chain_assessment",
              "negotiated_protocol", "negotiated_cipher", "negotiated_key_exchange", "negotiated_signature",
              "accepted_protocols", "accepted_tls13_groups", "hybrid_observed", "identity_and_trust", "hostname_check",
              "capture_timed_out", "openssl_exit_code", "evidence_file", "error"])
    write_csv(args.out / "certificates.csv", certificates, ["endpoint", "index", "role", "is_ca",
              "subject", "issuer", "key_type", "curve", "key_bits", "signature_algorithm",
              "not_before", "not_after", "expired", "not_yet_valid", "days_until_expiry",
              "subject_alternative_names", "self_issued", "sha256"])
    write_csv(args.out / "probes.csv", probes, ["endpoint", "id", "kind", "offer", "status", "protocol",
              "cipher", "key_exchange", "handshake_signature", "signature_digest", "observed_at_utc",
              "elapsed_seconds", "exit_code", "diagnostic"])
    summaries = [discovery_summary(result) for result in results]
    summary = format_summary(summaries)
    (args.out / "summary.md").write_text(summary)
    write_csv(args.out / "summary.csv", summaries, list(summaries[0]) if summaries else [])
    print(summary)
    errors = sum(r["status"] == "error" for r in results)
    print("{} endpoints; {} errors. Reports: {}".format(len(results), errors, args.out))
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
