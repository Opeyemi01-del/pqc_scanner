#!/usr/bin/env python3
"""
pqc_scanner.py - a starter crypto inventory tool.

Two modes:
  code  : scan a folder of source files for quantum-vulnerable crypto usage
  tls   : inspect a host's TLS certificate and negotiated protocol

Usage:
  pip install cryptography
  python pqc_scanner.py code ./my_project
  python pqc_scanner.py tls example.com
  python pqc_scanner.py tls example.com --port 8443
"""

from dataclasses import dataclass, asdict
from pathlib import Path


@dataclass(frozen=True)
class Finding:
    category: str
    algorithm: str
    path: str
    line_no: int
    snippet: str

import subprocess
import ast
import sys
import json
import argparse
import re
import tomllib
import socket
import ssl
from collections import Counter
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives import serialization
# ---------------------------------------------------------------- code scan

# Detection rules live in rules.toml, next to this file
RULES = tomllib.loads(
    Path(__file__).with_name("rules.toml").read_text(encoding="utf-8")
)

QUANTUM_VULNERABLE = {
    name: rule["pattern"]
    for name, rule in RULES.items()
    if rule["category"] == "quantum-vulnerable"
}
CLASSICALLY_WEAK = {
    name: rule["pattern"]
    for name, rule in RULES.items()
    if rule["category"] == "classically-weak"
}

# "Small key" is not a text pattern, so it stays in the code
SEVERITY = {name: rule["severity"] for name, rule in RULES.items()}
SEVERITY["Small key"] = 4

REMEDIATION = {name: rule["remediation"] for name, rule in RULES.items()}
REMEDIATION["Small key"] = "Use at least 3072-bit keys for now, then migrate to ML-KEM or ML-DSA"


# Hints that the code is already using or preparing for PQC
PQC_HINTS = r"\bML-?KEM\b|\bML-?DSA\b|\bSLH-?DSA\b|\bKyber\b|\bDilithium\b|\bSPHINCS|\bliboqs\b|\boqs\b"


EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".java",
    ".go",
    ".rs",
    ".c",
    ".cpp",
    ".h",
    ".cs",
    ".php",
    ".rb",
    ".yaml",
    ".yml",
    ".json",
    ".conf",
    ".cfg",
    ".sol",
    ".toml",
}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"}
PEM_EXTENSIONS = {".pem", ".crt", ".cer", ".key"}


PYTHON_CALLS = {
    "rsa.generate_private_key": "RSA",
    "ec.generate_private_key": "ECDSA/ECDH",
    "Ed25519PrivateKey.generate": "Ed25519/X25519",
    "hashlib.md5": "MD5",
    "hashlib.sha1": "SHA-1",
    "dsa.generate_private_key": "DSA",
    "dh.generate_parameters": "Diffie-Hellman",
    "X25519PrivateKey.generate": "Ed25519/X25519",
    "DES.new": "DES/3DES",
    "DES3.new": "DES/3DES",
    "ARC4.new": "RC4",
}

def get_key_size(node):
    for kw in node.keywords:
        if kw.arg == "key_size" and isinstance(kw.value, ast.Constant):
            return kw.value.value
    return None


def find_python_calls(source):
    found = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call):
            parts = ast.unparse(node.func).split(".")
            name = ".".join(parts[-2:])
            if name in PYTHON_CALLS:
                found.append((node.lineno, PYTHON_CALLS[name]))
                size = get_key_size(node)
                if PYTHON_CALLS[name] in ("RSA", "DSA") and size is not None and size < 2048:
                    found.append((node.lineno, "Small key"))
    return sorted(found)

def describe_pem(data):
    try:
        if b"BEGIN CERTIFICATE-----" in data:
            key = x509.load_pem_x509_certificate(data).public_key()
        elif b"BEGIN PUBLIC KEY-----" in data:
            key = serialization.load_pem_public_key(data)
        elif b"PRIVATE KEY-----" in data:
            key = serialization.load_pem_private_key(data, password=None).public_key()
        else:
            return None
    except (ValueError, TypeError):
        return None  # damaged, unsupported or password-protected
    return describe_public_key(key)

def find_pem_keys(data):
    result = describe_pem(data)
    if result is None or not result[1]:
        return []
    kind, _, size = result[0].split()[0].partition("-")
    names = {"ECDSA": "ECDSA/ECDH", "Ed25519": "Ed25519/X25519", "Ed448": "Ed25519/X25519"}
    found = [names.get(kind, kind)]
    if size and int(size) < 2048:
        found.append("Small key")
    return found


def to_cbom(findings):
    components = {}
    for f in findings:
        if f.algorithm == "Small key":
            continue  # a weakness, not an algorithm
        if f.algorithm not in components:
            properties = {"assetType": "algorithm"}
            if f.category == "quantum-vulnerable":
                properties["algorithmProperties"] = {"nistQuantumSecurityLevel": 0}
            components[f.algorithm] = {
                "type": "cryptographic-asset",
                "name": f.algorithm,
                "cryptoProperties": properties,
                "evidence": {"occurrences": []},
            }
        components[f.algorithm]["evidence"]["occurrences"].append(
            {"location": f.path, "line": f.line_no}
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": list(components.values()),
    }



def scan_code(root: Path, json_file=None, fail_on_vulnerable=False, cbom_file=None):
    if not root.is_dir():
        sys.exit(f"Not a folder: {root}")
    compiled_vuln = {k: re.compile(v, re.I) for k, v in QUANTUM_VULNERABLE.items()}
    compiled_weak = {k: re.compile(v, re.I) for k, v in CLASSICALLY_WEAK.items()}
    pqc = re.compile(PQC_HINTS, re.I)

    findings = []  # (category, name, file, line_no, line)
    pqc_hits = 0
    files_scanned = 0

    for path in root.rglob("*"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file() or path.suffix.lower() not in EXTENSIONS | PEM_EXTENSIONS:
            continue
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        files_scanned += 1
        if path.suffix.lower() in PEM_EXTENSIONS:
            for name in find_pem_keys(path.read_bytes()):
                category = "quantum-vulnerable" if name in QUANTUM_VULNERABLE else "classically-weak"
                findings.append(Finding(category, name, str(path), 1, "key or certificate file"))
            continue
        lines = text.splitlines()
        code_lines = [
            (n, line)
            for n, line in enumerate(lines, 1)
            if not line.strip().startswith(("#", "//", "/*", "*"))
        ]
        pqc_hits += sum(1 for n, line in code_lines if pqc.search(line))

        hits = None
        if path.suffix.lower() == ".py":
            try:
                hits = find_python_calls(text)
            except SyntaxError:
                pass  # broken Python file: fall back to regex

        if hits is None:
            patterns = {**compiled_vuln, **compiled_weak}
            hits = [
                (n, name)
                for n, line in code_lines
                for name, rx in patterns.items()
                if rx.search(line)
            ]

        for n, name in hits:
            category = (
                "quantum-vulnerable"
                if name in QUANTUM_VULNERABLE
                else "classically-weak"
            )
            findings.append(Finding(category, name, str(path), n, lines[n - 1].strip()))

    print(f"\nScanned {files_scanned} files under {root}\n")
    for f in findings:
        print(
            f"[{f.category}] {f.algorithm:<16} {f.path}:{f.line_no}\n    {f.snippet[:100]}"
        )
    summary = Counter((f.category, f.algorithm) for f in findings)
    print("\n--- Summary ---")

    total = sum(SEVERITY.get(f.algorithm, 1) for f in findings)
    print(f"risk value:{total}")

    if json_file:
        report = [
            {
                **asdict(f),
                "remediation": REMEDIATION.get(f.algorithm, "Review manually"),
            }
            for f in findings
        ]
        with open(json_file, "w") as fh:
            json.dump({"risk_score": total, "findings": report}, fh, indent=2)
       
    if cbom_file:
        with open(cbom_file, "w") as fh:
            json.dump(to_cbom(findings), fh, indent=2)
            
    for (cat, name), count in summary.most_common():
        print(f"{cat:<20} {name:<16} {count}")
        print(f"    -> {REMEDIATION.get(name, 'Review manually')}")

    print(f"PQC-related mentions found: {pqc_hits}")
    print(
        "\nNote: regex matching gives false positives. Treat this as a "
        "starting inventory, then verify each hit by hand."
    )

    if fail_on_vulnerable and any(f.category == "quantum-vulnerable" for f in findings):
        sys.exit(1)


# ----------------------------------------------------------------- TLS scan


def describe_public_key(key):
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA-{key.key_size}", True
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"ECDSA ({key.curve.name})", True
    if isinstance(key, dsa.DSAPublicKey):
        return f"DSA-{key.key_size}", True
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", True
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", True
    return type(key).__name__, False


def check_hybrid(host, port):
    """True or False if the server accepts or refuses X25519MLKEM768, None if unknown."""
    command = ["openssl", "s_client", "-connect", f"{host}:{port}",
               "-servername", host, "-tls1_3", "-groups", "X25519MLKEM768"]
    try:
        result = subprocess.run(command, input="", capture_output=True, text=True,
                                errors="ignore", timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None  # openssl is missing, or the server did not answer
    if "group: X25519MLKEM768" in result.stdout:
        return True
    if "alert" in result.stderr:
        return False  # the server rejected the handshake
    return None  # for example, an openssl too old to know this group


def scan_tls(host: str, port: int):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=10) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            version = tls.version()
            cipher = tls.cipher()  # (name, protocol, secret_bits)

    cert = x509.load_der_x509_certificate(der)
    key_desc, vulnerable = describe_public_key(cert.public_key())

    print(f"\nHost:               {host}:{port}")
    print(f"TLS version:        {version}")
    print(f"Cipher suite:       {cipher[0]} ({cipher[2]}-bit)")
    print(f"Certificate key:    {key_desc}")
    print(f"Signature alg:      {cert.signature_algorithm_oid._name}")
    print(f"Issuer:             {cert.issuer.rfc4514_string()}")
    print(
        f"Valid until:        {cert.not_valid_after_utc if hasattr(cert, 'not_valid_after_utc') else cert.not_valid_after}"
    )

    print("\n--- Assessment ---")
    if vulnerable:
        print(
            "Certificate key is quantum-vulnerable (expected today; PQ certificates "
            "are not yet widely deployed)."
        )
        
    hybrid = check_hybrid(host, port)
    if hybrid is True:
        print("Hybrid key exchange: yes, the server accepts X25519MLKEM768.")
    elif hybrid is False:
        print(
            "Hybrid key exchange: no, the server refused X25519MLKEM768. "
            "Recorded traffic could be decrypted later by a quantum computer."
        )
    else:
        print(
            "Hybrid key exchange: could not check. This needs the openssl "
            "command, version 3.5 or newer, on your PATH."
        )


# --------------------------------------------------------------------- main


def main():
    parser = argparse.ArgumentParser(description="Starter crypto inventory scanner")
    sub = parser.add_subparsers(dest="mode", required=True)

    p_code = sub.add_parser("code", help="scan source files")
    p_code.add_argument("path", type=Path)
    p_code.add_argument("--json", dest="json_file")
    p_code.add_argument("--fail-on-vulnerable", action="store_true")
    p_code.add_argument("--cbom", dest="cbom_file")

    p_tls = sub.add_parser("tls", help="inspect a TLS endpoint")
    p_tls.add_argument("host")
    p_tls.add_argument("--port", type=int, default=443)

    args = parser.parse_args()
    if args.mode == "code":
        scan_code(args.path, args.json_file, args.fail_on_vulnerable,args.cbom_file)
    else:
        try:
            scan_tls(args.host, args.port)
        except ssl.SSLCertVerificationError as e:
            sys.exit(f"Could not verify the certificate for {args.host}: {e.verify_message}")
        except OSError as e:
            sys.exit(f"Could not connect to {args.host}:{args.port}: {e}")


if __name__ == "__main__":
    main()
