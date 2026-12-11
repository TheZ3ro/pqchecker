#!/usr/bin/env python3
"""pqchecker.py - report the algorithm and size of local SSH, age and OpenPGP keys.

No key material is ever printed; quantum-weak keys are shown in red.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
from enum import Enum
from pathlib import Path

RED, Z = ("\033[31m", "\033[0m") if sys.stdout.isatty() else ("", "")
HOME = Path.home()


class Key:
    class Algo(str, Enum):
        """Algorithms this tool knows; anything else stays a plain string."""
        RSA = "RSA"
        DSA = "DSA"
        ECDSA = "ECDSA"
        ECDSA_SK = "ECDSA-SK"
        ECDH = "ECDH"
        EDDSA = "EdDSA"
        ELGAMAL = "ElGamal"
        ED25519 = "ED25519"
        ED25519_SK = "ED25519-SK"
        X25519 = "X25519"
        MLKEM768X25519 = "X25519+ML-KEM-768"

        def __str__(self):
            return self.value

    WEAK = {Algo.DSA, Algo.ECDSA, Algo.ECDSA_SK, Algo.ECDH, Algo.EDDSA, Algo.ELGAMAL,
            Algo.ED25519, Algo.ED25519_SK, Algo.X25519}
    RSA_SAFE = 2048          # RSA above this many bits is treated as pq-okish

    def __init__(self, algo, bits=None, *extra):
        try:
            algo = self.Algo(algo)      # an unknown algorithm name stays a plain string
        except ValueError:
            pass
        self.algo, self.bits, self.extra = algo, bits, extra

    def weak(self):
        if self.algo is self.Algo.RSA:
            return self.bits is not None and self.bits <= self.RSA_SAFE
        return self.algo in self.WEAK

    def __repr__(self):
        cell = f"{self.algo:<17}" if self.bits is None else f"{self.algo:<8} {self.bits:>4} bit"
        if self.weak():
            cell = f"{RED}{cell}{Z}"
        return f"   {cell}  {'  '.join(self.extra)}".rstrip()


# GnuPG --with-colons algorithm numbers and age bech32 HRPs -> Key.Algo
ALGO = {"1": Key.Algo.RSA, "2": Key.Algo.RSA, "3": Key.Algo.RSA,
        "16": Key.Algo.ELGAMAL, "17": Key.Algo.DSA, "18": Key.Algo.ECDH,
        "19": Key.Algo.ECDSA, "20": Key.Algo.ELGAMAL, "22": Key.Algo.EDDSA}
AGE = {"age": Key.Algo.X25519, "age1pq": Key.Algo.MLKEM768X25519,   # public recipients
       "AGE-SECRET-KEY-": Key.Algo.X25519, "AGE-SECRET-KEY-PQ-": Key.Algo.MLKEM768X25519}


def run(*cmd, home=None):
    """stdout of a command, or "" when it is not installed."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True,
                              env=dict(os.environ, GNUPGHOME=str(home)) if home else None).stdout
    except OSError:
        return ""


def env_path(var, *sub):
    return Path(os.environ[var], *sub) if os.environ.get(var) else None


def ssh_key(path, *extra):
    m = re.search(r"^(\d+) \S+ .*\((.+)\)$", run("ssh-keygen", "-lf", path), re.M)
    return Key(m[2], int(m[1]), *extra) if m else None


def gpg_keys(colons, *extra):
    keys, key = [], None
    for line in colons.splitlines():
        f = line.split(":")
        if f[0] == "pub":
            key, bits = ALGO.get(f[3], "algo" + f[3]), int(f[2])
        elif f[0] == "uid" and key:
            keys.append(Key(key, bits, *extra, f[9]))
            key = None
    return keys


def gpg_file(path, *extra):
    return gpg_keys(run("gpg", "--with-colons", "--import-options", "show-only", "--import", path), *extra)


def age_kind(token):
    hrp = token.rsplit("1", 1)[0]
    if hrp in AGE:
        return ("identity" if hrp.startswith("AGE-") else "recipient"), AGE[hrp]
    if hrp.startswith("age1"):
        return "recipient", "plugin:" + hrp[4:]
    if hrp.startswith("AGE-PLUGIN-"):
        return "identity", "plugin:" + hrp[11:].rstrip("-")

def age_keys(path, *extra):
    with open(path, errors="ignore") as fh:
        tokens = [w for w in fh.read().split() if w.startswith(("age1", "AGE-"))]
    return [Key(algo, None, *extra, kind) for kind, algo in map(age_kind, tokens) if kind]


def file_keys(path):
    name = Path(path).name
    if key := ssh_key(path, name, "(SSH/PEM)"):
        return [key]
    return gpg_file(path, name, "(OpenPGP)") or age_keys(path, name, "(age)")


def redundant_pub(path):
    return path.name.endswith(".pub") and path.with_suffix("").exists()


def section_ssh():
    print("== SSH keys ==")
    found = False
    for d in (HOME / ".ssh", env_path("USERPROFILE", ".ssh")):
        if not d or not d.is_dir():
            continue
        print(f" {d}/")
        for f in sorted(d.iterdir()):
            skip = f.name.startswith(("config", "known_hosts", "authorized_keys")) \
                or f.name.endswith((".old", ".bak")) or redundant_pub(f)
            if f.is_file() and not skip and (key := ssh_key(f, f.name)):
                print(key)
                found = True
    if not found:
        print("   (no SSH keys found)")


def section_gpg():
    print("== GnuPG public keys ==")
    home = Path(os.environ.get("GNUPGHOME") or HOME / ".gnupg")
    if not home.is_dir() and (appdata := env_path("APPDATA", "gnupg")):
        home = appdata
    if not home.is_dir():
        return print("   (no keyring found)")
    keys = gpg_keys(run("gpg", "--with-colons", "--list-keys", home=home))
    if not keys:
        return print(f"   (no public keys in {home})")
    print(*keys, sep="\n")


def section_thunderbird():
    print("== Thunderbird OpenPGP public keys ==")
    roots = [HOME / ".thunderbird", HOME / "Library/Thunderbird"]
    for var, sub in (("APPDATA", "Thunderbird"), ("USERPROFILE", "AppData/Roaming/Thunderbird")):
        if root := env_path(var, sub):
            roots.append(root)
    # <root>/<profile>/ on Linux, <root>/Profiles/<name>/ on macOS and Windows
    rings = sorted(ring for root in roots for pat in ("*/pubring.gpg", "*/*/pubring.gpg")
                   for ring in root.glob(pat))
    for ring in rings:
        print(f" {ring}")
        if keys := gpg_file(ring):
            print(*keys, sep="\n")
        else:
            print("   (no readable keys)")
    if not rings:
        print("   (no Thunderbird profile keyring found)")


def section_age():
    """age has no default identity file, so these are the conventional locations."""
    print("== age keys ==")
    config = Path(os.environ.get("XDG_CONFIG_HOME") or HOME / ".config")
    files = [p for p in (config / "age/keys.txt", env_path("APPDATA", "age/keys.txt"))
             if p and p.is_file()]
    for p in files:
        print(f" {p}")
        if keys := age_keys(p):
            print(*keys, sep="\n")
    if not files:
        print("   (no age key file found)")


def parse_args():
    ap = argparse.ArgumentParser(
        description="Report the algorithm and size of local SSH/OpenPGP/age keys.",
        epilog="Quantum-weak keys are shown in red.")
    ap.add_argument("path", nargs="?", type=Path, metavar="PATH",
                    help="directory or single key file to scan; by default the usual "
                         "SSH, GnuPG, Thunderbird and age locations are scanned")
    args = ap.parse_args()
    if args.path and not args.path.exists():
        ap.error(f"no such file or directory: {args.path}")
    return args


def scan_path(target):
    files = sorted(f for f in target.iterdir() if f.is_file()) if target.is_dir() else [target]
    print(f"== Keys in {target} ==")
    keys = [key for f in files if f == target or not redundant_pub(f) for key in file_keys(f)]
    if not keys:
        return print("   (no SSH/age/OpenPGP keys found)")
    print(*keys, sep="\n")


def main():
    args = parse_args()
    for tool in ("ssh-keygen", "gpg"):
        if not shutil.which(tool):
            print(f"warning: {tool} not found", file=sys.stderr)
    if args.path:
        return scan_path(args.path)
    section_ssh()
    print()
    section_gpg()
    print()
    section_thunderbird()
    print()
    section_age()


if __name__ == "__main__":
    main()
