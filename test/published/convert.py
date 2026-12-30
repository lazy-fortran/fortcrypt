"""Writes the test vectors of Project Wycheproof and of NIST's ACVP server as lines for test_published.f90.

convert.py WYCHEPROOF/testvectors_v1 ACVP-FOLDER > LINES

A line has a method, 1 or 0 for the expected outcome, and texts in hexadecimal digits, "-" for an empty one.
"""
import json
import pathlib
import sys

lines = []


def line(method, good, *texts):
    lines.append(" ".join([method, "1" if good else "0"] + [t.lower() or "-" for t in texts]))


def groups(folder, name):
    return json.loads((folder / f"{name}_test.json").read_text())["testGroups"]


def signature_parts(text):
    """r and s of a signature in strict DER, or None."""
    b = bytes.fromhex(text)
    if len(b) < 2 or b[0] != 48 or b[1] >= 128 or b[1] != len(b) - 2:
        return None
    at, parts = 2, []
    for _ in range(2):
        if at + 2 > len(b) or b[at] != 2 or b[at + 1] >= 128 or b[at + 1] == 0:
            return None
        n = b[at + 1]
        v = b[at + 2:at + 2 + n]
        if len(v) != n or v[0] >= 128 or (n > 1 and v[0] == 0 and v[1] < 128):
            return None
        parts.append(v.hex())
        at += 2 + n
    return parts if at == len(b) else None


def wycheproof(folder):
    for g in groups(folder, "aes_gcm"):
        if g["keySize"] in (128, 256) and g["ivSize"] == 96 and g["tagSize"] == 128:
            for t in g["tests"]:
                line("gcm", t["result"] == "valid", t["key"], t["iv"], t["aad"], t["msg"], t["ct"], t["tag"])
    for g in groups(folder, "chacha20_poly1305"):
        if g["ivSize"] == 96:
            for t in g["tests"]:
                line("chacha", t["result"] == "valid", t["key"], t["iv"], t["aad"], t["msg"], t["ct"], t["tag"])
    for bits in (256, 384, 512):
        for g in groups(folder, f"hmac_sha{bits}"):
            for t in g["tests"]:
                line(f"hmac{bits}", t["result"] == "valid", t["key"], t["msg"], t["tag"])
        for g in groups(folder, f"hkdf_sha{bits}"):
            for t in g["tests"]:
                if t["size"] <= 255 * bits // 8:
                    line(f"hkdf{bits}", True, t["ikm"], t["salt"], t["info"], t["okm"])
    for g in groups(folder, "x25519"):
        for t in g["tests"]:
            line("x25519", int(t["shared"], 16) != 0, t["public"], t["private"], t["shared"])
    for g in groups(folder, "ed25519"):
        for t in g["tests"]:
            if t["result"] == "acceptable":     # keys of small order, where implementations may differ
                continue
            line("ed25519", t["result"] == "valid", g["publicKey"]["pk"], t["msg"], t["sig"])
    for bits in (256, 384):
        for g in groups(folder, f"ecdh_secp{bits}r1_ecpoint"):
            for t in g["tests"]:
                secret = t["private"].lstrip("0").rjust(bits // 4, "0")[-bits // 4:]
                if t["public"][:2] == "04" or t["result"] == "invalid":
                    line(f"ecdh{bits}", t["result"] == "valid", t["public"], secret, t["shared"])
        for hash_bits in (256, 384, 512):
            if not (folder / f"ecdsa_secp{bits}r1_sha{hash_bits}_test.json").exists():
                continue
            for g in groups(folder, f"ecdsa_secp{bits}r1_sha{hash_bits}"):
                for t in g["tests"]:
                    parts = signature_parts(t["sig"])
                    if parts is None:       # these belong to the test of the DER reader
                        assert t["result"] != "valid"
                        continue
                    line(f"ecdsa{bits}.{hash_bits}", t["result"] == "valid", g["publicKey"]["uncompressed"], t["msg"], *parts)
    for path in sorted(folder.glob("rsa_signature_*_test.json")):
        data = json.loads(path.read_text())
        for g in data["testGroups"]:
            if g["sha"] in ("SHA-256", "SHA-384", "SHA-512") and g["keySize"] <= 4096:
                for t in g["tests"]:
                    if t["result"] != "acceptable":
                        line("rsa" + g["sha"][4:], t["result"] == "valid", g["publicKey"]["modulus"],
                             g["publicKey"]["publicExponent"], t["msg"], t["sig"])
    for path in sorted(folder.glob("rsa_pss_*_test.json")):
        data = json.loads(path.read_text())
        for g in data["testGroups"]:
            if g["sha"] in ("SHA-256", "SHA-384", "SHA-512") and g.get("mgfSha") == g["sha"] and g["keySize"] <= 4096:
                for t in g["tests"]:
                    if t["result"] != "acceptable":
                        line("pss" + g["sha"][4:], t["result"] == "valid", g["publicKey"]["modulus"],
                             g["publicKey"]["publicExponent"], t["msg"], t["sig"], "%04x" % g["sLen"])


def acvp(folder):
    def cases(name):
        for g in json.loads((folder / f"{name}.json").read_text())["testGroups"]:
            if g["parameterSet"] == "SLH-DSA-SHA2-128s":
                for t in g["tests"]:
                    yield g, t

    for _, t in cases("SLH-DSA-keyGen-FIPS205"):
        line("slh-key", True, t["skSeed"] + t["skPrf"] + t["pkSeed"], t["sk"], t["pk"])
    for g, t in cases("SLH-DSA-sigGen-FIPS205"):
        if g["signatureInterface"] == "external" and g["preHash"] == "pure":
            line("slh-sign", True, t["sk"], t["message"], t["context"], t.get("additionalRandomness", ""), t["signature"])
    for g, t in cases("SLH-DSA-sigVer-FIPS205"):
        if g["signatureInterface"] == "external" and g["preHash"] == "pure":
            line("slh-verify", t["testPassed"], t["pk"], t["message"], t["context"], t["signature"])


wycheproof(pathlib.Path(sys.argv[1]))
acvp(pathlib.Path(sys.argv[2]))
print("\n".join(lines))
