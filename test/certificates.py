"""Makes certificates with OpenSSL for the tests: certificates.py FOLDER

Every case is a line in FOLDER/cases: the expected outcome of chain_check, the host, the file with what a server sends, the
file with what is trusted, and a title. OpenSSL checks each chain too, and the script fails if it judges otherwise.
"""
import datetime
import pathlib
import subprocess
import sys

folder = pathlib.Path(sys.argv[1])
folder.mkdir(parents=True, exist_ok=True)
now = datetime.datetime.now(datetime.timezone.utc)
cases = []


def openssl(*words, **options):
    return subprocess.run(["openssl", *map(str, words)], capture_output=True, text=True, **options)


def must(*words):
    result = openssl(*words)
    if result.returncode:
        sys.exit("openssl " + " ".join(map(str, words)) + "\n" + result.stderr)


def key(kind):
    path = folder / f"{kind}.key"
    if not path.exists():
        rsa = ["-algorithm", "RSA", "-pkeyopt"]
        options = {"p256": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
                   "p384": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
                   "ed": ["-algorithm", "ED25519"], "rsa": rsa + ["rsa_keygen_bits:2048"],
                   "rsa4096": rsa + ["rsa_keygen_bits:4096"], "weak": rsa + ["rsa_keygen_bits:1024"]}
        must("genpkey", *options[kind.split(".")[-1]], "-out", path)
    return path


CA = ["basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign,cRLSign"]
LEAF = ["basicConstraints=critical,CA:FALSE", "keyUsage=critical,digitalSignature", "extendedKeyUsage=serverAuth"]
SITE = LEAF + ["subjectAltName=DNS:site.test,DNS:*.wild.test,IP:127.0.0.1,IP:::1"]


def make(name, issuer=None, kind="p256", extensions=CA, days=(-10, 90), options=(), subject=None):
    """A certificate with a key of this kind, signed by the issuer or by itself."""
    config = folder / f"{name}.cnf"
    config.write_text("[req]\ndistinguished_name=dn\n[dn]\n[v3]\n" + "\n".join(extensions) + "\n")
    times = [(now + datetime.timedelta(days=d)).strftime("%Y%m%d%H%M%SZ") for d in days]
    signer = ["-CA", folder / f"{issuer}.pem", "-CAkey", folder / f"{issuer}.pem.key"] if issuer else []
    must("req", "-x509", "-new", "-key", key(kind), "-config", config, "-extensions", "v3", "-subj", subject or f"/O=Test/CN={name}",
         "-not_before", times[0], "-not_after", times[1], "-out", folder / f"{name}.pem", *signer, *options)
    (folder / f"{name}.pem.key").write_text(key(kind).read_text())


def join(names, name):
    path = folder / name
    path.write_text("".join((folder / f"{n}.pem").read_text() for n in names))
    return path


def case(outcome, title, sent, host="site.test", trusted="root", differs=False):
    """`differs` marks the chains that OpenSSL accepts and fortcrypt does not, or the reverse, None those of which versions of
    OpenSSL think differently."""
    number = len(cases) + 1
    chain = join(sent, f"chain{number}")
    trust = folder / f"{trusted}.pem"
    how = "-verify_ip" if host.replace(".", "").isdigit() or ":" in host else "-verify_hostname"
    result = openssl("verify", "-CAfile", trust, "-untrusted", chain, "-purpose", "sslserver", "-auth_level", "2", how,
                     host.rstrip("."), folder / f"{sent[0]}.pem")
    if differs is not None and ((result.returncode == 0) != (outcome == "good")) != differs:
        sys.exit(f"OpenSSL judges otherwise: {title}\n{result.stdout}{result.stderr}")
    cases.append(f"{outcome} {host} chain{number} {trusted}.pem {title}")


make("root", kind="p384")
make("inner", "root", "rsa")
make("site", "inner", extensions=SITE)
make("other", kind="rsa")
sent = ["site", "inner"]
case("good", "a usual chain", sent)
case("good", "a chain with the trusted certificate", sent + ["root"])
case("good", "needless certificates", ["site", "other", "root", "inner"])
case("good", "a name with capitals", sent, "SITE.Test")
case("good", "a name with a dot at the end", sent, "site.test.")
case("good", "a star for a label", sent, "a.wild.test")
case("wrong_host", "a star for two labels", sent, "a.b.wild.test")
case("wrong_host", "a star for no label", sent, "wild.test")
case("good", "an IPv4 address", sent, "127.0.0.1")
case("good", "an IPv6 address", sent, "0:0:0:0:0:0:0:1")
case("wrong_host", "another address", sent, "127.0.0.2")
case("wrong_host", "another host", sent, "site.test.example")
case("unknown", "no issuer", ["site"])
case("unknown", "another authority", sent, trusted="other")
for kind, options in (("ed", []), ("rsa", ["-sha512"]), ("rsa4096", ["-sha384"]), ("p384", ["-sha256"]), ("p256", ["-sha384"]),
                      ("rsa", ["-sha256", "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32"]),
                      ("rsa", ["-sha384", "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:48"])):
    n = len(cases)
    make(f"ca{n}", "root", kind)
    make(f"site{n}", f"ca{n}", kind, SITE, options=options)
    case("good", f"key {kind} {' '.join(options)}".strip().replace("  ", " "), [f"site{n}", f"ca{n}"])
make("sha1", "inner", extensions=SITE, options=["-sha1"])
case("unknown", "SHA-1", ["sha1", "inner"])
make("weak", "root", "weak")
make("weaksite", "weak", extensions=SITE)
case("unknown", "RSA with 1024 bits", ["weaksite", "weak"])
make("old", "inner", extensions=SITE, days=(-90, -1))
case("expired", "expired", ["old", "inner"])
make("early", "inner", extensions=SITE, days=(1, 90))
case("not_yet", "not valid yet", ["early", "inner"])
make("oldinner", "root", "rsa", days=(-90, -1))
make("belowold", "oldinner", extensions=SITE)
case("expired", "an expired authority", ["belowold", "oldinner"])
make("oldroot", days=(-90, -1))
make("belowroot", "oldroot", extensions=SITE)
case("expired", "an expired trusted authority", ["belowroot"], trusted="oldroot")
make("noca", "root", "rsa", extensions=LEAF)
make("belowno", "noca", extensions=SITE)
case("not_allowed", "issued by a certificate that is no authority", ["belowno", "noca"])
make("nosign", "root", "rsa", ["basicConstraints=critical,CA:TRUE", "keyUsage=critical,digitalSignature"])
make("belownosign", "nosign", extensions=SITE)
case("not_allowed", "issued with a key for something else", ["belownosign", "nosign"])
make("short", "root", "rsa", ["basicConstraints=critical,CA:TRUE,pathlen:0", "keyUsage=critical,keyCertSign"])
make("shortsite", "short", extensions=SITE)
case("good", "a path of the allowed length", ["shortsite", "short"])
make("deeper", "short", "p384")
make("deepsite", "deeper", extensions=SITE)
case("not_allowed", "a path that is too long", ["deepsite", "deeper", "short"])
make("client", "inner", extensions=LEAF[:2] + ["extendedKeyUsage=clientAuth", SITE[3]])
case("not_allowed", "a certificate for clients", ["client", "inner"])
make("agree", "inner", extensions=[LEAF[0], "keyUsage=critical,keyAgreement", SITE[3]])
case("not_allowed", "a key that may not sign", ["agree", "inner"], differs=True)
make("strange", "inner", extensions=SITE + ["1.2.3.4=critical,ASN1:NULL"])
case("damaged", "an unknown critical extension", ["strange", "inner"])
make("curious", "inner", extensions=SITE + ["1.2.3.4=ASN1:NULL"])
case("good", "an unknown extension", ["curious", "inner"])
make("common", "inner", extensions=LEAF, subject="/CN=site.test")
case("wrong_host", "a host in the common name only", ["common", "inner"], differs=None)     # good for OpenSSL 3
make("self", extensions=SITE)
case("unknown", "signed by itself", ["self"])
case("good", "signed by itself and trusted", ["self"], trusted="self")
long = [f"long{i}" for i in range(9)]
for above, name in zip(["root"] + long, long):
    make(name, above)
make("longsite", long[-1], extensions=SITE)
case("good", "ten certificates", ["longsite"] + long[::-1])

NO = "not_allowed"
LIMITS = {                      # outcome for a certificate with names of all kinds, and for a.wild.test alone
    "permitted;DNS:site.test": (NO, NO),
    "permitted;DNS:test": ("good", "good"),
    "permitted;DNS:.wild.test": (NO, "good"),
    "excluded;DNS:b.wild.test": ("good", "good"),
    "excluded;DNS:wild.test": (NO, NO),
    "excluded;IP:127.0.0.0/255.0.0.0": (NO, "good"),
    "permitted;IP:10.0.0.0/255.0.0.0": (NO, "good"),
    "permitted;IP:127.0.0.0/255.0.0.0": ("good", "good"),
    "excluded;dirName:who": ("good", "good"),
    "permitted;dirName:who": (NO, NO),
}
for text, (whole, plain) in LIMITS.items():
    n = len(cases)
    make(f"limit{n}", "root", "rsa", CA + [f"nameConstraints=critical,{text}", "[who]", "O=Nobody"])
    make(f"limited{n}", f"limit{n}", extensions=LEAF + ["subjectAltName=DNS:site.test,DNS:*.wild.test,IP:127.0.0.1"])
    case(whole, f"limit {text}", [f"limited{n}", f"limit{n}"])
    make(f"plain{n}", f"limit{n}", extensions=LEAF + ["subjectAltName=DNS:a.wild.test"])
    case(plain, f"limit {text}, one name", [f"plain{n}", f"limit{n}"], "a.wild.test")
    if text == "excluded;DNS:b.wild.test":
        case(NO, "a star that covers an excluded host", [f"limited{n}", f"limit{n}"], "b.wild.test", differs=True)
(folder / "cases").write_text("\n".join(cases) + "\n")
