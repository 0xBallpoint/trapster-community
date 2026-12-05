"""
Regenerate trapster/modules/resources/openssh_algorithms.json: the algorithm lists sshd sends
in its KEXINIT, for every OpenSSH release since 6.6, built from the OpenSSH sources.

- kex, ciphers, MACs, compression: the server defaults of the release's myproposal.h, expanded
  with the C preprocessor as a distribution build would (OpenSSL with ECC, GCM, SHA-256).
- host key algorithms: sshd lists them from its host keys (RSA, ECDSA, Ed25519, the keys
  distributions generate), with the RSA signature order of the release (sshd.c, list_hostkey_types).
- from 9.6, sshd appends "ext-info-s,kex-strict-s-v00@openssh.com" (kex.c).

Distribution patches are applied at runtime by trapster.modules.ssh (captured from real servers).
The file's "rhel" part holds lists captured from RHEL-family servers: it is kept as is.

Usage: python3 scripts/openssh_algorithms.py   (needs network access and cpp)
"""
import json
import re
import subprocess
import urllib.request

REPO = "https://raw.githubusercontent.com/openssh/openssh-portable"
TAGS = "https://api.github.com/repos/openssh/openssh-portable/tags?per_page=100&page=%d"
OUTPUT = "trapster/modules/resources/openssh_algorithms.json"
FLAGS = ["-DWITH_OPENSSL", "-DOPENSSL_HAS_ECC", "-DOPENSSL_HAS_NISTP521", "-DOPENSSL_HAVE_EVPGCM",
         "-DHAVE_EVP_SHA256", "-DOPENSSL_HAVE_EVPCTR", "-DHAVE_EVP_RIPEMD160"]
# 6.6 still names its server lists KEX_DEFAULT_*
MACROS = {"kex": ["KEX_SERVER_KEX", "KEX_DEFAULT_KEX"], "hostkey": ["KEX_DEFAULT_PK_ALG"],
          "enc": ["KEX_SERVER_ENCRYPT", "KEX_DEFAULT_ENCRYPT"], "mac": ["KEX_SERVER_MAC", "KEX_DEFAULT_MAC"],
          "comp": ["KEX_DEFAULT_COMP"]}


def fetch(url):
    with urllib.request.urlopen(url, timeout=30) as response:  # noqa: S310 (fixed https URL)
        return response.read().decode(errors="replace")


def releases():
    tags = []
    for page in range(1, 4):
        tags += [t["name"] for t in json.loads(fetch(TAGS % page))]
    found = {}
    for tag in tags:
        match = re.fullmatch(r"V_(\d+)_(\d+)_P(\d+)", tag)
        if match:
            major, minor, portable = map(int, match.groups())
            if (major, minor) >= (6, 6) and portable >= found.get((major, minor), (0, ""))[0]:
                found[(major, minor)] = (portable, tag)
    return {version: tag for version, (_, tag) in sorted(found.items())}


def server_defaults(tag):
    source = fetch(f"{REPO}/{tag}/myproposal.h")
    probe = source + "\n" + "\n".join(
        f"@@{name}@@ " + next(m for m in macros if re.search(rf"define\s+{m}\b", source))
        for name, macros in MACROS.items())
    expanded = subprocess.run(["cpp", "-P", *FLAGS, "-"], input=probe, capture_output=True,  # noqa: S603, S607 (dev script)
                              text=True, check=True).stdout
    return {name: "".join(re.findall(r'"([^"]*)"', re.search(rf"@@{name}@@ (.*)", expanded).group(1))).split(",")
            for name in MACROS}


def host_key_algorithms(version, defaults):
    if version < (7, 2):
        rsa = ["ssh-rsa"]
    elif version < (7, 8):
        rsa = ["ssh-rsa", "rsa-sha2-512", "rsa-sha2-256"]  # appended unfiltered after the key name
    else:
        rsa = [a for a in ("rsa-sha2-512", "rsa-sha2-256", "ssh-rsa") if a in defaults]
    return rsa + [a for a in ("ecdsa-sha2-nistp256", "ssh-ed25519") if a in defaults]


def main():
    profiles, table = [], {}
    for version, tag in releases().items():
        defaults = server_defaults(tag)
        profile = {
            "kex": defaults["kex"] + (["ext-info-s", "kex-strict-s-v00@openssh.com"] if version >= (9, 6) else []),
            "hostkey": host_key_algorithms(version, defaults["hostkey"]),
            "enc": defaults["enc"], "mac": defaults["mac"], "comp": defaults["comp"],
        }
        if profile not in profiles:
            profiles.append(profile)
        table[f"{version[0]}.{version[1]}"] = profiles.index(profile)
        print(tag, "-> profile", profiles.index(profile))
    with open(OUTPUT) as f:
        rhel = json.load(f).get("rhel")  # captured by hand, not generated
    with open(OUTPUT, "w") as f:
        json.dump({"releases": table, "profiles": profiles, "rhel": rhel}, f, indent=1)


if __name__ == "__main__":
    main()
