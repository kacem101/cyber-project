#!/usr/bin/env python3
"""Generate lab-only DKIM keys and CoreDNS zone/hosts files.

All keys and domains are synthetic and used only inside the isolated se-lab network.
"""
from __future__ import annotations

import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = Path(__file__).resolve().parents[2]
SECRETS = ROOT / "lab" / "secrets"
ZONES = ROOT / "lab" / "configs" / "coredns" / "zones"
COREDNS = ROOT / "lab" / "configs" / "coredns"
SECRETS.mkdir(parents=True, exist_ok=True)
ZONES.mkdir(parents=True, exist_ok=True)

DOMAINS = {
    "acme-lab.test": {"zone": "acme-lab.test", "spf_ip": "10.77.0.40", "role": "victim"},
    "acme-l4b.test": {"zone": "acme-l4b.test", "spf_ip": "10.77.0.99", "role": "lookalike"},
    "partner-lab.test": {"zone": "partner-lab.test", "spf_ip": "10.77.0.40", "role": "partner"},
}
UNPUBLISHED_KEYS = ["fake-acme-lab.test"]


def ensure_key(name: str) -> Path:
    path = SECRETS / f"{name}.key.pem"
    if not path.exists():
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        path.write_bytes(pem)
    return path


def public_b64(path: Path) -> str:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    pub = key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(pub).decode("ascii")


def chunks(text: str, size: int = 180) -> list[str]:
    return [text[i : i + size] for i in range(0, len(text), size)]


def dkim_txt(pub: str) -> str:
    parts = ['"v=DKIM1; k=rsa; p="'] + [f'"{c}"' for c in chunks(pub)]
    return "s1._domainkey IN TXT ( " + "\n    ".join(parts) + " )"


def write_zone(domain: str, cfg: dict, pub: str) -> None:
    mail_ip = "10.77.0.25"
    portal_ip = "10.77.0.80"
    lines = [
        f"$ORIGIN {domain}.",
        "$TTL 60",
        f"@ IN SOA ns1.{domain}. hostmaster.{domain}. ( 2026122401 3600 600 86400 60 )",
        f"@ IN NS ns1.{domain}.",
        f"ns1 IN A 10.77.0.53",
        f"@ IN MX 10 mail.{domain}.",
        f"mail IN A {mail_ip}",
        f"portal IN A {portal_ip}",
        f"news IN A {portal_ip}",
        f"billing IN A {portal_ip}",
        f"@ IN TXT \"v=spf1 ip4:{cfg['spf_ip']} -all\"",
        dkim_txt(pub),
        f"_dmarc IN TXT \"v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@{domain}; adkim=s; aspf=s; pct=100\"",
        "",
    ]
    (ZONES / f"{domain}.zone").write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    meta = {"domains": {}, "unpublished": []}
    for domain, cfg in DOMAINS.items():
        key_path = ensure_key(domain)
        pub = public_b64(key_path)
        write_zone(domain, cfg, pub)
        meta["domains"][domain] = {
            "role": cfg["role"],
            "spf_ip": cfg["spf_ip"],
            "selector": "s1",
            "key_file": str(key_path.relative_to(ROOT)),
            "public_key_b64_sha256_prefix": __import__("hashlib").sha256(pub.encode()).hexdigest()[:16],
        }
    for name in UNPUBLISHED_KEYS:
        key_path = ensure_key(name)
        meta["unpublished"].append({"name": name, "key_file": str(key_path.relative_to(ROOT))})
    (SECRETS / "keys_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    hosts = """# Lab service names resolved only by this CoreDNS instance (no external forwarder)
10.77.0.53 dns.se-lab.test dns
10.77.0.25 mail-gateway.se-lab.test mail-gateway mail.acme-lab.test
10.77.0.27 rspamd.se-lab.test rspamd
10.77.0.26 mailpit.se-lab.test mailpit
10.77.0.70 policy-engine.se-lab.test policy-engine
10.77.0.80 portal.se-lab.test portal portal.acme-lab.test portal.acme-l4b.test news.partner-lab.test billing.partner-lab.test
10.77.0.40 sender-legit.se-lab.test sender-legit
10.77.0.99 sender-sim.se-lab.test sender-sim
"""
    (COREDNS / "hosts").write_text(hosts, encoding="utf-8")

    corefile = """.:53 {
    bind 0.0.0.0
    hosts /etc/coredns/hosts {
        fallthrough
    }
    file /etc/coredns/zones/acme-lab.test.zone acme-lab.test
    file /etc/coredns/zones/acme-l4b.test.zone acme-l4b.test
    file /etc/coredns/zones/partner-lab.test.zone partner-lab.test
    template ANY ANY {
        rcode NXDOMAIN
    }
    log
    errors
}
"""
    (COREDNS / "Corefile").write_text(corefile, encoding="utf-8")
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
