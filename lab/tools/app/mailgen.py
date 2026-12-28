"""Benign synthetic message construction and DKIM signing for the lab."""
from __future__ import annotations

from email import policy
from email.message import EmailMessage
from email.utils import format_datetime
from datetime import datetime, timezone
from pathlib import Path

import dkim

from common import SECRETS

LAB_MARKER = "authorized-academic-lab-benign"


def key_for(domain: str) -> bytes:
    return (SECRETS / f"{domain}.key.pem").read_bytes()


def build_raw_message(
    *,
    artifact_id: str,
    from_header: str,
    to_header: str,
    subject: str,
    body: str,
    date_dt: datetime,
    html_body: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> bytes:
    msg = EmailMessage(policy=policy.SMTP)
    msg["From"] = from_header
    msg["To"] = to_header
    msg["Subject"] = subject
    msg["Date"] = format_datetime(date_dt.astimezone(timezone.utc))
    msg["Message-ID"] = f"<{artifact_id}@lab.test>"
    msg["X-Lab-Simulation"] = LAB_MARKER
    for k, v in (extra_headers or {}).items():
        msg[k] = v
    msg.set_content(body, subtype="plain", charset="utf-8")
    if html_body:
        msg.add_alternative(html_body, subtype="html", charset="utf-8")
    raw = msg.as_bytes(policy=policy.SMTP)
    if not raw.endswith(b"\r\n"):
        raw += b"\r\n"
    return raw


def sign_dkim(
    raw: bytes,
    *,
    signing_domain: str,
    selector: str = "s1",
    key_domain: str | None = None,
) -> bytes:
    """Sign a raw message using a lab private key.

    signing_domain is the d= value in DKIM-Signature. key_domain selects which
    private key file to use (defaults to signing_domain). For the forged-DKIM
    family, signing_domain=acme-lab.test and key_domain=fake-acme-lab.test.
    """
    key = key_for(key_domain or signing_domain)
    sig = dkim.sign(
        raw,
        selector=selector.encode("ascii"),
        domain=signing_domain.encode("ascii"),
        privkey=key,
        canonicalize=(b"relaxed", b"relaxed"),
        signature_algorithm=b"rsa-sha256",
    )
    # dkim.sign() returns only the DKIM-Signature header field terminated by CRLF.
    # The DKIM class method returns the full signed message; we prepend manually.
    return sig + raw
