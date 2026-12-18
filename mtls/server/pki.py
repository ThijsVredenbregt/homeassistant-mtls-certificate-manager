"""Private keys exist in process memory during one operation only. No shell calls."""

import base64
import json
import os
import re
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


class Problem(ValueError):
    """Only these messages are safe to send to a browser."""


class BadPassword(Problem):
    pass


def now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(value):
    return value.isoformat().replace("+00:00", "Z")


def label(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[\w.() +'-]{1,60}", value.strip()
    ):
        raise Problem(
            "Gebruik 1–60 letters, cijfers, spaties of . ( ) + - _ en apostrof."
        )
    return value.strip()


def strong(pw):
    if (
        not isinstance(pw, str)
        or not 16 <= len(pw) <= 128
        or not pw.strip()
        or "\0" in pw
    ):
        raise Problem("Kies een wachtwoord van 16 tot 128 tekens.")


def derive(pw, salt):
    return Scrypt(salt=salt, length=32, n=65536, r=8, p=1).derive(pw.encode())


def seal(data, pw, purpose):
    salt, nonce = os.urandom(16), os.urandom(12)
    encrypted = AESGCM(derive(pw, salt)).encrypt(nonce, data, purpose)
    return base64.b64encode(salt + nonce + encrypted).decode()


def unseal(blob, pw, purpose):
    try:
        raw = base64.b64decode(blob, validate=True)
        return AESGCM(derive(pw, raw[:16])).decrypt(raw[16:28], raw[28:], purpose)
    except (InvalidTag, ValueError, TypeError) as e:
        raise BadPassword("Onjuist wachtwoord of beschadigd bestand.") from e


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def build(subject, key, issuer, signer, end, ca):
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now() - timedelta(minutes=5))
        .not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca, 0 if ca else None), critical=True)
        .add_extension(
            x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False),
            True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()),
            False,
        )
    )
    if not ca:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False
        )
    return builder.sign(signer, hashes.SHA256())


def pem(obj):
    return obj.public_bytes(ser.Encoding.PEM).decode()


def fingerprint(obj):
    return obj.fingerprint(hashes.SHA256()).hex().upper()


def row(cert, device, owner, previous=None, revoked=None):
    return dict(
        serial=f"{cert.serial_number:X}",
        device=label(device),
        owner=label(owner),
        created=iso(cert.not_valid_before_utc),
        expires=iso(cert.not_valid_after_utc),
        fingerprint=fingerprint(cert),
        previous=previous,
        revoked=revoked,
        pem=pem(cert),
    )


def initial(ca, key, pw, devices=None, version=1):
    strong(pw)
    if ca.public_key() != key.public_key():
        raise Problem("Sleutel hoort niet bij deze CA.")
    priv = key.private_bytes(
        ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption()
    )
    state = dict(
        version=1,
        ca=pem(ca),
        secret=seal(priv, pw, ca.public_bytes(ser.Encoding.DER)),
        number=version,
        devices=devices or [],
        applied=0,
        events=[],
    )
    update_crl(state, key)
    return state


def setup(cn, pw):
    strong(pw)
    key = ec.generate_private_key(ec.SECP384R1())
    ca = build(
        name(label(cn)), key, name(label(cn)), key, now() + timedelta(days=3650), True
    )
    return initial(ca, key, pw)


def root(state):
    return x509.load_pem_x509_certificate(state["ca"].encode())


def unlock(state, pw):
    ca = root(state)
    data = unseal(state["secret"], pw, ca.public_bytes(ser.Encoding.DER))
    key = ser.load_der_private_key(data, None)
    if key.public_key() != ca.public_key():
        raise Problem("Sleutel en CA komen niet overeen.")
    return key


def get_device(state, serial):
    for device in state["devices"]:
        if device["serial"] == serial:
            return device
    raise Problem("Onbekend certificaat.")


def p12_encryption(pw):
    """Apple's Security framework (Keychain Access, iOS profile import) rejects the
    PBES2/AES-256 + HMAC-SHA256 bundles that BestAvailableEncryption produces with
    OSStatus -26276. Use the legacy 3DES/SHA-1 profile that every macOS, iOS,
    Windows and Android version imports. The weaker KDF is offset by the enforced
    16+ character export password and the one-time, device-bound download."""
    return (
        ser.PrivateFormat.PKCS12.encryption_builder()
        .kdf_rounds(50000)
        .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
        .hmac_hash(hashes.SHA1())
        .build(pw.encode())
    )


def issue(state, key, device, owner, duration, export, previous=None):
    strong(export)
    if type(duration) is not int or duration not in (90, 365, 730):
        raise Problem("Ongeldige geldigheidsduur.")
    if len(state["devices"]) >= 500:
        raise Problem("Limiet van 500 certificaten bereikt.")
    if previous:
        old = get_device(state, previous)
        if old["revoked"]:
            raise Problem(
                "Geef voor een ingetrokken apparaat een nieuw certificaat uit."
            )
        device, owner = old["device"], old["owner"]
    ca = root(state)
    end = now() + timedelta(days=duration)
    if end >= ca.not_valid_after_utc:
        raise Problem("Dit certificaat zou langer geldig zijn dan de CA.")
    client = ec.generate_private_key(ec.SECP256R1())
    cert = build(name(label(device)), client, ca.subject, key, end, False)
    record = row(cert, device, owner, previous)
    bundle = pkcs12.serialize_key_and_certificates(
        record["device"].encode(),
        client,
        cert,
        None,
        p12_encryption(export),
    )
    state["devices"].insert(0, record)
    return record, bundle


def update_crl(state, key):
    ca = root(state)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca.subject)
        .last_update(now() - timedelta(minutes=5))
        .next_update(ca.not_valid_after_utc)
        .add_extension(x509.CRLNumber(state["number"]), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False
        )
    )
    for dev in state["devices"]:
        if dev["revoked"]:
            item = (
                x509.RevokedCertificateBuilder()
                .serial_number(int(dev["serial"], 16))
                .revocation_date(datetime.fromisoformat(dev["revoked"]))
                .build()
            )
            builder = builder.add_revoked_certificate(item)
    state["crl"] = pem(builder.sign(key, hashes.SHA256()))


def revoke(state, key, serial):
    device = get_device(state, serial)
    if device["revoked"]:
        raise Problem("Dit certificaat is al ingetrokken.")
    device["revoked"] = iso(now())
    state["number"] += 1
    update_crl(state, key)


def backup(state, pw):
    return "MTLS1." + seal(json.dumps(state).encode(), pw, b"HA-mTLS-backup-1")


def restore(blob, pw):
    if not isinstance(blob, str) or not blob.startswith("MTLS1."):
        raise Problem("Kies een .mtls-back-up van deze app.")
    state = json.loads(unseal(blob[6:].strip(), pw, b"HA-mTLS-backup-1"))
    key = unlock(state, pw)
    ca = root(state)
    if (
        state["version"] != 1
        or not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    ):
        raise Problem("Ongeldige CA of versie.")
    ca.verify_directly_issued_by(ca)
    seen = set()
    for d in state["devices"]:
        cert = x509.load_pem_x509_certificate(d["pem"].encode())
        cert.verify_directly_issued_by(ca)
        if (
            d != row(cert, d["device"], d["owner"], d["previous"], d["revoked"])
            or d["serial"] in seen
        ):
            raise Problem("Certificaatgegevens ongeldig.")
        seen.add(d["serial"])
    state["applied"] = 0
    state["number"] += 1
    update_crl(state, key)
    return state


def public(state):
    current = now()
    data = {k: state[k] for k in ("number", "applied", "events")}
    ca = root(state)
    data["ca"] = dict(
        name=ca.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value,
        expires=iso(ca.not_valid_after_utc),
        fingerprint=fingerprint(ca),
    )
    data["devices"] = []
    for dev in state["devices"]:
        d = {k: v for k, v in dev.items() if k != "pem"}
        end = datetime.fromisoformat(dev["expires"])
        d["status"] = (
            "revoked"
            if dev["revoked"]
            else "expired"
            if end <= current
            else "soon"
            if end <= current + timedelta(days=30)
            else "active"
        )
        data["devices"].append(d)
    return data
