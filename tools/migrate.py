"""Convert the previous ha_mtls.py directory locally, never upload ca.key.
Run under Python 3.12 with the same cryptography version as the app."""

import argparse
import getpass
import os
from pathlib import Path
import sys
from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "mtls"))
from server import pki


def convert(folder, old, master):
    ca = x509.load_pem_x509_certificate((folder / "npm/ca.crt").read_bytes())
    ca.verify_directly_issued_by(ca)
    key = load_pem_private_key((folder / "ca.key").read_bytes(), old.encode())
    crl = x509.load_pem_x509_crl((folder / "npm/clients.crl").read_bytes())
    if not crl.is_signature_valid(ca.public_key()) or ca.subject != crl.issuer:
        raise ValueError("De CRL hoort niet bij deze CA.")
    revoked = {r.serial_number: pki.iso(r.revocation_date_utc) for r in crl}
    lines = [
        line.split("\t")
        for line in (folder / "index.txt").read_text().splitlines()
        if line
    ]
    if {int(c[3], 16) for c in lines if c[0] == "R"} != set(revoked):
        raise ValueError(
            "Verschil tussen index en CRL. Gebruik eerst refresh in het oude script."
        )
    devices = {}
    for path in (folder / "devices").glob("*.crt"):
        cert = x509.load_pem_x509_certificate(path.read_bytes())
        cert.verify_directly_issued_by(ca)
        if (
            ExtendedKeyUsageOID.CLIENT_AUTH
            not in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        ):
            raise ValueError("Geen clientcertificaat in " + str(path))
        cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        devices[cert.serial_number] = pki.row(
            cert, cn, "Gemigreerd", revoked=revoked.get(cert.serial_number)
        )
    if {int(c[3], 16) for c in lines} != set(devices) or len(devices) > 500:
        raise ValueError(
            "Onvolledig register of te veel certificaten. Migratie afgebroken."
        )
    number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    state = pki.initial(ca, key, master, list(devices.values()), number + 1)
    return pki.backup(state, master)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path.home() / ".ha-mtls")
    parser.add_argument("--out", type=Path, default=Path("migratie.mtls"))
    args = parser.parse_args()
    old = getpass.getpass("Bestaand CA-wachtwoord > ")
    master = getpass.getpass("Nieuw hoofdwachtwoord (minimaal 16 tekens) > ")
    if master != getpass.getpass("Herhaal nieuw hoofdwachtwoord > "):
        sys.exit("Wachtwoorden verschillen.")
    data = convert(args.source, old, master)
    with args.out.open("x") as out:
        out.write(data)
    print(
        "Herstel dit versleutelde bestand in een lege app-installatie en verifieer de CRL.",
        args.out,
    )
