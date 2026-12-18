"""Replace only the CRL in an existing NPM mtls folder on a mounted share.
No credentials, network client or NGINX restart. Run on a trusted Mac.
"""

import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import tempfile
import zipfile
from cryptography import x509


def check(crl, ca):
    if not crl.is_signature_valid(ca.public_key()) or crl.issuer != ca.subject:
        raise ValueError("Onverwachte ondertekenaar.")
    return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number


def update(bundle, dest):
    target = dest / "clients.crl"
    trusted = (dest / "ca.crt").read_bytes()
    ca = x509.load_pem_x509_certificate(trusted)
    old = target.read_bytes()
    prior = x509.load_pem_x509_crl(old)
    with zipfile.ZipFile(bundle) as z:
        if sorted(z.namelist()) != ["ca.crt", "clients.crl"] or any(
            i.file_size > 1024 * 1024 for i in z.infolist()
        ):
            raise ValueError("Geen geldige NGINX-export.")
        if x509.load_pem_x509_certificate(z.read("ca.crt")) != ca:
            raise ValueError("Andere CA. Bestand niet vervangen.")
        data = z.read("clients.crl")
    latest = x509.load_pem_x509_crl(data)
    now = datetime.now(timezone.utc)
    if not latest.last_update_utc <= now < latest.next_update_utc:
        raise ValueError("Ongeldige geldigheidsperiode.")
    if check(prior, ca) >= check(latest, ca):
        raise ValueError("De nieuwe CRL moet een hoger nummer hebben.")
    if not {i.serial_number for i in prior}.issubset({i.serial_number for i in latest}):
        raise ValueError("Eerdere intrekkingen ontbreken.")
    with tempfile.NamedTemporaryFile(dir=dest, delete=False) as f:
        temp = Path(f.name)
        f.write(data)
    try:
        if (
            temp.read_bytes() != data
            or target.read_bytes() != old
            or (dest / "ca.crt").read_bytes() != trusted
        ):
            raise ValueError("Bestanden zijn tijdens het kopiëren gewijzigd.")
        os.replace(temp, target)
    finally:
        temp.unlink(missing_ok=True)
    print("CRL bijgewerkt. Herstart NGINX Proxy Manager en test de blokkade.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zip", type=Path)
    parser.add_argument("mtls_folder", type=Path)
    args = parser.parse_args()
    update(args.zip, args.mtls_folder)
