"""Publish only the signed trust material to a single, fixed NPM app.
The app has no endpoint accepting a filesystem path, destination URL or NGINX text.
"""

import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import stat
from urllib.request import build_opener, ProxyHandler, Request

from cryptography import x509

from . import pki
from .mqtt import NoRedirect
from .store import NGINX

SLUG = "a0d7b954_nginxproxymanager"
NPM = Path("/app_configs") / SLUG
INCLUDE = "include /config/mtls/ha-mtls.conf;"
HEADER = "# Managed by HA mTLS Certificate Manager v1"
DNS = re.compile(
    r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", re.I
)
MAX = 1024 * 1024


class Blocked(Exception):
    """Fixed, safe operator message."""


def supervisor(path, body=None, timeout=8):
    token = os.environ.get("SUPERVISOR_TOKEN")
    if not token:
        raise Blocked("Geen Supervisor-token. Start de app via Home Assistant OS.")
    req = Request(
        "http://supervisor" + path,
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
        },
        data=None if body is None else json.dumps(body).encode(),
    )
    with build_opener(ProxyHandler({}), NoRedirect()).open(req, timeout=timeout) as r:
        raw = r.read(MAX)
        obj = json.loads(raw) if raw else {}
        if isinstance(obj, list):
            return obj
        if obj.get("result", "ok") != "ok":
            raise OSError("Supervisor refused request")
        return obj.get("data", obj)


def info():
    data = supervisor("/addons/" + SLUG + "/info")
    if data.get("slug") != SLUG or data.get("state") != "started":
        raise Blocked(
            "NGINX Proxy Manager is nog niet gestart. De app probeert het opnieuw."
        )
    return data


def restart():
    supervisor("/addons/" + SLUG + "/restart", {}, timeout=100)


def rendered(tag):
    # A missing client cert must always terminate at NGINX, never at the upstream.
    return (
        HEADER
        + "\n"
        + NGINX
        + "\n"
        + """error_page 496 = @ha_mtls_missing;
location @ha_mtls_missing {
    add_header X-HA-MTLS-Revision TAG always;
    return 403;
}
""".replace("TAG", tag)
    ).encode()


def revision(ca, crl):
    return hashlib.sha256(ca + crl).hexdigest()


def read_at(fd, name):
    try:
        file = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    except FileNotFoundError:
        return None
    with os.fdopen(file, "rb") as f:
        meta = os.fstat(file)
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > MAX or meta.st_nlink != 1:
            raise Blocked(
                "Onverwacht bestand in de NPM-map. Controleer bestandsrechten en koppelingen."
            )
        return f.read(MAX + 1)


def atomic(fd, name, data, original):
    tmp = ".mtls-" + secrets.token_hex(12)
    out = os.open(
        tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd
    )
    try:
        with os.fdopen(out, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(out, 0o644)
            os.fsync(out)
        if read_at(fd, name) != original:
            raise Blocked("De NPM-bestanden zijn gelijktijdig gewijzigd.")
        os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
        os.fsync(fd)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp, dir_fd=fd)


@contextlib.contextmanager
def directory(parent, child=None):
    if child is None:
        fd = os.open(parent, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    else:
        fd = os.open(child, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def verified(crl, ca):
    obj = x509.load_pem_x509_crl(crl)
    if obj.issuer != ca.subject or not obj.is_signature_valid(ca.public_key()):
        raise Blocked("De handtekening van de intrekkingslijst hoort niet bij de CA.")
    return (
        obj,
        obj.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number,
        {r.serial_number for r in obj},
    )


def install(base, state, before_write):
    """Order matters. Commit revocations first, then expose their marker. Never roll back."""
    ca, crl = state["ca"].encode(), state["crl"].encode()
    authority = pki.root(state)
    now = pki.now()
    authority.verify_directly_issued_by(authority)
    parsed, num, revoked = verified(crl, authority)
    if (
        not authority.not_valid_before_utc <= now < authority.not_valid_after_utc
        or not parsed.last_update_utc <= now < parsed.next_update_utc
        or num != state["number"]
        or revoked != {int(d["serial"], 16) for d in state["devices"] if d["revoked"]}
    ):
        raise Blocked("CA of CRL is ongeldig, verlopen of verschilt van het register.")
    tag = revision(ca, crl)
    wanted = {"ca.crt": ca, "clients.crl": crl, "ha-mtls.conf": rendered(tag)}
    with directory(base) as root:
        try:
            os.mkdir("mtls", 0o755, dir_fd=root)
            os.chmod("mtls", 0o755, dir_fd=root, follow_symlinks=False)
        except FileExistsError:
            pass
        with directory(root, "mtls") as fd:
            existing = {k: read_at(fd, k) for k in wanted}
            oldca, oldcrl, oldinc = existing.values()
            if oldca is not None and x509.load_pem_x509_certificate(oldca) != authority:
                raise Blocked(
                    "Er staat een andere CA in NGINX. De koppeling is gestopt om bestaande toegang te beschermen."
                )
            if oldcrl is not None:
                obj, oldnum, oldrev = verified(oldcrl, authority)
                if (
                    oldnum > num
                    or not oldrev.issubset(revoked)
                    or (
                        oldnum == num
                        and obj.fingerprint(pki.hashes.SHA256())
                        != parsed.fingerprint(pki.hashes.SHA256())
                    )
                ):
                    raise Blocked(
                        "NGINX heeft een nieuwere of afwijkende CRL. Controleer de laatste back-up en intrekkingen."
                    )
            if oldinc is not None and oldinc != wanted["ha-mtls.conf"]:
                match = re.search(rb"X-HA-MTLS-Revision ([0-9a-f]{64}) always;", oldinc)
                if not match or oldinc != rendered(match[1].decode()):
                    raise Blocked(
                        "Eigen configuratie in ha-mtls.conf aangetroffen. Deze blijft behouden."
                    )
                if oldcrl is None or oldca is None:
                    raise Blocked(
                        "Bestaande mTLS-map is onvolledig. Herstel de laatst geïnstalleerde CA en CRL."
                    )
            if existing != wanted:
                before_write(oldcrl is not None and oldcrl != crl)
                for k, v in wanted.items():
                    if v != existing[k]:
                        atomic(fd, k, v, existing[k])
            if any(read_at(fd, k) != v for k, v in wanted.items()):
                raise Blocked("De NPM-bestanden zijn gewijzigd tijdens de controle.")
    return tag


def targets(base, override=""):
    """Read only active generated proxy hosts. Explicit DNS name is used as SNI, never as destination."""
    if override and not DNS.fullmatch(override):
        raise Blocked(
            "Vul bij proxy_domain alleen de DNS-naam in, zonder https:// of poort."
        )
    hosts = set()
    legacy = False
    try:
        with (
            directory(base) as root,
            directory(root, "nginx") as ng,
            directory(ng, "proxy_host") as fd,
        ):
            for file in os.listdir(fd):
                if not re.fullmatch(r"[0-9]+\.conf", file):
                    continue
                conf = (read_at(fd, file) or b"").decode(errors="replace")
                clean = re.sub(r"#[^\n]*", "", conf)
                if not re.search(r"\binclude\s+/config/mtls/ha-mtls\.conf\s*;", clean):
                    legacy |= all(line in clean for line in NGINX.splitlines())
                    continue
                for line in re.findall(r"\bserver_name\s+([^;]+);", clean):
                    hosts.update(h.lower() for h in line.split() if DNS.fullmatch(h))
    except FileNotFoundError:
        pass
    if len(hosts) > 16:
        raise Blocked("Te veel hostnamen. Controleer de NGINX-instellingen.")
    if override:
        if hosts and override.lower() not in hosts:
            raise Blocked("proxy_domain komt niet overeen met de gekoppelde host.")
        return [override.lower()], legacy
    return sorted(hosts), legacy


def probe(domain, tag, addr=None, ctx=None):
    """Fresh, verified TLS session to the internal app, no client identity or credentials."""
    context = ctx or ssl.create_default_context()
    with socket.create_connection(
        addr or (SLUG.replace("_", "-"), 443), timeout=5
    ) as conn:
        with context.wrap_socket(conn, server_hostname=domain) as tls:
            tls.sendall(
                (
                    "HEAD / HTTP/1.1\r\nHost: "
                    + domain
                    + "\r\nConnection: close\r\n\r\n"
                ).encode("ascii")
            )
            with http.client.HTTPResponse(tls, method="HEAD") as result:
                result.begin()
                return (
                    result.status == 403
                    and result.getheader("X-HA-MTLS-Revision") == tag
                )
