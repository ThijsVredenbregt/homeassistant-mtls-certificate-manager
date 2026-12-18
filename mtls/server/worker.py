"""One publisher. Persistent restart intent survives power loss between file writes and restart."""

from datetime import datetime
import math
import logging
import threading
import time
from . import deploy, pki


class Automation:
    def __init__(self, options, store, broker):
        self.store, self.broker = store, broker
        self.auto = options.get("automatic", True)
        self.notify = options.get("notifications", True)
        self.domain = (options.get("proxy_domain") or "").strip()
        self.base = deploy.NPM
        self.stop = threading.Event()
        self.changed = threading.Event()
        self.status = {
            "code": "pending" if self.auto else "manual",
            "message": "Wachten op controle."
            if self.auto
            else "Handmatige installatie.",
        }
        self.notice_status = "wachten" if self.notify else "uit"
        self.wait = 0
        self.last_report = None
        self.last_good = None

    def report(self, code, message, **details):
        self.status = dict(code=code, message=message, at=pki.iso(pki.now()), **details)

    def sync(self):
        info = deploy.info()
        state = self.store.material()
        if not state:
            return
        revision = deploy.revision(state["ca"].encode(), state["crl"].encode())

        def prepare(changed):
            if changed:
                self.store.remember(
                    "intent", dict(revision=revision, attempts=0, last=0)
                )

        tag = deploy.install(self.base, state, prepare)
        hosts, legacy = deploy.targets(self.base, self.domain)
        intent = self.store.runtime("intent", {})
        due = intent.get("revision") == tag
        # A saved include is sufficient for initial setup. Restart only for a newly deployed list.
        if due and (hosts or legacy):
            attempts = intent["attempts"]
            already_applied = False
            if hosts and attempts:
                # The restart may have succeeded even if the HTTP response was lost.
                try:
                    already_applied = all(deploy.probe(domain, tag) for domain in hosts)
                except (OSError, ValueError):
                    pass
            if (
                not already_applied
                and attempts < 3
                and time.time() - intent["last"] >= [0, 90, 300][attempts]
            ):
                self.report(
                    "working",
                    "De intrekkingslijst staat klaar. NGINX Proxy Manager wordt herstart.",
                )
                intent.update(attempts=attempts + 1, last=time.time())
                self.store.remember("intent", intent)
                if self.stop.wait(1):
                    return
                deploy.restart()
                self.store.remember("intent", {})
                self.report(
                    "working",
                    "NGINX is herstart. De controle van de nieuwe lijst volgt.",
                )
                return
            if attempts >= 3 and not already_applied:
                raise deploy.Blocked(
                    "NGINX-herstart niet bevestigd. Controleer Supervisor en kies Opnieuw proberen."
                )
        if not hosts:
            if legacy:
                self.report(
                    "legacy",
                    "De vier oude mTLS-regels zijn nog actief. Vervang ze door de include voor automatische controle.",
                )
            else:
                self.report(
                    "setup",
                    "De bestanden staan klaar. Voeg de include toe aan je Home Assistant-host.",
                )
            return
        target = info.get("hostname") or deploy.SLUG.replace("_", "-")
        if target != deploy.SLUG.replace("_", "-"):
            raise deploy.Blocked(
                "Onverwachte interne hostnaam van NGINX Proxy Manager."
            )
        if not all(deploy.probe(domain, tag, (target, 443)) for domain in hosts):
            raise deploy.Blocked(
                "NGINX bevestigt de nieuwe blokkade nog niet. Controleer de include, de hostnaam en de proxylogs."
            )
        if self.store.verified(tag):
            if due:
                self.store.remember("intent", {})
            self.report(
                "ok",
                "NGINX weigert toegang zonder certificaat en meldt de juiste lijstversie.",
                hosts=hosts,
                number=state["number"],
            )
            if self.last_good != tag:
                self.last_good = tag
                self.broker.changed.set()
        else:
            self.report("working", "Een nieuwere lijst wacht op verwerking.")
            self.changed.set()

    def attempt(self):
        try:
            self.sync()
        except deploy.Blocked as exc:
            self.report("error", str(exc))
        except deploy.ssl.SSLCertVerificationError:
            self.report(
                "error",
                "Het servercertificaat is ongeldig voor de gekoppelde host. Controleer Let’s Encrypt en de DNS-naam.",
            )
        except (ValueError, TypeError, deploy.x509.ExtensionNotFound):
            self.report(
                "error",
                "Certificaat, lijst of Supervisor-antwoord ongeldig. Controleer de NGINX-map en het register.",
            )
        except FileNotFoundError:
            self.report(
                "error",
                "De NPM-map ontbreekt. Controleer de installatie van de community-app en de nieuwe rechten.",
            )
        except PermissionError:
            self.report(
                "error",
                "Geen toegang tot de NPM-map. Controleer de rechten en herbouw de app.",
            )
        except Exception as exc:
            logging.warning(
                "NPM-synchronisatie niet bevestigd (%s)", type(exc).__name__
            )
            self.report(
                "error",
                "Controle van Supervisor of NGINX mislukt. Controleer de appstatus, de koppeling en de logs.",
            )

    def alerts(self):
        state = self.store.snapshot()
        if not state:
            return
        warnings = []
        if self.auto and self.status["code"] in ("error", "legacy", "setup"):
            warnings.append(self.status["message"])

        def left(item):
            return math.ceil(
                (datetime.fromisoformat(item["expires"]) - pki.now()).total_seconds()
                / 86400
            )

        n = left(state["ca"])
        if n <= 90:
            threshold = next(i for i in [0, 1, 7, 14, 30, 60, 90] if n <= i)
            warnings.append(
                f"CA verloopt binnen {threshold} dag(en), op "
                + state["ca"]["expires"][:10]
                if n > 0
                else "CA verlopen."
            )
        for d in state["devices"]:
            n = left(d)
            if not d["revoked"] and n <= 30:
                threshold = next(i for i in [0, 1, 7, 14, 30] if n <= i)
                when = (
                    f"verloopt binnen {threshold} dag(en), op"
                    if threshold
                    else "verlopen op"
                )
                warnings.append(
                    f"{d['device']} ({d['serial'][-8:]}) · {when} {d['expires'][:10]}"
                )
        body = "\n\n".join(warnings)
        if body == self.store.runtime("warned", ""):
            return
        data = {"notification_id": "mtls_manager_status"}
        if body:
            data.update(title="mTLS • Controleer je certificaten", message=body)
        deploy.supervisor(
            "/core/api/services/persistent_notification/"
            + ("create" if body else "dismiss"),
            data,
        )
        self.store.remember("warned", body)

    def run(self):
        while not self.stop.is_set():
            self.changed.clear()
            try:
                if self.auto and self.store.material():
                    self.attempt()
                if self.notify:
                    try:
                        self.alerts()
                        self.notice_status = "aan"
                    except Exception:
                        self.notice_status = "fout"
                if self.status["code"] != self.last_report:
                    self.broker.changed.set()
                    self.last_report = self.status["code"]
                self.wait = {"working": 4, "setup": 15, "error": 30, "legacy": 30}.get(
                    self.status["code"], 300
                )
            except Exception:
                self.report(
                    "error", "Lokale opslag niet beschikbaar. Controleer de app."
                )
                self.wait = 30
            self.changed.wait(self.wait)
