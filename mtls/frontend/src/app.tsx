import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Alert,
  Button,
  Dialog,
  DialogContent,
  DialogTitle,
  DialogActions,
  TextField,
  MenuItem,
  ThemeProvider,
  createTheme,
  IconButton,
  Snackbar,
  Checkbox,
  FormControlLabel,
} from "@mui/material";
import {
  ShieldCheck,
  CircleCheck,
  KeyRound,
  ScrollText,
  Clock,
  Ban,
  Plus,
  Search,
  Smartphone,
  Monitor,
  Tablet,
  ChevronRight,
  RefreshCw,
  Download,
  Database,
  Server,
  ArrowRight,
  LockKeyhole,
  X,
  FileKey2,
  Upload,
  Info,
  ShieldAlert,
} from "lucide-react";

const theme = createTheme({
  palette: { primary: { main: "#086c61" }, error: { main: "#ae373c" } },
  typography: {
    fontFamily: '-apple-system,BlinkMacSystemFont,"Segoe UI",Arial,sans-serif',
    button: { textTransform: "none", fontWeight: 600 },
  },
  shape: { borderRadius: 10 },
  components: {
    MuiButton: { defaultProps: { disableElevation: true } },
    MuiTextField: { defaultProps: { fullWidth: true, size: "small" } },
  },
});
type Device = {
  device: string;
  owner: string;
  created: string;
  expires: string;
  serial: string;
  status: string;
  revoked: string | null;
  fingerprint: string;
  previous: string | null;
};
type Data = {
  state: null | {
    ca: { name: string; fingerprint: string; expires: string };
    devices: Device[];
    applied: number;
    number: number;
    events: { op: string; at: string; user: string; detail: string }[];
  };
  mqtt: string;
  nginx: string;
  auto: boolean;
  copies: { id: number; at: string }[];
  alerts: string;
  version: string | null;
  sync: {
    code: string;
    message: string;
    hosts?: string[];
    at?: string;
    number?: number;
  };
};
const statuses: Record<string, string> = {
  active: "Geldig",
  soon: "Verloopt bijna",
  revoked: "Ingetrokken",
  expired: "Verlopen",
};
const actions: Record<string, string> = {
  init: "CA aanmaken",
  restore: "Back-up herstellen",
  issue: "Certificaat uitgeven",
  renew: "Certificaat vernieuwen",
  revoke: "Certificaat intrekken",
  detail: "Certificaatdetails",
  backup: "Back-up maken",
  archive: "Reservekopie downloaden",
  confirm: "Installatie bevestigen",
  retry: "Opnieuw controleren",
  publish: "NGINX-bestanden downloaden",
};
const events: Record<string, string> = {
  init: "CA aangemaakt",
  issue: "Uitgegeven",
  revoke: "Ingetrokken",
  renew: "Vernieuwd",
  restore: "Back-up hersteld",
  backup: "Back-up aangemaakt",
  archive: "Reservekopie gedownload",
  confirm: "Installatie bevestigd",
  sync: "NGINX gecontroleerd",
  retry: "Nieuwe controle aangevraagd",
  publish: "NGINX-bestanden opgevraagd",
};
const nav = ["Certificaten", "NGINX", "Logboek", "Beheer"];
const icons = [FileKey2, Server, ScrollText, Database];
const date = (v: string) =>
  new Date(v).toLocaleDateString("nl-NL", {
    day: "numeric",
    month: "short",
    year: "numeric",
  });
const days = (v: string) => Math.ceil((Date.parse(v) - Date.now()) / 86400000);
function Badge({ status }: { status: string }) {
  return (
    <span className={"badge " + status}>
      <i />
      {statuses[status]}
    </span>
  );
}
function Graphic() {
  return (
    <div className="graphic" aria-hidden="true">
      <div className="orbit">
        <div className="orbit inner">
          <div className="seal">
            <ShieldCheck size={51} strokeWidth={1.6} />
          </div>
        </div>
        <span className="node n1">
          <Smartphone />
        </span>
        <span className="node n2">
          <Monitor />
        </span>
        <span className="node n3">
          <KeyRound />
        </span>
      </div>
    </div>
  );
}
function App() {
  const [data, set] = useState<Data>(),
    [err, error] = useState(""),
    [msg, notify] = useState(""),
    [tab, page] = useState(0),
    [filter, choose] = useState("all"),
    [query, search] = useState(""),
    [op, show] = useState(""),
    [selected, pick] = useState<Device>(),
    [busy, wait] = useState(false),
    [fault, setFault] = useState(""),
    [rev, setRev] = useState(0);
  const s = data?.state,
    ds = s?.devices || [],
    auto = data?.auto,
    report = data?.sync,
    verified = report?.code === "ok" && s?.number === report?.number,
    pending = s && (auto ? !verified : s.number !== s.applied);
  async function load() {
    try {
      const r = await fetch("./api/state", { cache: "no-store" });
      if (!r.ok) throw Error();
      set(await r.json());
      error("");
    } catch {
      error(
        "Verbinding mislukt. Open de app opnieuw via Home Assistant als beheerder.",
      );
    }
  }
  useEffect(() => {
    load();
    const t = setInterval(load, auto && pending ? 4000 : 60000);
    return () => clearInterval(t);
  }, [auto, pending]);
  function open(action: string, d?: Device) {
    pick(d);
    setFault("");
    setRev(s?.number || 0);
    show(action);
  }
  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (busy) return;
    const f = new FormData(e.currentTarget);
    const read = (key: string) => String(f.get(key) || "");
    const password = read("master"),
      exp = read("export");
    if (
      (f.has("repeat") && read("repeat") !== password) ||
      (f.has("again") && read("again") !== exp)
    ) {
      setFault("De wachtwoorden komen niet overeen.");
      return;
    }
    wait(true);
    setFault("");
    try {
      const file = f.get("file") as File | null;
      if (file && file.size > 4000000) throw Error("Dit bestand is te groot.");
      const body = {
        op,
        password,
        owner: read("owner"),
        name: read("name"),
        device: read("device"),
        export: exp,
        days: Number(read("days")),
        serial: selected?.serial,
        number: rev,
        archive: Number(read("archive")),
        backup: file ? await file.text() : undefined,
      };
      const r = await fetch("./api/action", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-MTLS-Action": "1" },
        body: JSON.stringify(body),
      });
      if (!r.ok)
        throw Error(
          (await r.json()).error || "Controleer de sessie en probeer opnieuw.",
        );
      const fileName = r.headers
        .get("Content-Disposition")
        ?.match(/filename="([^"]+)"/)?.[1];
      if (fileName) {
        const url = URL.createObjectURL(await r.blob()),
          a = document.createElement("a");
        a.href = url;
        a.download = fileName;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 60000);
      }
      show("");
      notify(fileName ? "Download gestart · " + fileName : events[op]);
      if (op === "revoke" || op === "restore") page(1);
      if (op === "issue" || op === "renew") {
        search("");
        choose("all");
        page(0);
      }
      await load();
    } catch (x) {
      setFault(
        x instanceof Error
          ? x.message
          : "Actie mislukt. Controleer het logboek.",
      );
      await load();
    } finally {
      wait(false);
    }
  }
  const visible = ds.filter(
    (d) =>
      (filter === "all" || d.status === filter) &&
      [d.device, d.owner, d.serial]
        .join(" ")
        .toLowerCase()
        .includes(query.trim().toLowerCase()),
  );
  const stats = [
    ["Geldig", "active", CircleCheck],
    ["Binnen 30 dagen", "soon", Clock],
    ["Verlopen", "expired", ShieldAlert],
    ["Ingetrokken", "revoked", Ban],
  ] as const;
  const isIssue = op === "issue" || op === "renew";
  function secret(key: string, title: string) {
    return (
      <TextField
        required
        label={title}
        type="password"
        autoComplete="new-password"
        name={key}
        slotProps={{ htmlInput: { minLength: 16, maxLength: 128 } }}
      />
    );
  }
  const goNginx = () => page(1);
  return (
    <>
      <header>
        <div className="wrap bar">
          <div className="brand">
            <div className="mark">
              <ShieldCheck size={24} />
            </div>
            mTLS <span>Certificate Manager</span>
          </div>
          <div className="tools">
            {data?.version && <span className="small">v{data.version}</span>}
            <IconButton aria-label="Vernieuwen" onClick={load}>
              <RefreshCw size={17} />
            </IconButton>
          </div>
        </div>
        {s && (
          <div className="wrap tabs">
            {nav.map((label, i) => {
              const Icon = icons[i];
              return (
                <button
                  key={i}
                  className={tab === i ? "on" : ""}
                  onClick={() => page(i)}
                >
                  <Icon size={16} />
                  {label}
                  {i === 1 && pending && <i />}
                </button>
              );
            })}
          </div>
        )}
      </header>
      <main className="wrap">
        {err && <Alert severity="error">{err}</Alert>}
        {!data && !err && <p>Certificaten laden…</p>}
        {data && !s && (
          <>
            <section className="welcome">
              <div>
                <div className="kicker">
                  <LockKeyhole size={15} /> Eerste configuratie
                </div>
                <h1>Beheer toegang per apparaat</h1>
                <p>
                  Maak een eigen certificaatautoriteit (CA) aan voor je
                  telefoons en computers. Je bestaande Let’s Encrypt-certificaat
                  blijft in gebruik.
                </p>
                <div className="buttons">
                  <Button
                    variant="contained"
                    startIcon={<Plus size={18} />}
                    onClick={() => open("init")}
                  >
                    CA aanmaken
                  </Button>
                  <Button
                    variant="outlined"
                    startIcon={<Upload size={16} />}
                    onClick={() => open("restore")}
                  >
                    Back-up herstellen
                  </Button>
                </div>
              </div>
              <Graphic />
            </section>
            <div className="steps">
              {[
                [
                  FileKey2,
                  "Maak een certificaat",
                  "Geef elk apparaat een eigen bestand met een uniek wachtwoord.",
                ],
                [
                  Smartphone,
                  "Installeer op je apparaat",
                  "Importeer het bestand apart in de Companion-app en de browser.",
                ],
                [
                  Server,
                  "Activeer in NGINX",
                  "Koppel de proxyhost eenmalig en test via mobiele data.",
                ],
              ].map(([I, t, b]: any, i) => (
                <section key={i}>
                  <div className="row">
                    <I size={21} />
                    <span>0{i + 1}</span>
                  </div>
                  <h3>{t}</h3>
                  <p>{b}</p>
                </section>
              ))}
            </div>
          </>
        )}
        {s && (
          <>
            {tab === 0 && (
              <>
                <div className="title">
                  <div>
                    <h1>Apparaatcertificaten</h1>
                    <p>
                      {s.ca.name} · CA geldig tot {date(s.ca.expires)}
                    </p>
                  </div>
                  <Button
                    variant="contained"
                    size="large"
                    startIcon={<Plus size={18} />}
                    onClick={() => open("issue")}
                  >
                    Nieuw certificaat
                  </Button>
                </div>
                {days(s.ca.expires) <= 90 && (
                  <Alert severity="warning">
                    De CA verloopt op {date(s.ca.expires)}. Plan tijdig een
                    nieuwe CA en vervang alle apparaten.
                  </Alert>
                )}
                <div className="stats">
                  {stats.map(([label, status, I]) => (
                    <button
                      key={status}
                      aria-pressed={filter === status}
                      onClick={() => choose(filter === status ? "all" : status)}
                    >
                      <div className={"tile " + status}>
                        <I size={20} />
                      </div>
                      <div>
                        <strong>
                          {ds.filter((d) => d.status === status).length}
                        </strong>
                        {label}
                      </div>
                    </button>
                  ))}
                </div>
                {pending && (
                  <button className="notice" onClick={goNginx}>
                    <Info size={19} />
                    <span>
                      {auto
                        ? report?.code === "error"
                          ? "Controleer je proxy"
                          : "NGINX-koppeling"
                        : "NGINX instellen"}
                      <small>
                        {auto
                          ? report?.message
                          : "Versie " +
                            s.number +
                            " wacht op jouw bevestiging."}
                      </small>
                    </span>
                    <ArrowRight size={19} />
                  </button>
                )}
                <section className="list">
                  <div className="toolbar">
                    <div className="search">
                      <Search size={17} />
                      <input
                        aria-label="Zoek certificaten"
                        value={query}
                        onChange={(e) => search(e.target.value)}
                        placeholder="Zoek apparaat, eigenaar of serienummer"
                      />
                    </div>
                    <select
                      aria-label="Status"
                      value={filter}
                      onChange={(e) => choose(e.target.value)}
                    >
                      <option value="all">Alle statussen</option>
                      {Object.entries(statuses).map(([v, n]) => (
                        <option value={v} key={v}>
                          {n}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="device columns">
                    <span>Apparaat</span>
                    <span>Eigenaar</span>
                    <span>Geldig tot</span>
                    <span>Status</span>
                    <span />
                  </div>
                  {visible.map((d) => {
                    const I = /phone|pixel|samsung|mobiel/i.test(d.device)
                      ? Smartphone
                      : /ipad|tablet/i.test(d.device)
                        ? Tablet
                        : Monitor;
                    return (
                      <button
                        key={d.serial}
                        className="device"
                        onClick={() => open("detail", d)}
                      >
                        <span className="dv">
                          <span className="devicon">
                            <I size={19} />
                          </span>
                          <span>
                            {d.device}
                            <small>
                              {d.serial.slice(-8)}
                              {d.previous ? " · vernieuwd" : ""}
                            </small>
                          </span>
                        </span>
                        <span className="owner">{d.owner}</span>
                        <span className="expiry">{date(d.expires)}</span>
                        <span>
                          <Badge status={d.status} />
                        </span>
                        <ChevronRight size={17} />
                      </button>
                    );
                  })}
                  {!visible.length && (
                    <div className="empty">
                      <FileKey2 />
                      <h3>
                        {ds.length ? "Geen resultaten" : "Nog geen apparaten"}
                      </h3>
                      <p>
                        {ds.length
                          ? "Pas je zoekopdracht of filter aan."
                          : "Kies Nieuw certificaat om een apparaat toe te voegen."}
                      </p>
                    </div>
                  )}
                </section>
                <div className="foot">
                  {visible.length} van {ds.length} certificaten · Geldig telt
                  alleen certificaten met meer dan 30 dagen looptijd.
                </div>
              </>
            )}
            {tab === 1 && (
              <>
                <h1>NGINX Proxy Manager</h1>
                {auto ? (
                  <>
                    <p>
                      Automatische synchronisatie · Intrekkingslijst {s.number}
                    </p>
                    <section className="block">
                      <Alert
                        severity={
                          verified
                            ? "success"
                            : report?.code === "error"
                              ? "error"
                              : report?.code === "working"
                                ? "info"
                                : "warning"
                        }
                      >
                        <b>
                          {verified
                            ? "Versie " + s.number + " gecontroleerd"
                            : report?.code === "error"
                              ? "Controle mislukt"
                              : report?.code === "working"
                                ? "Bezig met synchroniseren"
                                : "Eenmalige koppeling"}
                        </b>
                        <br />
                        {report?.message}
                      </Alert>
                      {report?.hosts?.map((h) => (
                        <p key={h}>
                          <b>{h}</b> · HTTPS 403 zonder clientcertificaat
                        </p>
                      ))}
                      <p>
                        {report?.at
                          ? "Laatste controle op " +
                            new Date(report.at).toLocaleString("nl-NL")
                          : "Nog geen controle uitgevoerd."}
                      </p>
                      <Button
                        variant="outlined"
                        disabled={report?.code === "working"}
                        onClick={() => open("retry")}
                        startIcon={<RefreshCw size={16} />}
                      >
                        Opnieuw controleren
                      </Button>
                    </section>
                    <section className="block">
                      <h3>Eenmalig instellen</h3>
                      <p>
                        De app plaatst de CA, intrekkingslijst en configuratie
                        in de map van NGINX Proxy Manager. Wacht tot de
                        bestanden klaarstaan. Test je lokale beheerroute en
                        installeer eerst de apparaatcertificaten.
                      </p>
                      <p>
                        Ga naar Proxy Hosts → je Home Assistant-host → Edit →
                        Advanced. Vervang de vier mTLS-regels van versie 0.1.0
                        door deze regel of voeg hem eenmalig toe.
                      </p>
                      <pre>{data.nginx}</pre>
                      <p>
                        Laat Force SSL en Websockets Support aan. Sla op en test
                        via mobiele data met en zonder certificaat. Een groene
                        status controleert alleen de interne route naar NGINX.
                      </p>
                    </section>
                    <section className="block">
                      <h3>Na een intrekking</h3>
                      <p>
                        De app vervangt de lijst en herstart NGINX Proxy
                        Manager. Alle proxyhosts zijn dan kort onderbroken. Trek
                        bij verlies ook de sessies van het apparaat in Home
                        Assistant in.
                      </p>
                      <Button
                        startIcon={<Download size={16} />}
                        onClick={() => open("publish")}
                      >
                        Openbare bestanden downloaden
                      </Button>
                    </section>
                  </>
                ) : (
                  <>
                    <p>
                      Versie {s.number} van de intrekkingslijst (CRL) ·{" "}
                      {pending
                        ? "installatie nog te bevestigen"
                        : "door jou bevestigd"}
                    </p>
                    <section className="block">
                      <h3>1. Kopieer twee openbare bestanden</h3>
                      <p>
                        Controleer eerst de lokale toegang en installeer de
                        .p12-bestanden. Pak daarna de ZIP uit en zet ca.crt en
                        clients.crl via Samba in de map hieronder. Maak de map
                        mtls aan als die ontbreekt.
                      </p>
                      <code>
                        /addon_configs/a0d7b954_nginxproxymanager/mtls/
                      </code>
                      <p>
                        De share kan ook app_configs heten. Vervang bij
                        intrekking alleen clients.crl voor dezelfde CA.
                      </p>
                      <Button
                        variant="contained"
                        startIcon={<Download size={16} />}
                        onClick={() => open("publish")}
                      >
                        NGINX-bestanden
                      </Button>
                    </section>
                    <section className="block">
                      <h3>2. Beveilig je Home Assistant-host</h3>
                      <p>
                        Voeg dit eenmalig toe onder Proxy Hosts → Edit →
                        Advanced. Laat Force SSL en Websockets Support aan. HTTP
                        mag alleen omleiden of de Let’s Encrypt-challenge
                        afhandelen.
                      </p>
                      <pre>{data.nginx}</pre>
                      <p>
                        Herstart de NGINX-app na het vervangen van de
                        intrekkingslijst. Sluit bestaande sessies op een
                        verloren apparaat ook in Home Assistant af.
                      </p>
                    </section>
                    <section className="block">
                      <h3>3. Test via mobiele data</h3>
                      <p>
                        Test in een nieuwe verbinding met en zonder certificaat.
                        Een ingetrokken certificaat moet worden geweigerd. De
                        app kan jouw proxy niet uitlezen.
                      </p>
                      <Button
                        disabled={!pending}
                        variant="outlined"
                        onClick={() => open("confirm")}
                      >
                        {pending
                          ? "Installatie bevestigen"
                          : "Installatie bevestigd"}
                      </Button>
                    </section>
                  </>
                )}
              </>
            )}
            {tab === 2 && (
              <>
                <h1>Logboek</h1>
                <p>
                  De laatste 1.000 geslaagde beheeracties. Tijden in je lokale
                  tijdzone.
                </p>
                <section className="list">
                  {s.events.map((v, i) => (
                    <div className="event" key={i}>
                      <span>{new Date(v.at).toLocaleString("nl-NL")}</span>
                      <b>{events[v.op]}</b>
                      <span>{v.detail}</span>
                      <span>{v.user}</span>
                    </div>
                  ))}
                </section>
              </>
            )}
            {tab === 3 && (
              <>
                <h1>Beheer</h1>
                <section className="block">
                  <h3>Automatische taken</h3>
                  <p>
                    NGINX-synchronisatie · {auto ? "aan" : "uit"}
                    <br />
                    Home Assistant-meldingen · {data.alerts}
                    <br />
                    Laatste lokale reservekopie ·{" "}
                    {data.copies[0]?.at
                      ? new Date(data.copies[0]?.at).toLocaleString("nl-NL")
                      : "na de volgende wijziging"}
                  </p>
                  <p>
                    De laatste vijf wijzigingen krijgen een versleutelde kopie
                    in de appopslag. Neem de app op in je geplande Home
                    Assistant-back-ups en bewaar die buiten de Pi.
                  </p>
                  <Button
                    disabled={!data.copies.length}
                    onClick={() => open("archive")}
                    variant="outlined"
                  >
                    Lokale reservekopieën
                  </Button>
                </section>
                <section className="block">
                  <h3>{s.ca.name}</h3>
                  <p>CA geldig tot {date(s.ca.expires)} · SHA-256</p>
                  <code>{s.ca.fingerprint}</code>
                  <p>
                    De geheime CA-sleutel staat versleuteld op deze Pi. Bewaar
                    het hoofdwachtwoord apart in je wachtwoordmanager.
                  </p>
                  <Button
                    variant="contained"
                    startIcon={<Database size={16} />}
                    onClick={() => open("backup")}
                  >
                    Back-up maken
                  </Button>
                </section>
                <section className="block">
                  <h3>MQTT Discovery · {data.mqtt}</h3>
                  <p>
                    Optioneel via de configuratie van deze Home Assistant-app.
                    Publiceert aantallen, vervaldata en de status van de
                    intrekkingslijst via de lokale MQTT-service.
                  </p>
                  <p>
                    Voor een extra pushmelding kun je het
                    automatiseringssjabloon gebruiken. Bij een fout probeert de
                    app het na een minuut opnieuw.
                  </p>
                </section>
                <section className="block">
                  <h3>Herstel</h3>
                  <p>
                    Herstel de meest recente .mtls-back-up in een lege
                    installatie. Controleer alle intrekkingen en installeer de
                    lijst opnieuw vóór je externe toegang opent.
                  </p>
                </section>
              </>
            )}
          </>
        )}
      </main>
      <Dialog
        fullWidth
        maxWidth="xs"
        open={!!op}
        onClose={() => !busy && show("")}
        transitionDuration={0}
      >
        {op && (
          <form key={op} onSubmit={submit}>
            <DialogTitle>
              {actions[op]}
              <IconButton
                aria-label="Sluiten"
                disabled={busy}
                onClick={() => show("")}
              >
                <X size={19} />
              </IconButton>
            </DialogTitle>
            <DialogContent>
              <div className="fields">
                {op === "init" && (
                  <>
                    <Alert severity="info">
                      Bewaar je hoofdwachtwoord apart. Zonder dit wachtwoord kun
                      je geen certificaten meer uitgeven of intrekken.
                    </Alert>
                    <TextField
                      label="Naam certificaatautoriteit"
                      name="name"
                      defaultValue="Thuisnetwerk"
                      required
                    />
                  </>
                )}
                {op === "restore" && (
                  <>
                    <Alert severity="warning">
                      Gebruik alleen je nieuwste back-up. Een oudere versie kan
                      ingetrokken certificaten opnieuw geldig maken.
                    </Alert>
                    <input type="file" name="file" accept=".mtls" required />
                  </>
                )}
                {selected && (
                  <div className="selected">
                    <strong>{selected.device}</strong> · {selected.owner}
                    <small>{selected.serial.slice(-8)}</small>
                  </div>
                )}
                {op === "detail" && selected && (
                  <>
                    <div>
                      <Badge status={selected.status} />
                    </div>
                    <dl>
                      {[
                        ["Geldig vanaf", date(selected.created)],
                        ["Geldig tot", date(selected.expires)],
                        ["Serienummer", selected.serial],
                        ["SHA-256", selected.fingerprint],
                        ["Vervangt", selected.previous],
                        [
                          "Ingetrokken op",
                          selected.revoked && date(selected.revoked),
                        ],
                      ].map(([k, v]) =>
                        v ? (
                          <div key={k}>
                            <dt>{k}</dt>
                            <dd>{v}</dd>
                          </div>
                        ) : null,
                      )}
                    </dl>
                    {selected.previous &&
                      ds.some(
                        (d) => d.serial === selected.previous && !d.revoked,
                      ) && (
                        <Alert severity="warning">
                          Het vorige certificaat is nog niet ingetrokken. Test
                          de vervanger en trek het oude in.
                        </Alert>
                      )}
                  </>
                )}
                {op === "issue" && (
                  <>
                    <TextField
                      required
                      name="device"
                      label="Apparaat"
                      placeholder="iPhone van Thijs"
                    />
                    <TextField required name="owner" label="Eigenaar" />
                  </>
                )}
                {isIssue && (
                  <>
                    <TextField
                      select
                      name="days"
                      label="Geldigheid"
                      defaultValue="730"
                    >
                      {[90, 365, 730].map((n) => (
                        <MenuItem key={n} value={n}>
                          {n} dagen
                        </MenuItem>
                      ))}
                    </TextField>
                    <Alert severity="info">
                      {op === "renew"
                        ? "Het oude certificaat blijft geldig. Trek het in na het testen. "
                        : ""}
                      Je kunt het .p12-bestand één keer downloaden. Kies een
                      uniek wachtwoord van minimaal 16 tekens.
                    </Alert>
                    {secret("export", "Wachtwoord voor .p12")}
                    {secret("again", "Herhaal .p12-wachtwoord")}
                  </>
                )}
                {op === "publish" && (
                  <p>
                    De ZIP bevat alleen het openbare CA-certificaat en de
                    intrekkingslijst.{" "}
                    {auto
                      ? "Automatische synchronisatie blijft ingeschakeld."
                      : "Plaats beide bestanden zelf in de proxy."}
                  </p>
                )}
                {op === "archive" && data && (
                  <>
                    <Alert severity="warning">
                      Een oudere kopie kan recente intrekkingen missen. Gebruik
                      bij voorkeur de nieuwste back-up.
                    </Alert>
                    <TextField
                      select
                      name="archive"
                      label="Wijziging"
                      defaultValue={data.copies[0]?.id}
                    >
                      {data.copies.map((c) => (
                        <MenuItem key={c.id} value={c.id}>
                          {new Date(c.at).toLocaleString("nl-NL")} · #{c.id}
                        </MenuItem>
                      ))}
                    </TextField>
                  </>
                )}
                {op === "backup" && (
                  <Alert severity="info">
                    De back-up bevat de CA-sleutel, het register en het logboek,
                    versleuteld met je hoofdwachtwoord. Apparaatsleutels worden
                    niet bewaard.
                  </Alert>
                )}
                {op === "revoke" && (
                  <Alert severity="warning">
                    Intrekken is definitief.{" "}
                    {auto
                      ? "De app werkt de lijst bij en herstart de gekoppelde proxy. Ook andere proxyhosts zijn kort onderbroken. Controleer daarna de status."
                      : "Werk de lijst bij en herstart NGINX om het apparaat te blokkeren."}
                  </Alert>
                )}
                {op === "retry" && (
                  <Alert severity="info">
                    De app controleert de lijst opnieuw en hervat een eventueel
                    mislukte herstart van NGINX.
                  </Alert>
                )}
                {op === "confirm" && (
                  <FormControlLabel
                    control={<Checkbox required />}
                    label={
                      "Ik heb versie " +
                      rev +
                      " geïnstalleerd, NGINX herstart en de toegang getest."
                    }
                  />
                )}
                {!["detail", "publish"].includes(op) &&
                  secret(
                    "master",
                    op === "init"
                      ? "Nieuw hoofdwachtwoord (min. 16 tekens)"
                      : "Hoofdwachtwoord",
                  )}
                {op === "init" && secret("repeat", "Herhaal hoofdwachtwoord")}
                {fault && <Alert severity="error">{fault}</Alert>}
              </div>
            </DialogContent>
            <DialogActions>
              {op === "detail" ? (
                selected && !selected.revoked ? (
                  <>
                    <Button
                      color="error"
                      onClick={() => open("revoke", selected)}
                    >
                      Intrekken
                    </Button>
                    <Button
                      variant="contained"
                      onClick={() => open("renew", selected)}
                    >
                      Vernieuwen
                    </Button>
                  </>
                ) : (
                  <Button onClick={() => show("")}>Sluiten</Button>
                )
              ) : (
                <>
                  <Button disabled={busy} onClick={() => show("")}>
                    Annuleren
                  </Button>
                  <Button
                    disabled={busy}
                    color={op === "revoke" ? "error" : "primary"}
                    variant="contained"
                    type="submit"
                  >
                    {busy
                      ? "Bezig…"
                      : op === "publish"
                        ? "ZIP downloaden"
                        : isIssue
                          ? "Uitgeven en downloaden"
                          : actions[op]}
                  </Button>
                </>
              )}
            </DialogActions>
          </form>
        )}
      </Dialog>
      <Snackbar
        open={!!msg}
        autoHideDuration={4500}
        onClose={() => notify("")}
        message={msg}
      />
    </>
  );
}
createRoot(document.getElementById("root")!).render(
  <ThemeProvider theme={theme}>
    <App />
  </ThemeProvider>,
);
