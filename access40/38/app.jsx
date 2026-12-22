import {RiskPage} from "./risk.jsx";
import {Gauge} from "lucide-react";
import {ZeekPage} from "./zeek.jsx";
import {Waypoints} from "lucide-react";
import {IDS} from "./ids.jsx";
import {Radar} from "lucide-react";
import {Quarantine} from "./quarantine.jsx";
import {ShieldBan} from "lucide-react";
import {Sessions} from "./sessions.jsx";
import {Radio} from "lucide-react";
import {UsersPage} from "./users.jsx";
import {UsersRound} from "lucide-react";
import {DeviceEditor, AuditDetails} from "./devices.jsx";
import React, {
  useState as state,
  useEffect as effect,
  useRef as ref,
} from "react";
import { createRoot } from "react-dom/client";
import {
  LayoutDashboard,
  Monitor,
  Activity,
  ShieldAlert,
  FileCheck2,
  Fingerprint,
  Cpu,
  Settings2,
  RefreshCw,
  Search,
  Bell,
  ChevronDown,
  PanelLeft,
  ChevronRight,
  X,
  MemoryStick,
  HardDrive,
  ShieldCheck,
  Server,
} from "lucide-react";
import { Gate } from "./login.jsx";
import { sample, load } from "./data.mjs";
import "./style.css";
const pages = {
  quarantine: ["Quarantine", ShieldBan],
  zeek: ["Zeek activity", Waypoints],
  risk: ["Device risk", Gauge],
  ids: ["Intrusion detection", Radar],
  sessions: ["Sessions", Radio],
  users: ["Users", UsersRound],
  overview: ["Overview", LayoutDashboard],
  devices: ["Devices", Monitor],
  network: ["Network", Activity],
  alerts: ["Alerts", ShieldAlert],
  authentication: ["Authentication", Fingerprint],
  "file-integrity": ["File integrity", FileCheck2],
  system: ["System health", Cpu],
  audit: ["Console audit", ShieldCheck],
};
const title = (k) => pages[k][0];
const colors = ["#39e3bd", "#ff7585", "#ac93ff", "#ffbb65", "#5aaeff"];
const format = (x) =>
  x == null || x === ""
    ? "—"
    : Array.isArray(x)
      ? x.join(", ") || "—"
      : String(x);
const human = (x) =>
  format(x)
    .replaceAll("_", " ")
    .toLowerCase()
    .replace(/^./, (a) => a.toUpperCase());
const date = (t, opts) => new Date(t).toLocaleString("en-US", opts);
const time = (t) =>
  date(t, { hour: "2-digit", minute: "2-digit", hour12: false });
const stamp = (t) =>
  t
    ? date(t, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      })
    : "—";
function ago(t, now) {
  const m = Math.floor((now - new Date(t)) / 60000);
  return !Number.isFinite(m)
    ? "—"
    : m < 1
      ? "Just now"
      : m < 60
        ? m + "m ago"
        : m < 1440
          ? Math.floor(m / 60) + "h ago"
          : stamp(t);
}
const bytes = (n) =>
  Number.isFinite(+n)
    ? n >= 1048576
      ? (n / 1048576).toFixed(1) + " MiB"
      : (n / 1024).toFixed(1) + " KiB"
    : "—";
const tone = (x) =>
  ({
    LOW: 4,
    HIGH: 1,
    CRITICAL: 1,
    MEDIUM: 3,
    APPROVED: 0,
    REJECTED: 1,
    PENDING: 3,
    UP: 0,
    ONLINE: 0,
    OPEN: 3,
    ACCESS_ACCEPT: 0,
    ACCESS_REJECT: 1,
    MODIFIED: 3,
    MISSING: 1,
    RESOLVED: 0,
    ACKNOWLEDGED: 4,
  })[String(x).toUpperCase()];
function Badge({ v }) {
  return (
    <span className="badge" style={{ "--tone": colors[tone(v)] || "#aab8ce" }}>
      <i />
      {human(v)}
    </span>
  );
}
function Select({ value, change, options, label }) {
  return (
    <label className="select">
      <select
        aria-label={label}
        value={value}
        onChange={(e) => change(e.target.value)}
      >
        {options.map((o) => (
          <option key={o} value={o}>
            {o}
          </option>
        ))}
      </select>
      <ChevronDown size={15} />
    </label>
  );
}
function Logo() {
  return (
    <div className="logo">
      <svg width="35" height="39" viewBox="0 0 40 44" fill="none">
        <path
          d="M20 2 37 8v12q0 13-17 22Q3 33 3 20V8Z"
          fill="#32e4bb"
          fillOpacity=".09"
          stroke="#3beac2"
          strokeWidth="3.5"
          strokeLinejoin="round"
        />
        <path
          d="M11 24V12l13.8 14V11.4l4.2 1.5V28l-4 3.6-9.8-10.2V28Z"
          fill="#47ebc8"
        />
      </svg>
      NetGuard
    </div>
  );
}
function Stats({ d, go, trend }) {
  const o = d.overview || {};
  const metrics = [
    [
      "devices",
      "Total devices",
      o.total_devices ?? d.devices?.length,
      Monitor,
      0,
    ],
    ["alerts", "Open alerts", o.open_alerts, ShieldAlert, 1],
    [
      "authentication",
      "Auth attempts",
      o.authentication_attempts ?? o.auth_attempts,
      Fingerprint,
      2,
    ],
    [
      "file-integrity",
      "Integrity events",
      o.integrity_events ?? o.file_integrity_events,
      FileCheck2,
      3,
    ],
  ];
  return (
    <section className="stats">
      {metrics.map(([key, label, num, Icon, c]) => {
        const a = trend.map((t) => Number(t[c])).filter(Number.isFinite);
        const points = a
          .map(
            (n, i) =>
              (i * 100) / (a.length - 1) +
              "," +
              (31 -
                (26 * (n - Math.min(...a))) /
                  Math.max(1, Math.max(...a) - Math.min(...a))),
          )
          .join(" ");
        return (
          <button
            key={key}
            className="panel metric"
            style={{ "--tone": colors[c] }}
            onClick={() => go(key, key === "alerts" ? "OPEN" : "All")}
          >
            <div className="row">
              <span className="tile">
                <Icon size={20} />
              </span>
              {label}
            </div>
            <strong>{num == null ? "—" : num.toLocaleString()}</strong>
            {a.length > 1 && Math.max(...a) !== Math.min(...a) && (
              <svg
                aria-hidden="true"
                viewBox="0 0 100 42"
                preserveAspectRatio="none"
              >
                <defs>
                  <linearGradient id={"g" + c} x1="0" y1="0" x2="0" y2="1">
                    <stop stopColor="currentColor" stopOpacity=".25" />
                    <stop offset="1" stopColor="currentColor" stopOpacity="0" />
                  </linearGradient>
                </defs>
                <polygon
                  fill={"url(#g" + c + ")"}
                  points={"0,42 " + points + " 100,42"}
                />
                <polyline
                  points={points}
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinejoin="round"
                />
              </svg>
            )}
          </button>
        );
      })}
    </section>
  );
}
function Traffic({ d, now, history }) {
  const [range, setRange] = state("Last 15 min"),
    [nic, choose] = state("ens33"),
    [hover, mark] = state(null);
  const names = d.network?.interfaces.map((i) => i.name).filter(Boolean) || [],
    iface = names.includes(nic) ? nic : names[0] || "—";
  const minutes = parseInt(range.split(" ")[1]);
  const line = (history[iface]?.line || []).filter(
    (r) => r.t >= now - minutes * 6e4,
  );
  const end = line.at(-1),
    factor =
      line.length && Math.max(...line.map((r) => Math.max(r.down, r.up))) < 1
        ? 1000
        : 1,
    unit = factor === 1 ? "Mbps" : "Kbps";
  const max = Math.max(1, ...line.map((r) => Math.max(r.down, r.up) * factor));
  const step = 10 ** Math.floor(Math.log10(max / 4)),
    limit = Math.ceil(max / 4 / step) * step * 4;
  const x = (i) => (i / Math.max(1, line.length - 1)) * 700,
    y = (n) => 180 - (180 * n * factor) / limit;
  const fmt = (n) => (n == null ? "—" : (n * factor).toFixed(1));
  const sel = hover != null ? Math.round(hover * (line.length - 1)) : null,
    point = line[sel];
  return (
    <section className="panel chart">
      <div className="head">
        <h2>Network traffic</h2>
        <div className="row">
          <Select
            label="Interface"
            value={iface}
            change={choose}
            options={names}
          />
          <Select
            label="Time range"
            value={range}
            change={setRange}
            options={[
              "Last 5 min",
              "Last 15 min",
              "Last 30 min",
              "Last 60 min",
            ]}
          />
        </div>
      </div>
      <div className="legend">
        {["down", "up"].map((k, i) => (
          <div key={k}>
            <b style={{ background: colors[i * 2] }} />
            {i ? "Upload" : "Download"}{" "}
            <strong>
              {fmt(end?.[k])} {unit}
            </strong>
          </div>
        ))}
      </div>
      {line.length > 1 ? (
        <div
          className="plot"
          onPointerLeave={() => mark(null)}
          onPointerMove={(e) => {
            const r = e.currentTarget.getBoundingClientRect();
            mark(Math.min(1, Math.max(0, (e.clientX - r.left) / r.width)));
          }}
        >
          {[0, 1, 2, 3, 4].map((i) => (
            <div key={i} className="gridline" style={{ top: i * 25 + "%" }}>
              <span>{Number(((limit * (4 - i)) / 4).toFixed(2))}</span>
            </div>
          ))}
          <svg
            width="100%"
            height="100%"
            viewBox="0 0 700 180"
            preserveAspectRatio="none"
          >
            {["down", "up"].map((k, i) => {
              const points = line.map((p, j) => [x(j), y(p[k])]);
              const path = points
                .map(([a, b], j) => {
                  if (!j) return "M0 " + b;
                  const prev = points[j - 1],
                    next = points[j + 1] || points[j],
                    behind = points[j - 2] || prev;
                  return (
                    " C" +
                    (prev[0] + (a - prev[0]) / 3) +
                    " " +
                    (prev[1] + (b - behind[1]) / 7) +
                    " " +
                    (a - (a - prev[0]) / 3) +
                    " " +
                    (b - (next[1] - prev[1]) / 7) +
                    " " +
                    a +
                    " " +
                    b
                  );
                })
                .join("");
              return (
                <g key={k}>
                  <defs>
                    <linearGradient id={k} x2="0" y2="1">
                      <stop stopColor={colors[i * 2]} stopOpacity=".28" />
                      <stop
                        offset="1"
                        stopColor={colors[i * 2]}
                        stopOpacity=".015"
                      />
                    </linearGradient>
                  </defs>
                  <path d={path + " L700 180 H0Z"} fill={"url(#" + k + ")"} />
                  <path
                    d={path}
                    fill="none"
                    strokeWidth="2.4"
                    vectorEffect="non-scaling-stroke"
                    stroke={colors[i * 2]}
                  />
                </g>
              );
            })}
          </svg>
          <div className="axis">
            {Array.from({ length: 6 }, (_, i) => (
              <span key={i}>
                {line.length < 6
                  ? i === 0 || i === 5
                    ? new Date(
                        line[i === 0 ? 0 : line.length - 1].t,
                      ).toLocaleTimeString("en-GB")
                    : ""
                  : line.at(-1).t - line[0].t < 300000
                    ? new Date(
                        line[Math.round((i * (line.length - 1)) / 5)].t,
                      ).toLocaleTimeString("en-GB")
                    : time(line[Math.round((i * (line.length - 1)) / 5)].t)}
              </span>
            ))}
          </div>
          {point && (
            <div className="crosshair" style={{ left: x(sel) / 7 + "%" }}>
              <div style={hover > 0.55 ? { right: 10 } : { left: 10 }}>
                {new Date(point.t).toLocaleTimeString()}
                <br />↓ {fmt(point.down)} {unit}
                <br />↑ {fmt(point.up)} {unit}
              </div>
            </div>
          )}
        </div>
      ) : (
        <div className="empty">
          {!d.network
            ? "Network data unavailable"
            : !history[iface]
              ? "Waiting for traffic counters"
              : "Collecting traffic samples…"}
        </div>
      )}
    </section>
  );
}
function Access({ d, go }) {
  const count = d.devices?.length,
    values = ["APPROVED", "PENDING", "REJECTED"].map(
      (k) => d.devices?.filter((v) => v.authorization_status === k).length,
    );
  const labels = ["Approved", "Pending", "Rejected"],
    inks = [colors[0], colors[3], colors[1]];
  let offset = 0;
  return (
    <section className="panel access">
      <div className="head">
        <h2>Device authorization</h2>
        <ShieldCheck size={20} />
      </div>
      <div className="ring">
        <svg viewBox="0 0 160 160">
          <circle
            cx="80"
            cy="80"
            r="69"
            fill="none"
            stroke="#263248"
            strokeWidth="14"
          />
          {values.map((n, i) => {
            if (!n) return null;
            const size = (n * 100) / count,
              start = offset;
            offset += size;
            return (
              <circle
                key={i}
                transform="rotate(-90 80 80)"
                cx="80"
                cy="80"
                r="69"
                fill="none"
                pathLength="100"
                strokeDasharray={
                  Math.max(0.1, size - (n === count ? 0 : 1.1)) + " 100"
                }
                strokeDashoffset={-start}
                stroke={inks[i]}
                strokeWidth="14"
              />
            );
          })}
        </svg>
        <div>
          <strong>{format(count)}</strong>Devices
        </div>
      </div>
      {labels.map((l, i) => (
        <button
          className="split"
          key={l}
          onClick={() => go("devices", l.toUpperCase())}
        >
          <b style={{ background: inks[i] }} />
          {l}
          <strong>{format(values[i])}</strong>
          <span>
            {count ? Math.round((values[i] * 100) / count) + "%" : "—"}
          </span>
        </button>
      ))}
    </section>
  );
}
function Health({ s, go, full }) {
  return (
    <section className="panel health">
      <div className="head">
        <h2>System health</h2>
        {!full && (
          <button className="link" onClick={() => go("system")}>
            Details
          </button>
        )}
      </div>
      {["CPU usage", "Memory", "Disk usage"].map((l, i) => {
        const Icon = [Cpu, MemoryStick, HardDrive][i],
          v = s?.[["cpu_percent", "memory_percent", "disk_percent"][i]];
        return (
          <div key={l} className="meter">
            <div className="row">
              <Icon size={17} />
              {l}
              <strong>{v == null ? "—" : Number(v).toFixed(0) + "%"}</strong>
            </div>
            <div>
              <b
                style={{
                  width: Math.min(100, Math.max(0, Number(v) || 0)) + "%",
                  background: v > 90 ? colors[1] : colors[[0, 2, 4][i]],
                }}
              />
            </div>
          </div>
        );
      })}
    </section>
  );
}
const columns = {
  audit: [
    ["Account", "actor"],
    ["Event", "event"],
    ["Target", "target"],
    ["Time", "occurred_at"],
  ],
  devices: [
    ["Device", "device_name"],
    ["IP address", "ip_address"],
    ["MAC address", "mac_address"],
    ["Role", "role"],
    ["Authorization", "authorization_status"],
    ["Last status", "status"],
  ],
  alerts: [
    ["Severity", "severity"],
    ["Alert", "alert_type"],
    ["Source", "source"],
    ["Status", "status"],
    ["Last seen", "last_seen"],
  ],
  authentication: [
    ["Username", "username"],
    ["Result", "result"],
    ["Authenticated", "authenticated"],
    ["Time", "event_time"],
  ],
  "file-integrity": [
    ["File path", "path"],
    ["Event", "event_type"],
    ["Detected", "detected_at"],
  ],
  network: [
    ["Interface", "name"],
    ["State", "status"],
    ["IPv4 address", "ipv4"],
    ["MAC address", "mac"],
    ["Received", "bytes_recv"],
    ["Sent", "bytes_sent"],
  ],
};
const filters = {
  audit: "event",
  alerts: "status",
  devices: "authorization_status",
  authentication: "result",
  "file-integrity": "event_type",
  network: "status",
};
function cell(k, r, now) {
  if (k==="target" && r.event==="device_updated") {
    try { const item=JSON.parse(r.target);return item.ip+" · "+item.reason; } catch {return "Device change"}
  }
  const v = r[k];
  if (k === "device_name") return v || "Unnamed device";
  if (k === "alert_type") return human(v || r.title || r.description);
  if (k === "source") return String(v).includes("_") ? human(v) : format(v);
  if (k === "last_seen") return ago(v, now);
  if (k === "occurred_at" || k === "event_time" || k === "detected_at")
    return stamp(v ?? r.timestamp);
  if (k === "bytes_recv" || k === "bytes_sent") return bytes(v);
  if (
    [
      "severity",
      "status",
      "authorization_status",
      "result",
      "event_type",
    ].includes(k)
  )
    return <Badge v={v} />;
  if (k === "authenticated") return v == null ? "—" : v ? "Yes" : "No";
  return format(v);
}
function Records({ page, d, now, go, open, compact, initial, edit }) {
  const editable=page==="devices"&&!!edit;
  const [query, search] = state(""),
    [filter, pick] = state(initial || "All");
  const rows =
    page === "network"
      ? d.network?.interfaces.map((r) => ({
          ...d.network.traffic[r.name],
          ...r,
        }))
      : d[page];
  const key = filters[page],
    options = Array.from(
      new Set([
        "All",
        ...(rows?.map((r) => r[key]).filter(Boolean) || []),
        filter,
      ]),
    );
  const list = compact
    ? rows?.slice(0, 4)
    : rows?.filter(
        (r) =>
          (filter === "All" || r[key] === filter) &&
          Object.values(r)
            .join(" ")
            .toLowerCase()
            .includes(query.trim().toLowerCase()),
      );
  const cols = columns[page].filter(([l, k]) => !compact || k !== "status");
  return (
    <section className={"panel records " + (compact ? "compact" : "")}>
      <div className="head">
        <h2>
          {compact
            ? "Recent alerts"
            : page === "network"
              ? "Interfaces"
              : title(page) + " records"}
        </h2>
        {compact ? (
          <button className="link" onClick={() => go("alerts")}>
            View all
          </button>
        ) : (
          <div className="row">
            <label className="search">
              <Search size={16} />
              <input
                aria-label="Search records"
                placeholder="Search records"
                value={query}
                onChange={(e) => search(e.target.value)}
              />
            </label>
            <Select
              label={"Filter by " + human(key)}
              options={options}
              change={pick}
              value={filter}
            />
          </div>
        )}
      </div>
      <div className={editable?"tablewrap managed":"tablewrap"}>
        <table>
          <thead>
            <tr>
              {cols.map(([l]) => (
                <th key={l}>{l}</th>
              ))}
              {editable&&<th>Manage</th>}
            </tr>
          </thead>
          <tbody>
            {list?.map((r, i) => (
              <tr
                key={r.id || i}
                tabIndex={0}
                onClick={() => open(r)}
                onKeyDown={(e) => e.key === "Enter" && e.target===e.currentTarget && open(r)}
              >
                {cols.map(([l, k]) => (
                  <td key={l}>{cell(k, r, now)}</td>
                ))}
                {editable && <td><button className="editlink" onClick={e=>{e.stopPropagation();edit(r)}}>Edit</button></td>}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!list?.length && (
        <div className="empty">
          {!rows
            ? "Data unavailable"
            : !rows.length
              ? "No records yet"
              : "No matching records"}
        </div>
      )}
      {!compact && rows && (
        <footer>
          Showing {list.length} of {rows.length} returned records
        </footer>
      )}
    </section>
  );
}
function Details({ r }) {
  return (
    <dl>
      {Object.entries(r)
        .filter(([k]) => !/(password|secret|token)/i.test(k))
        .map(([k, v]) => (
          <div key={k}>
            <dt>{human(k)}</dt>
            <dd>
              {k === "boot_time" && Number(v)
                ? new Date(v * 1000).toLocaleString()
                : typeof v === "object" && v != null
                  ? JSON.stringify(v)
                  : format(v)}
            </dd>
          </div>
        ))}
    </dl>
  );
}
function Modal({ label, close, children, pinned=false, wide=false }) {
  const el = ref(null);
  effect(() => {
    el.current.showModal();
  }, []);
  return (
    <dialog
      aria-label={label}
      className={wide?"wide":""}
      ref={el}
      onCancel={e=>{e.preventDefault();if(!pinned)close()}}
      onClick={(e) => {
        if (!pinned && e.target === el.current) close();
      }}
    >
      <div>
        <div className="head">
          <h2>{label}</h2>
          <button className="icon" aria-label="Close" disabled={pinned} onClick={close}>
            <X size={20} />
          </button>
        </div>
        {children}
      </div>
    </dialog>
  );
}
function App({ session, exit }) {
  const [saving,setSaving]=state(false);
  const mayEdit=["network_admin","super_admin"].includes(session.role);
  const edit=mayEdit?(r)=>show({editing:true,row:r}):undefined;
  const queued=ref(false)
  const can = (k) => ["ids","zeek","risk"].includes(k)?session.allowed.includes("alerts"):["users","sessions","quarantine"].includes(k) ? session.role==="super_admin" : session.allowed.includes(k);
  const [page, pageSet] = state(session.allowed[0]),
    [filter, filterSet] = state("All"),
    [modal, show] = state(null),
    [collapsed, toggle] = state(false),
    [mobile, menu] = state(false);
  const [busy, setBusy] = state(false),
    [error, warn] = state(""),
    [failed, miss] = state([]);
  const [now, setNow] = state(() => Date.now()),
    [d, update] = state(() => ({})),
    [history, record] = state({}),
    [trend, track] = state([]),
    [period, setPeriod] = state("10 seconds");
  const lock = ref(false),
    mounted = ref(true);
  function go(p, f = "All") {
    pageSet(p);
    filterSet(f);
    menu(false);
    show(null);
    window.scrollTo(0, 0);
  }
  async function refresh() {
    if (lock.current) {queued.current=true;return;}
    lock.current = true;
    setBusy(true);
    try {
      const result = await load(session.ticket, session.allowed);
      if (!mounted.current) return;
      const t = Date.now(),
        data = result.data,
        o = data.overview || {};
      update(data);
      setNow(t);
      warn("");
      miss(result.failed);
      record((h) => (data.network ? sample(h, data.network, t) : {}));
      track((a) =>
        [
          ...a,
          [
            o.total_devices,
            o.open_alerts,
            o.authentication_attempts,
            o.integrity_events,
          ],
        ].slice(-20),
      );
    } catch (e) {
      if (!mounted.current) return;
      if (e.message.startsWith("Access denied")) {
        exit("Session ended. Sign in again.");
        return;
      }
      warn(e.message);
    } finally {
      lock.current = false;
      if (mounted.current) {
        setBusy(false);
        if(queued.current){queued.current=false;refresh()}
      }
    }
  }
  effect(() => {
    refresh();
    return () => {
      mounted.current = false;
    };
  }, []);
  effect(() => {
    if (period === "Manual") return;
    const timer = setInterval(
      () => {
        if (!document.hidden) refresh();
      },
      parseInt(period) * 1000,
    );
    return () => clearInterval(timer);
  }, [period]);
  effect(() => {
    document.title = title(page) + " · NetGuard";
  }, [page]);
  const active = (k) => {
    if (!can(k)) return null;
    const Icon = pages[k][1];
    return (
      <button
        key={k}
        title={title(k)}
        className={page === k ? "active" : ""}
        onClick={() => go(k)}
      >
        <Icon size={19} />
        <span>{title(k)}</span>
        {k === "alerts" && d.overview?.open_alerts > 0 && (
          <em>{d.overview.open_alerts}</em>
        )}
      </button>
    );
  };
  const settings = () => {
    menu(false);
    show("connection");
  };
  const common = { d, go, now, history, trend, edit, open: (r) => show(r) };
  return (
    <div
      className={
        "app " + (collapsed ? "collapsed " : "") + (mobile ? "mobile" : "")
      }
    >
      {mobile && (
        <button
          className="shade"
          aria-label="Close navigation"
          onClick={() => menu(false)}
        />
      )}
      <aside>
        <Logo />
        <nav>
          {can("network") && <small>Monitoring</small>}
          {["overview", "devices", "network","zeek"].map(active)}
          {can("alerts") && <small>Security</small>}
          {["risk", "ids", "alerts", "authentication", "file-integrity"].map(active)}
          <small>Management</small>
          {active("users")}
          {active("sessions")}
          {active("quarantine")}
          {active("system")}
          {active("audit")}
          <button title="Settings" onClick={settings}>
            <Settings2 size={19} />
            <span>Settings</span>
          </button>
        </nav>
        <div className="sideEnd">
          <div className="tile">
            <Server size={18} />
          </div>
          <div>
            <strong>NetGuard NAC</strong>
            <p>{human(session.role)}</p>
          </div>
        </div>
      </aside>
      <main>
        <header>
          <button
            className="icon"
            aria-label="Toggle navigation"
            onClick={() =>
              matchMedia("(max-width: 900px)").matches
                ? menu(!mobile)
                : toggle(!collapsed)
            }
          >
            <PanelLeft size={20} />
          </button>
          <span className="separator" />
          <span className="crumb">
            Workspace <ChevronRight size={15} />
          </span>
          <strong>{title(page)}</strong>
          <div className="tools">
            <button className="mode" onClick={settings}>
              <i />
              {error
                ? "Disconnected"
                : failed.length
                  ? "Partial data"
                  : !Object.keys(d).length
                    ? "Connecting"
                    : "Live data"}
            </button>
            {can("alerts") && (
              <button
                className="icon bell"
                aria-label="Open alerts"
                onClick={() => go("alerts", "OPEN")}
              >
                <Bell size={20} />
                {d.overview?.open_alerts > 0 && <i />}
              </button>
            )}
            <span className="separator" />
            <button
              className="profile"
              onClick={settings}
              aria-label="Administrator settings"
            >
              <b>{session.username.slice(0, 2).toUpperCase()}</b>
              <span>{session.username}</span>
              <ChevronDown size={15} />
            </button>
          </div>
        </header>
        <div className="content">
          <div className="heading">
            <div>
              <h1>{page === "overview" ? "Security overview" : title(page)}</h1>
              <p>
                {date(now, {
                  weekday: "long",
                  month: "long",
                  day: "numeric",
                  year: "numeric",
                })}
              </p>
            </div>
            <div className="row actions">
              <span>Updated {new Date(now).toLocaleTimeString("en-GB")}</span>
              <button className="btn" disabled={busy} onClick={() => refresh()}>
                <RefreshCw size={16} className={busy ? "spin" : ""} />
                Refresh
              </button>
            </div>
          </div>
          {(error || failed.length > 0) && (
            <div className="warning">
              {error || "Unavailable data: " + failed.join(", ")}{" "}
              {error &&
                Object.keys(d).length > 0 &&
                "Showing last available readings."}{" "}
              <button onClick={settings}>Connection settings</button>
            </div>
          )}
          {(page==="devices"||page==="quarantine")&&<PortalSeen session={session}/>}
          {page === "overview" ? (
            <>
              <Stats {...common} />
              <div className="duo">
                <Traffic {...common} />
                <Access {...common} />
              </div>
              <div className="duo">
                <Records {...common} page="alerts" compact />
                <Health s={d.system} go={go} />
              </div>
            </>
          ) : page === "quarantine" ? (
            <Quarantine session={session} Modal={Modal} exit={exit}/>
          ) : page === "risk" ? (
            <RiskPage session={session} exit={exit} now={now} go={go}/>
          ) : page === "zeek" ? (
            <ZeekPage session={session} Modal={Modal} exit={exit} now={now}/>
          ) : page === "ids" ? (
            <IDS session={session} Modal={Modal} exit={exit} now={now}/>
          ) : page === "sessions" ? (
            <Sessions session={session} Modal={Modal} exit={exit}/>
          ) : page === "users" ? (
            <UsersPage session={session} now={now} Modal={Modal} events={d.authentication} refresh={refresh} exit={exit}/>
          ) : page === "system" ? (
            <div className="duo">
              <Health s={d.system} full />
              <section className="panel">
                <h2>Host details</h2>
                {d.system ? (
                  <Details r={d.system} />
                ) : (
                  <p>System data unavailable</p>
                )}
              </section>
            </div>
          ) : (
            <>
              {page === "network" && <Traffic {...common} />}
              <Records
                {...common}
                key={page + filter}
                page={page}
                initial={filter}
              />
            </>
          )}
        </div>
      </main>
      {modal && (
        <Modal pinned={saving} wide={!!modal.editing}
          label={modal.editing?"Manage device":modal.event==="device_updated"?"Device change":
            modal === "connection" ? "Workspace settings" : "Record details"
          }
          close={() => {
            show(null);
          }}
        >
          {modal === "connection" ? (
            <>
              <label className="setting">
                Automatic refresh
                <Select
                  label="Refresh interval"
                  value={period}
                  change={setPeriod}
                  options={["5 seconds", "10 seconds", "15 seconds", "Manual"]}
                />
              </label>
              <p>
                Signed in as <strong>{session.username}</strong> ·{" "}
                {human(session.role)}. Automatic sign-out after 15 minutes of
                inactivity.
              </p>
              <button className="btn" onClick={() => exit()}>
                Sign out
              </button>
            </>
          ) : (
            modal.editing?<DeviceEditor session={session} exit={exit} close={()=>show(null)}
              setSaving={setSaving} row={modal.row} updated={()=>refresh()}/>:
            modal.event==="device_updated"?<AuditDetails entry={modal} Details={Details}/>:
            <><Details r={modal} />{page==="devices" && mayEdit && <button className="btn mint" onClick={()=>edit(modal)}>Manage device</button>}</>
          )}
        </Modal>
      )}
    </div>
  );
}
createRoot(document.getElementById("root")).render(
  <Gate Workspace={App} Logo={Logo} />,
);

function PortalSeen({session}){
 const [rows,set]=React.useState(null);
 React.useEffect(()=>{
  let done=false,active=false;
  async function refresh(){
   if(active||document.hidden)return;
   active=true;
   try{
    const res=await fetch('/portal-seen',{headers:{Authorization:'Bearer '+session.ticket},cache:'no-store',redirect:'error',signal:AbortSignal.timeout(5000)});
    if(!res.ok)throw Error();
    const data=await res.json();
    if(!done)set(data.rows);
   }catch{if(!done)set(false)}
   finally{active=false}
  }
  refresh();const t=setInterval(refresh,3000);
  return ()=>{done=true;clearInterval(t)}
 },[session.ticket]);
 return <section className="panel records ngSessions"><div className="head"><h2>Portal devices</h2><span>Last contact per virtual link</span></div>
 {rows?.length?<div className="tablewrap"><table><thead><tr>{['Lab link','IP address','Observed MAC','Inventory at contact','Last seen'].map(x=><th key={x}>{x}</th>)}</tr></thead>
 <tbody>{rows.map(x=><tr key={x.zone}><td>{x.zone}</td><td>{x.ip}</td><td>{x.mac}</td><td style={{color:x.result==='Address conflict'?'#ff8998':'var(--green)'}}>{x.result}</td><td>{new Date(x.seen).toLocaleString()}</td></tr>)}</tbody></table></div>:<p>{rows===false?'Device observations unavailable.':rows?'Select a device in the login portal to record its addresses.':'Checking portal…'}</p>}
 </section>
}
