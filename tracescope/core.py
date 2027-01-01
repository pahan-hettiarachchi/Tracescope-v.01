"""Read-only analysis of Chromium History databases, with explicit provenance."""
import hashlib
import html
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

CHROME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
EXECUTABLE_EXTENSIONS = {".exe", ".msi", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".scr", ".hta"}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def chrome_time(value):
    if value is None or int(value) <= 0:
        return None
    try:
        return (CHROME_EPOCH + timedelta(microseconds=int(value))).isoformat()
    except (ValueError, OverflowError):
        return None


def table_columns(db, table):
    # Only known, hardcoded identifiers are ever passed here.
    return {row[1] for row in db.execute(f"PRAGMA table_info({table})")}


def parse_history(path: Path):
    """Read a stable/offline History DB. Live acquisition is deliberately out of scope."""
    if not path.is_file():
        raise FileNotFoundError(f"History database not found: {path}")
    uri = path.resolve().as_uri() + "?mode=ro"
    events = []
    with sqlite3.connect(uri, uri=True) as db:
        db.row_factory = sqlite3.Row
        required = {"urls", "visits"}
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not required.issubset(tables):
            raise ValueError("Not a supported Chromium History database: missing urls/visits")
        for row in db.execute("""SELECT v.id AS event_id, v.visit_time AS ts, u.url AS url,
                              u.title AS title FROM visits v JOIN urls u ON v.url=u.id"""):
            events.append({"id": f"visit-{row['event_id']}", "type": "visit",
                           "timestamp": chrome_time(row["ts"]), "url": row["url"] or "",
                           "title": row["title"] or "", "filename": ""})
        if "downloads" in tables:
            cols = table_columns(db, "downloads")
            if {"id", "start_time"}.issubset(cols):
                selected = [c for c in ("id", "start_time", "target_path", "current_path", "tab_url") if c in cols]
                # Selected column names are from a fixed allowlist.
                sql = "SELECT " + ", ".join(selected) + " FROM downloads"
                chains = {}
                if "downloads_url_chains" in tables:
                    for item in db.execute("SELECT id, url FROM downloads_url_chains ORDER BY id, chain_index"):
                        chains[item[0]] = item[1]  # last redirect URL
                for row in db.execute(sql):
                    data = dict(row)
                    target = data.get("target_path") or data.get("current_path") or ""
                    events.append({"id": f"download-{data['id']}", "type": "download",
                                   "timestamp": chrome_time(data["start_time"]),
                                   "url": chains.get(data["id"]) or data.get("tab_url") or "",
                                   "title": "", "filename": Path(target.replace(chr(92), "/")).name})
    return sorted(events, key=lambda e: (e["timestamp"] or "", e["id"]))


def detect(events, timezone_offset=0, start_hour=8, end_hour=18):
    findings = []
    tz = timezone(timedelta(minutes=timezone_offset))
    for event in events:
        reasons = []
        if event["type"] == "download":
            suffix = Path(event["filename"].lower()).suffix
            if suffix in EXECUTABLE_EXTENSIONS:
                reasons.append({"rule": "TS-DL-001", "severity": "medium", "reason": f"Potentially executable download ({suffix})"})
            if event["url"].lower().startswith("http://") and suffix in EXECUTABLE_EXTENSIONS:
                reasons.append({"rule": "TS-DL-002", "severity": "medium", "reason": "Executable-type download over HTTP"})
        if event["timestamp"]:
            local = datetime.fromisoformat(event["timestamp"]).astimezone(tz)
            if not start_hour <= local.hour < end_hour:
                reasons.append({"rule": "TS-TIME-001", "severity": "low", "reason": "Activity outside configured hours"})
        for reason in reasons:
            findings.append({"event_id": event["id"], **reason})
    return findings


def investigate(path: Path, timezone_offset=0, start_hour=8, end_hour=18):
    path = path.resolve()
    # Evidence hashes describe the supplied database bytes, not an acquired live-browser snapshot.
    before = sha256(path)
    events = parse_history(path)
    after = sha256(path)
    if before != after:
        raise RuntimeError("Source changed during analysis; result cannot be treated as stable")
    findings = detect(events, timezone_offset, start_hour, end_hour)
    return {"tool": "TraceScope", "version": "0.1.0",
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "source": str(path), "source_sha256": before,
            "limitations": ["Offline/stable Chromium History database only; no live acquisition",
                            "A browser record does not establish user intent or file execution",
                            "If WAL sidecars are present, preserve them and analyze a consistent snapshot"],
            "events": events, "findings": findings}


def save_json(result, path):
    Path(path).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")


def save_html(result, path):
    def esc(value):
        return html.escape(str(value or ""), quote=True)

    by_event = {}
    for finding in result["findings"]:
        by_event.setdefault(finding["event_id"], []).append(finding["rule"])

    total_events = len(result["events"])
    total_findings = len(result["findings"])
    med_count = sum(1 for f in result["findings"] if f["severity"] == "medium")
    low_count = sum(1 for f in result["findings"] if f["severity"] == "low")
    dl_count = sum(1 for e in result["events"] if e["type"] == "download")

    rows = []
    for event in result["events"]:
        rules = by_event.get(event["id"], [])
        rules_attr = " ".join(rules)
        flagged_attr = "true" if rules else "false"
        rule_badges = " ".join(f'<span class="rule-tag">{esc(r)}</span>' for r in rules) if rules else '<span class="muted">—</span>'
        type_badge = f'<span class="type-badge type-{esc(event["type"])}">{esc(event["type"])}</span>'
        rows.append(
            f'<tr data-type="{esc(event["type"])}" data-flagged="{flagged_attr}" data-rules="{esc(rules_attr)}">'
            f'<td class="mono">{esc(event["timestamp"] or "—")}</td>'
            f'<td>{type_badge}</td>'
            f'<td class="mono wrap">{esc(event["url"] or "—")}</td>'
            f'<td class="mono">{esc(event["filename"] or "—")}</td>'
            f'<td>{rule_badges}</td>'
            f'</tr>'
        )
    rows_html = "\n".join(rows) if rows else '<tr><td colspan="5" class="empty">No events recorded.</td></tr>'

    if result["findings"]:
        findings_html = "".join(
            f'<div class="finding-item">'
            f'<span class="sev-badge sev-{esc(f["severity"])}">{esc(f["severity"])}</span>'
            f'<span class="rule-tag">{esc(f["rule"])}</span>'
            f'<span class="finding-reason">{esc(f["reason"])}</span>'
            f'<span class="finding-event mono">{esc(f["event_id"])}</span>'
            f'</div>'
            for f in result["findings"]
        )
    else:
        findings_html = '<div class="empty">No rule hits detected for this profile.</div>'

    limitations_html = "".join(f"<li>{esc(x)}</li>" for x in result["limitations"])

    document = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>TraceScope | Investigation Report</title>
<style>
  :root {{
    --font-sans: Inter, ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    --font-mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    color-scheme: dark;
    --bg: #111315;
    --surface: #181b1f;
    --panel: #1f2329;
    --panel-hover: #262b32;
    --border: #2e343d;
    --text: #e5e7eb;
    --muted: #9ca3af;
    --accent: #d1d5db;
    --pill-bg: #262b32;
    --pill-active-bg: #e5e7eb;
    --pill-active-text: #111315;
    --med-bg: rgba(217, 119, 6, 0.16);
    --med-text: #fcd34d;
    --med-border: rgba(217, 119, 6, 0.35);
    --low-bg: rgba(156, 163, 175, 0.14);
    --low-text: #d1d5db;
    --low-border: rgba(156, 163, 175, 0.3);
    --shadow: 0 8px 24px rgba(0, 0, 0, 0.28);
  }}

  body.light {{
    color-scheme: light;
    --bg: #f3f4f6;
    --surface: #f9fafb;
    --panel: #ffffff;
    --panel-hover: #f3f4f6;
    --border: #d1d5db;
    --text: #1f2937;
    --muted: #6b7280;
    --accent: #374151;
    --pill-bg: #e5e7eb;
    --pill-active-bg: #1f2937;
    --pill-active-text: #f9fafb;
    --med-bg: #fef3c7;
    --med-text: #92400e;
    --med-border: #fcd34d;
    --low-bg: #e5e7eb;
    --low-text: #374151;
    --low-border: #d1d5db;
    --shadow: 0 6px 20px rgba(17, 24, 39, 0.06);
  }}

  * {{ box-sizing: border-box; }}

  body {{
    margin: 0;
    font-family: var(--font-sans);
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }}

  main {{
    max-width: 1240px;
    margin: 0 auto;
    padding: 28px 20px 48px;
  }}

  header {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    flex-wrap: wrap;
    padding-bottom: 20px;
    border-bottom: 1px solid var(--border);
  }}

  .brand {{
    display: flex;
    align-items: center;
    gap: 14px;
  }}

  .logo {{
    width: 42px;
    height: 42px;
    border-radius: 10px;
    background: var(--panel);
    border: 1px solid var(--border);
    display: grid;
    place-items: center;
    font-size: 1.25rem;
  }}

  h1 {{
    margin: 0;
    font-size: 1.5rem;
    font-weight: 800;
    letter-spacing: -0.02em;
  }}

  .subtitle {{
    margin: 2px 0 0;
    color: var(--muted);
    font-size: 0.88rem;
  }}

  button, input {{
    font: inherit;
    color: var(--text);
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 13px;
  }}

  button {{
    cursor: pointer;
    font-weight: 600;
    font-size: 0.85rem;
  }}

  button:hover {{
    background: var(--panel-hover);
    border-color: var(--muted);
  }}

  .meta-panel {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px 18px;
    margin: 20px 0;
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 14px;
    box-shadow: var(--shadow);
  }}

  .meta-label {{
    font-size: 0.72rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
    margin-bottom: 4px;
  }}

  .meta-value {{
    font-family: var(--font-mono);
    font-size: 0.8rem;
    overflow-wrap: anywhere;
    color: var(--text);
  }}

  .cards {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
    gap: 12px;
    margin-bottom: 22px;
  }}

  .card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px 18px;
    box-shadow: var(--shadow);
  }}

  .card span {{
    display: block;
    font-size: 0.75rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
  }}

  .card strong {{
    display: block;
    margin-top: 6px;
    font-size: 1.85rem;
    font-weight: 800;
    font-family: var(--font-mono);
  }}

  .panel {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px;
    margin-bottom: 20px;
    box-shadow: var(--shadow);
  }}

  .panel h2 {{
    margin: 0 0 14px;
    font-size: 1rem;
    font-weight: 700;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }}

  .findings-list {{
    display: flex;
    flex-direction: column;
    gap: 8px;
  }}

  .finding-item {{
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    padding: 10px 12px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    font-size: 0.88rem;
  }}

  .finding-reason {{ flex: 1; min-width: 220px; }}
  .finding-event {{ font-size: 0.78rem; color: var(--muted); }}

  .sev-badge {{
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 0.72rem;
    font-weight: 800;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    border: 1px solid transparent;
  }}

  .sev-medium {{ background: var(--med-bg); color: var(--med-text); border-color: var(--med-border); }}
  .sev-low {{ background: var(--low-bg); color: var(--low-text); border-color: var(--low-border); }}

  .rule-tag {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    font-family: var(--font-mono);
    font-size: 0.74rem;
    font-weight: 700;
    background: var(--pill-bg);
    color: var(--text);
    border: 1px solid var(--border);
  }}

  .type-badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    font-size: 0.74rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    background: var(--surface);
    border: 1px solid var(--border);
    color: var(--muted);
  }}

  .type-download {{ color: var(--text); font-weight: 800; }}

  .toolbar {{
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
    align-items: center;
    margin-bottom: 14px;
  }}

  .toolbar input[type="search"] {{
    flex: 1;
    min-width: 240px;
  }}

  .toolbar input[type="search"]:focus {{
    outline: none;
    border-color: var(--muted);
  }}

  .pills {{
    display: flex;
    gap: 6px;
    flex-wrap: wrap;
  }}

  .pill {{
    padding: 6px 12px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 600;
    background: var(--pill-bg);
    color: var(--muted);
    border: 1px solid var(--border);
  }}

  .pill.active {{
    background: var(--pill-active-bg);
    color: var(--pill-active-text);
    border-color: var(--pill-active-bg);
  }}

  .scroll {{
    overflow-x: auto;
    border: 1px solid var(--border);
    border-radius: 8px;
  }}

  table {{
    width: 100%;
    border-collapse: collapse;
    text-align: left;
    min-width: 760px;
  }}

  th {{
    background: var(--surface);
    color: var(--muted);
    font-size: 0.74rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    padding: 11px 12px;
    border-bottom: 1px solid var(--border);
  }}

  td {{
    padding: 11px 12px;
    border-bottom: 1px solid var(--border);
    font-size: 0.87rem;
    vertical-align: top;
  }}

  tbody tr:hover {{ background: var(--panel-hover); }}

  .mono {{ font-family: var(--font-mono); font-size: 0.82rem; }}
  .wrap {{ overflow-wrap: anywhere; }}
  .muted {{ color: var(--muted); }}
  .empty {{ text-align: center; color: var(--muted); padding: 24px; }}

  .table-meta {{
    margin-top: 10px;
    font-size: 0.8rem;
    color: var(--muted);
  }}

  ul.limitations {{
    margin: 0;
    padding-left: 18px;
    color: var(--muted);
    font-size: 0.87rem;
  }}

  ul.limitations li {{ margin-bottom: 5px; }}

  footer {{
    text-align: center;
    color: var(--muted);
    font-size: 0.8rem;
    margin-top: 24px;
  }}
</style>
</head>
<body>
<main>
  <header>
    <div class="brand">
      <div class="logo" aria-hidden="true">🔎</div>
      <div>
        <h1>TraceScope</h1>
        <p class="subtitle">Offline Chromium Forensic Triage Report • v{esc(result.get("version", "0.1.0"))}</p>
      </div>
    </div>
    <button id="theme" type="button" aria-label="Toggle color theme">☀ Light mode</button>
  </header>

  <section class="meta-panel">
    <div>
      <div class="meta-label">Generated (UTC)</div>
      <div class="meta-value">{esc(result["generated_at_utc"])}</div>
    </div>
    <div>
      <div class="meta-label">Source Evidence</div>
      <div class="meta-value">{esc(result["source"])}</div>
    </div>
    <div>
      <div class="meta-label">SHA-256 Integrity Hash</div>
      <div class="meta-value">{esc(result["source_sha256"])}</div>
    </div>
  </section>

  <section class="cards">
    <div class="card"><span>Total Events</span><strong>{total_events}</strong></div>
    <div class="card"><span>Findings</span><strong>{total_findings}</strong></div>
    <div class="card"><span>Medium</span><strong>{med_count}</strong></div>
    <div class="card"><span>Low</span><strong>{low_count}</strong></div>
    <div class="card"><span>Downloads</span><strong>{dl_count}</strong></div>
  </section>

  <section class="panel">
    <h2>Detection Findings <span class="mono muted" style="font-size:0.8rem;">{total_findings} total</span></h2>
    <div class="findings-list">{findings_html}</div>
  </section>

  <section class="panel">
    <h2>Event Timeline <span class="mono muted" style="font-size:0.8rem;">UTC</span></h2>
    <div class="toolbar">
      <input id="search" type="search" placeholder="Filter by URL, filename, event type, or rule ID..." aria-label="Search timeline">
      <div class="pills" id="filters">
        <button type="button" class="pill active" data-filter="all">All</button>
        <button type="button" class="pill" data-filter="flagged">Flagged only</button>
        <button type="button" class="pill" data-filter="download">Downloads</button>
        <button type="button" class="pill" data-filter="visit">Visits</button>
      </div>
    </div>
    <div class="scroll">
      <table id="events">
        <thead>
          <tr>
            <th>UTC Time</th>
            <th>Type</th>
            <th>URL (escaped)</th>
            <th>Filename</th>
            <th>Rules</th>
          </tr>
        </thead>
        <tbody>{rows_html}</tbody>
      </table>
    </div>
    <div class="table-meta" id="count" aria-live="polite"></div>
  </section>

  <section class="panel">
    <h2>Limitations</h2>
    <ul class="limitations">{limitations_html}</ul>
  </section>

  <footer>TraceScope • Read-only offline triage • No external network requests</footer>
</main>

<script>
(function() {{
  const themeBtn = document.getElementById('theme');
  const applyTheme = (isLight) => {{
    document.body.classList.toggle('light', isLight);
    themeBtn.textContent = isLight ? '🌙 Dark mode' : '☀ Light mode';
  }};
  if (localStorage.getItem('tracescope-theme') === 'light') applyTheme(true);
  themeBtn.addEventListener('click', () => {{
    const isLight = !document.body.classList.contains('light');
    localStorage.setItem('tracescope-theme', isLight ? 'light' : 'dark');
    applyTheme(isLight);
  }});

  let activeFilter = 'all';
  const searchEl = document.getElementById('search');
  const rows = Array.from(document.querySelectorAll('#events tbody tr[data-type]'));
  const countEl = document.getElementById('count');

  function applyFilters() {{
    const q = searchEl.value.trim().toLowerCase();
    let shown = 0;
    rows.forEach(r => {{
      const matchesType =
        activeFilter === 'all' ||
        (activeFilter === 'flagged' && r.dataset.flagged === 'true') ||
        r.dataset.type === activeFilter;
      const matchesQuery = !q || r.textContent.toLowerCase().includes(q);
      const visible = matchesType && matchesQuery;
      r.hidden = !visible;
      if (visible) shown++;
    }});
    countEl.textContent = `Showing ${{shown}} of ${{rows.length}} events`;
  }}

  document.querySelectorAll('#filters .pill').forEach(btn => {{
    btn.addEventListener('click', () => {{
      document.querySelectorAll('#filters .pill').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      activeFilter = btn.dataset.filter;
      applyFilters();
    }});
  }});

  searchEl.addEventListener('input', applyFilters);
  applyFilters();
}})();
</script>
</body>
</html>"""
    Path(path).write_text(document, encoding="utf-8")