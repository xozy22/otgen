"""HTML template of the customer report (print to PDF from the browser)."""

REPORT_HTML = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ r.title }} - {{ r.scenario }}</title>
<style>
 :root{--ink:#0f172a;--muted:#64748b;--line:#e2e8f0;--soft:#f8fafc;--good:#15803d;--good-bg:#dcfce7;--bad:#b91c1c;
   --bad-bg:#fee2e2;--warn:#a16207;--warn-bg:#fef9c3;--block:#334155;--block-bg:#e2e8f0;--accent:#0f766e}
 *{box-sizing:border-box}
 body{font-family:Inter,"Segoe UI",system-ui,-apple-system,sans-serif;color:var(--ink);margin:0;background:#f1f5f9;
   font-size:13.5px;line-height:1.5}
 .page{max-width:1100px;margin:24px auto;background:#fff;padding:40px 48px;border-radius:14px;
   box-shadow:0 1px 3px rgba(15,23,42,.08)}
 h1{font-size:28px;margin:6px 0 2px;letter-spacing:-.01em} h2{font-size:18px;margin:36px 0 4px}
 h3{font-size:14px;margin:0 0 6px} p{margin:6px 0}
 .muted{color:var(--muted)} .small{font-size:12px} .lead{font-size:14.5px;color:#334155;max-width:820px}
 .brand{display:flex;align-items:center;gap:8px;color:var(--accent);font-weight:600;font-size:13px;letter-spacing:.04em}
 .brand i{width:22px;height:22px;border-radius:6px;background:var(--accent);display:inline-block;position:relative}
 .brand i:after{content:"";position:absolute;inset:6px;border:2px solid #fff;border-radius:50%}
 .meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:4px 24px;margin:18px 0 0;
   padding:14px 0 0;border-top:1px solid var(--line)}
 .meta div span{display:block;font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
 .verdict{margin:26px 0 0;border-radius:12px;padding:18px 22px;display:flex;gap:16px;align-items:center}
 .verdict .icon{width:44px;height:44px;border-radius:50%;display:flex;align-items:center;justify-content:center;
   font-size:24px;font-weight:700;flex:none;color:#fff}
 .verdict b{font-size:19px;display:block}
 .v-good{background:var(--good-bg)} .v-good .icon{background:var(--good)} .v-good b{color:var(--good)}
 .v-bad{background:var(--bad-bg)} .v-bad .icon{background:var(--bad)} .v-bad b{color:var(--bad)}
 .v-warn{background:var(--warn-bg)} .v-warn .icon{background:var(--warn)} .v-warn b{color:var(--warn)}
 .v-neutral{background:var(--soft)} .v-neutral .icon{background:var(--muted)}
 .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:16px 0 0}
 .kpi{border:1px solid var(--line);border-radius:12px;padding:14px 16px}
 .kpi .n{font-size:26px;font-weight:700;letter-spacing:-.02em} .kpi .n small{font-size:15px;color:var(--muted);font-weight:500}
 .kpi .l{font-size:12px;color:var(--muted)}
 .bar{height:6px;border-radius:3px;background:var(--line);margin-top:8px;overflow:hidden}
 .bar span{display:block;height:100%;background:var(--good)}
 .zones{display:grid;grid-template-columns:repeat(auto-fill,minmax(310px,1fr));gap:14px;margin-top:14px}
 .zone{border:1px solid var(--line);border-radius:12px;overflow:hidden;break-inside:avoid}
 .zone header{padding:10px 14px;border-left:6px solid;background:var(--soft)}
 .zone header b{font-size:14px} .zone ul{list-style:none;margin:0;padding:6px 14px 10px}
 .zone li{padding:7px 0;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;gap:10px}
 .zone li:last-child{border-bottom:0}
 .tag{display:inline-block;font-size:11px;padding:1px 7px;border-radius:999px;background:var(--soft);
   border:1px solid var(--line);color:#334155;margin:2px 2px 0 0;white-space:nowrap}
 .dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px;vertical-align:0}
 table{border-collapse:collapse;width:100%;margin-top:12px}
 th{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);font-weight:600;text-align:left;
   padding:8px 10px;border-bottom:2px solid var(--line)}
 td{padding:10px;border-bottom:1px solid var(--line);vertical-align:top}
 tr{break-inside:avoid}
 .dev b{display:block} .zchip{font-size:11.5px;color:var(--muted);white-space:nowrap}
 .arrow{color:var(--muted);font-size:16px;padding:10px 0;text-align:center}
 .badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
 .b-pass{background:var(--good-bg);color:var(--good)} .b-fail{background:var(--bad-bg);color:var(--bad)}
 .b-inconclusive{background:var(--warn-bg);color:var(--warn)} .b-observed{background:var(--soft);color:var(--muted)}
 .res b{display:block;margin-bottom:2px}
 .matrix th,.matrix td{border:1px solid var(--line);text-align:left}
 .matrix th{text-transform:none;letter-spacing:0;font-size:12px;color:var(--ink);background:var(--soft);white-space:nowrap}
 .matrix td{min-width:110px} .matrix .rowh{white-space:nowrap;font-weight:600;background:var(--soft)}
 .matrix .diag{background:repeating-linear-gradient(135deg,#fff,#fff 6px,var(--soft) 6px,var(--soft) 12px)}
 .chip{display:inline-block;font-size:11.5px;padding:2px 8px;border-radius:6px;margin:2px 3px 2px 0;font-weight:500}
 .c-allowed{background:var(--good-bg);color:var(--good)} .c-blocked{background:var(--block-bg);color:var(--block)}
 .c-deviation{background:var(--bad-bg);color:var(--bad);font-weight:700} .c-unclear{background:var(--warn-bg);color:var(--warn)}
 .c-observed{background:var(--soft);color:var(--muted)}
 .c-filtered{background:#e0f2fe;color:#075985}
 .legend{display:flex;flex-wrap:wrap;gap:14px;margin-top:8px;font-size:12px;color:var(--muted)}
 .dev-card{border:1px solid #fecaca;background:#fff7f7;border-radius:12px;padding:14px 16px;margin-top:10px;break-inside:avoid}
 .dev-card .rec{margin-top:8px;padding-top:8px;border-top:1px dashed #fecaca}
 .fw{margin-top:6px;padding:6px 8px;border-left:3px solid var(--accent);background:#f0fdfa;font-size:11.5px;color:#134e4a}
 .fw div+div{margin-top:2px}
 b.ok{color:#047857} b.warn{color:#b45309} b.bad{color:#b91c1c}
 .gloss dt{font-weight:600;margin-top:8px} .gloss dd{margin:0 0 0 0;color:#334155}
 .appendix{break-before:page}
 .appendix td,.appendix th{font-size:11.5px;padding:6px 8px} .mono{font-family:ui-monospace,Consolas,monospace}
 footer{margin-top:36px;padding-top:12px;border-top:1px solid var(--line);font-size:11.5px;color:var(--muted);
   display:flex;justify-content:space-between}
 @page{size:A4;margin:13mm}
 @media print{body{background:#fff;font-size:12px}.page{box-shadow:none;margin:0;padding:0;max-width:none}
   h2{break-after:avoid}}
 @media (max-width:760px){.page{padding:24px 18px;margin:0;border-radius:0}.kpis{grid-template-columns:1fr 1fr}}
</style></head><body><div class="page">

<div class="brand"><i></i>OT TRAFFIC GENERATOR</div>
<h1>{{ r.title }}</h1>
<div class="lead">{{ r.scenario }}</div>
<div class="meta">
 {% if r.customer %}<div><span>Customer</span>{{ r.customer }}</div>{% endif %}
 {% if r.firewall %}<div><span>Firewall under test</span>{{ r.firewall }}</div>{% endif %}
 <div><span>Test date</span>{{ r.date }}</div>
 <div><span>Test duration</span>{{ r.duration }}</div>
 <div><span>Prepared by</span>{{ r.prepared_by }}</div>
</div>

<div class="verdict v-{{ r.verdict_tone }}">
 <div class="icon">{{ {'good': '&#10003;', 'bad': '!', 'warn': '?', 'neutral': '-'}[r.verdict_tone] | safe }}</div>
 <div><b>{{ r.verdict }}</b>{{ r.verdict_text }}</div>
</div>

<div class="kpis">
 {% if r.allow_total %}<div class="kpi"><div class="l">Permitted communication works</div>
  <div class="n">{{ r.allow_ok }} <small>of {{ r.allow_total }}</small></div>
  <div class="bar"><span style="width:{{ 100 * r.allow_ok / r.allow_total }}%"></span></div></div>{% endif %}
 {% if r.block_total %}<div class="kpi"><div class="l">Forbidden communication blocked</div>
  <div class="n">{{ r.block_ok }} <small>of {{ r.block_total }}</small></div>
  <div class="bar"><span style="width:{{ 100 * r.block_ok / r.block_total }}%"></span></div></div>{% endif %}
 {% if r.restricted_total %}<div class="kpi"><div class="l">Commands filtered correctly</div>
  <div class="n">{{ r.restricted_ok }} <small>of {{ r.restricted_total }}</small></div>
  <div class="bar"><span style="width:{{ 100 * r.restricted_ok / r.restricted_total }}%"></span></div></div>
 {% else %}<div class="kpi"><div class="l">Simulated devices</div>
  <div class="n">{{ r.scope.devices }} <small>in {{ r.scope.zones }} zone{{ 's' if r.scope.zones != 1 }}</small></div></div>{% endif %}
 <div class="kpi"><div class="l">Messages exchanged</div>
  <div class="n">{{ '{:,}'.format(r.scope.messages) }}</div></div>
</div>

<h2>What was tested</h2>
<p class="lead">{% if r.description %}{{ r.description }} {% endif %}Simulated industrial devices - controllers, operator
 panels, servers and protection relays - were placed in the network zones below. For {{ r.duration }} they
 communicated over {{ r.scope.paths }} communication paths using {{ r.scope.protocols }} industrial and IT
 protocol{{ 's' if r.scope.protocols != 1 }}, exactly like real equipment would. For each path it was defined in
 advance whether the firewall must allow or block it; the test then checked what actually happened on both sides
 of the firewall.</p>

<h2>Network zones and devices</h2>
<p class="muted">Each zone is a separate network segment. Traffic between zones has to pass the firewall.</p>
<div class="zones">
{% for z in r.zones %}
 <div class="zone"><header style="border-left-color:{{ z.color }}"><b>{{ z.name }}</b>
  <div class="small muted">{{ z.networks | join(' / ') or z.description }}</div></header>
  <ul>{% for d in z.devices %}<li><div><b>{{ d.name }}</b><div class="small muted">{{ d.type }}{% if d.vendor %} - {{ d.vendor }}{% endif %}</div></div>
   <div style="text-align:right">{% for s in d.services %}<span class="tag">{{ s }}</span>{% endfor %}</div></li>{% endfor %}</ul>
 </div>
{% endfor %}
</div>

{% if r.matrix_order | length > 1 %}
<h2>Who may talk to whom</h2>
<p class="muted">Rows are the sending zone, columns the receiving zone. Each entry is a tested protocol.</p>
<table class="matrix"><tr><th>From \ To</th>{% for b in r.matrix_order %}<th><span class="dot" style="background:{{ r.zone_color.get(b, '#94a3b8') }}"></span>{{ b }}</th>{% endfor %}</tr>
{% for a in r.matrix_order %}<tr><td class="rowh"><span class="dot" style="background:{{ r.zone_color.get(a, '#94a3b8') }}"></span>{{ a }}</td>
 {% for b in r.matrix_order %}<td class="{{ 'diag' if a == b }}">{% for e in r.matrix[a][b] %}<span class="chip c-{{ e.state }}">{{ {'allowed': '&#10003; ', 'blocked': '&#10005; ', 'deviation': '! ', 'unclear': '? ', 'observed': '', 'filtered': '&#9680; '}[e.state] | safe }}{{ e.protocol }}</span>{% endfor %}</td>{% endfor %}</tr>
{% endfor %}</table>
<div class="legend"><span><span class="chip c-allowed">&#10003; allowed</span> permitted and working</span>
 <span><span class="chip c-blocked">&#10005; blocked</span> forbidden and blocked</span>
 <span><span class="chip c-filtered">&#9680; filtered</span> only permitted actions pass</span>
 <span><span class="chip c-deviation">! deviation</span> not as intended</span>
 <span><span class="chip c-unclear">? unclear</span> no usable measurement</span>
 <span>Hatched: inside the same zone (does not pass the firewall)</span></div>
{% endif %}

{% if r.evidence.total %}
<h2>What the firewall recorded</h2>
<p class="muted">{{ '{:,}'.format(r.evidence.total) }} log entries of the firewall were matched to the simulated devices.
 They confirm independently what the devices observed.</p>
{% if r.evidence.policies %}<h3 style="margin-top:14px">Firewall rules that decided</h3>
<table><tr><th>Rule</th><th>Communication paths</th><th style="width:14%">Sessions allowed</th><th style="width:14%">Attempts denied</th></tr>
{% for e in r.evidence.policies %}<tr><td><b>{{ e.policy }}</b></td><td class="small">{{ e.paths | join(', ') }}</td>
 <td>{{ e.allowed or '-' }}</td><td>{{ e.denied or '-' }}</td></tr>{% endfor %}</table>{% endif %}
{% if r.evidence.blocked_apps %}<h3 style="margin-top:18px">Industrial commands stopped by application control</h3>
<table><tr><th>From</th><th>To</th><th>Command (firewall signature)</th><th style="width:12%">Times</th></tr>
{% for e in r.evidence.blocked_apps %}<tr><td>{{ e.source }}</td><td>{{ e.target }}</td><td class="mono">{{ e.app }}</td><td>{{ e.count }}</td></tr>{% endfor %}</table>{% endif %}
{% if r.evidence.virtual_patches %}<h3 style="margin-top:18px">Virtual patching: attacks on known vulnerabilities</h3>
<p class="small">Industrial devices often keep known vulnerabilities for years, because a firmware update needs downtime
 or re-approval. The firewall recognises attacks on these vulnerabilities and stops them in the network before they reach
 the device - the device is protected without being patched ("virtual patch").</p>
<table><tr><th>Protected device</th><th>Attack on known vulnerability</th><th style="width:10%">Severity</th><th>From</th><th style="width:16%">Result</th></tr>
{% for e in r.evidence.virtual_patches %}<tr><td><b>{{ e.target }}</b><div class="small muted">{{ e.type }}{% if e.vendor %} - {{ e.vendor }}{% endif %}{% if e.zone %} - {{ e.zone }}{% endif %}</div></td>
 <td class="mono">{{ e.signature }}{% if e.link %}<div class="small"><a href="{{ e.link }}">FortiGuard description (affected versions, CVE)</a></div>{% endif %}</td>
 <td>{{ e.severity }}</td><td class="small">{{ e.sources | join(', ') }}</td>
 <td>{% if e.blocked == e.count %}<b class="ok">Blocked</b> {{ e.count }}x{% elif e.blocked %}<b class="warn">Blocked {{ e.blocked }} of {{ e.count }}</b>{% else %}<b class="bad">Not blocked</b> ({{ e.count }}x detected){% endif %}</td></tr>{% endfor %}</table>{% endif %}
{% if r.evidence.ips %}<h3 style="margin-top:18px">Suspicious operations stopped by the IPS</h3>
<table><tr><th>From</th><th>To</th><th>Detected pattern</th><th>Severity</th><th>Action</th><th style="width:10%">Times</th></tr>
{% for e in r.evidence.ips %}<tr><td>{{ e.source }}</td><td>{{ e.target }}</td><td class="mono">{{ e.signature }}</td><td>{{ e.severity }}</td><td>{{ e.action }}</td><td>{{ e.count }}</td></tr>{% endfor %}</table>{% endif %}
{% if r.evidence.recognised %}<p class="small muted" style="margin-top:12px"><b>Industrial and IT protocols the firewall identified:</b>
 {{ r.evidence.recognised | join(', ') }}</p>{% endif %}
{% endif %}

{% if r.deviations %}
<h2>Deviations and recommendations</h2>
{% for p in r.deviations %}<div class="dev-card">
 <h3>{{ p.source }} &rarr; {{ p.target }} &middot; {{ p.protocol }}</h3>
 <div><b>Intended:</b> {{ p.expected }}. <b>Observed:</b> {{ p.headline }}.</div>
 <div class="small">{{ p.explanation }}</div>
 <div class="rec small"><b>Recommendation:</b> {{ p.recommendation }}</div>
</div>{% endfor %}
{% endif %}

{% macro path_table(rows) %}
<table><tr><th style="width:19%">From</th><th style="width:3%"></th><th style="width:19%">To</th><th style="width:22%">What was tested</th><th>Result</th><th style="width:11%">Assessment</th></tr>
{% for p in rows %}<tr>
 <td class="dev"><b>{{ p.source }}</b><span class="zchip"><span class="dot" style="background:{{ p.source_color }}"></span>{{ p.source_zone }}</span></td>
 <td class="arrow">&rarr;</td>
 <td class="dev"><b>{{ p.target }}</b><span class="zchip"><span class="dot" style="background:{{ p.target_color }}"></span>{{ p.target_zone }}</span></td>
 <td><b>{{ p.protocol }}</b><div class="small muted">{{ p.operations | join('; ') }}</div></td>
 <td class="res"><b>{{ p.headline }}</b><span class="small muted">{{ p.explanation }}</span>
  {% if p.firewall %}<div class="fw">{% for line in p.firewall %}<div>{{ line }}</div>{% endfor %}</div>{% endif %}</td>
 <td><span class="badge b-{{ p.status }}">{{ {'pass': 'As intended', 'fail': 'Deviation', 'inconclusive': 'Not measurable', 'observed': 'Observed'}.get(p.status, p.status) }}</span></td>
</tr>{% endfor %}</table>
{% endmacro %}

{% if r.allow_paths %}<h2>Permitted communication</h2>
<p class="muted">These connections are needed for operation. They must work through the firewall.</p>
{{ path_table(r.allow_paths) }}{% endif %}

{% if r.block_paths %}<h2>Forbidden communication</h2>
<p class="muted">These connections must not be possible. The firewall has to stop them.</p>
{{ path_table(r.block_paths) }}{% endif %}

{% if r.restricted_paths %}<h2>Restricted communication</h2>
<p class="muted">These connections are needed, but only for certain actions - for example reading values, but not
 stopping a controller. The firewall inspects the industrial protocol and must let only the permitted actions through.</p>
{{ path_table(r.restricted_paths) }}{% endif %}

{% if r.observe_paths %}<h2>Observed communication</h2>
<p class="muted">No expectation was defined for these connections; the result is shown for information.</p>
{{ path_table(r.observe_paths) }}{% endif %}

{% if r.glossary %}<h2>Protocols used</h2>
<dl class="gloss">{% for name, desc in r.glossary %}<dt>{{ name }}</dt><dd>{{ desc }}</dd>{% endfor %}</dl>{% endif %}

<div class="appendix">
<h2>Appendix: technical details</h2>
<p class="muted small">For network engineers. Run {{ r.run_id }}.</p>
<h3 style="margin-top:14px">Devices</h3>
<table><tr><th>Device</th><th>Zone</th><th>IP address</th><th>MAC address</th><th>VLAN</th><th>Node</th></tr>
{% for d in r.devices.values() %}<tr><td>{{ d.name }}</td><td>{{ d.zone }}</td><td class="mono">{{ d.ip or '-' }}</td>
 <td class="mono">{{ d.mac or '-' }}</td><td>{{ d.vlan or '-' }}</td><td>{{ d.node or ('external' if d.external else '-') }}</td></tr>{% endfor %}</table>
<h3 style="margin-top:18px">Connections</h3>
<table><tr><th>Connection</th><th>Source &rarr; target</th><th>Expected</th><th>Measured</th><th>Requests</th><th>Answered</th><th>Latency avg / p95</th><th>Errors</th></tr>
{% for p in r.paths %}{% set m = p.raw.metrics %}<tr><td>{{ p.source }} &rarr; {{ p.target }}<div class="muted">{{ p.protocol }}</div></td>
 <td class="mono">{{ p.raw.source_ip }} &rarr; {{ p.raw.target_ip }}</td><td>{{ p.raw.expected or '-' }}</td><td>{{ p.raw.actual }}</td>
 <td>{{ m.sent }}</td><td>{{ m.ok }}</td>
 <td>{{ '%.2f' % m.latency_avg_ms if m.latency_avg_ms is not none else '-' }} / {{ '%.2f' % m.latency_p95_ms if m.latency_p95_ms is not none else '-' }} ms</td>
 <td>{% for k, v in m.errors.items() %}{{ k }} {{ v }}{{ ', ' if not loop.last }}{% endfor %}</td></tr>{% endfor %}</table>
</div>

<footer><span>{{ r.title }} &middot; {{ r.scenario }}</span><span>Generated by otgen {{ version }}</span></footer>
</div></body></html>
"""
