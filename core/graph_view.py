"""
Optional Extension (Section 5 SHOULD #3):
Shared Infrastructure Graph (linking lookalike domains to shared IPs and Name Servers).

Styled to match the Aegis-VeriCTI editorial light workbench:
- Zero purple/indigo accents (uses deep teal #0F766E for Name Servers, steel #0369A1 for Host IPs)
- High-contrast #0F172A labels on #FFFFFF surface with #E2E8F0 border
- Respects prefers-reduced-motion (renders static layout without continuous animation)
"""

from __future__ import annotations

import json
from typing import Any


DECISION_COLORS = {
    "BLOCK": "#B91C1C",
    "REVIEW": "#B45309",
    "WATCH": "#D97706",
    "ALLOW": "#0F766E",
    "NO EVIDENCE": "#64748B",
}


def build_infra_graph_data(records: list[dict[str, Any]]) -> dict[str, Any]:
    """
    Build nodes and edges connecting evaluated domains to their DNS A IPs and Name Servers.
    Highlights shared infrastructure (any IP or NS linked to >= 2 domains).
    """
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, str]] = []
    infra_counts: dict[str, int] = {}

    for rec in records:
        dom = rec["domain"]
        decision = rec.get("decision", "NO EVIDENCE")
        nodes[f"dom:{dom}"] = {
            "id": f"dom:{dom}",
            "label": dom,
            "kind": "domain",
            "decision": decision,
            "color": DECISION_COLORS.get(decision, "#64748B"),
        }

        for ip in rec.get("dns_a") or []:
            nid = f"ip:{ip}"
            infra_counts[nid] = infra_counts.get(nid, 0) + 1
            nodes.setdefault(
                nid,
                {"id": nid, "label": ip, "kind": "ip", "decision": "IP", "color": "#0369A1"},
            )
            edges.append({"source": f"dom:{dom}", "target": nid, "kind": "A"})

        for ns in rec.get("dns_ns") or []:
            nid = f"ns:{ns}"
            infra_counts[nid] = infra_counts.get(nid, 0) + 1
            nodes.setdefault(
                nid,
                {"id": nid, "label": ns, "kind": "ns", "decision": "NS", "color": "#0F766E"},
            )
            edges.append({"source": f"dom:{dom}", "target": nid, "kind": "NS"})

    shared_infra = [
        {"id": nid, "label": nodes[nid]["label"], "kind": nodes[nid]["kind"], "domain_count": cnt}
        for nid, cnt in sorted(infra_counts.items(), key=lambda x: -x[1])
        if cnt >= 2
    ]

    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "shared_infra": shared_infra,
    }


def render_infra_graph_html(graph_data: dict[str, Any], height: int = 440) -> str:
    """Return a self-contained, zero-dependency interactive HTML5 canvas graph."""
    payload = json.dumps(graph_data).replace("</", "<\\/")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<style>
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; background: #FFFFFF; color: #0F172A; font-family: 'Inter', system-ui, sans-serif; overflow: hidden; }}
  .wrap {{ border: 1px solid #E2E8F0; border-radius: 8px; position: relative; background: #FFFFFF; }}
  #legend {{ position: absolute; top: 10px; left: 12px; background: rgba(255,255,255,0.95);
             padding: 6px 12px; border-radius: 6px; border: 1px solid #E2E8F0; font-size: 11px;
             color: #334155; display: flex; gap: 12px; flex-wrap: wrap; font-weight: 500; }}
  .dot {{ display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 5px; vertical-align: middle; }}
  canvas {{ display: block; width: 100%; height: {int(height)}px; cursor: grab; }}
  canvas:active {{ cursor: grabbing; }}
</style>
</head>
<body>
<div class="wrap">
  <div id="legend">
    <span><i class="dot" style="background:#B91C1C"></i>BLOCK</span>
    <span><i class="dot" style="background:#B45309"></i>REVIEW</span>
    <span><i class="dot" style="background:#D97706"></i>WATCH</span>
    <span><i class="dot" style="background:#0F766E"></i>ALLOW / NS</span>
    <span><i class="dot" style="background:#64748B"></i>NO EVIDENCE</span>
    <span><i class="dot" style="background:#0369A1"></i>Host IP (A)</span>
  </div>
  <canvas id="c" aria-label="Shared domain, IP, and name server infrastructure graph"></canvas>
</div>
<script>
const data = {payload};
const canvas = document.getElementById('c');
const ctx = canvas.getContext('2d');
const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
let W = canvas.width = window.innerWidth - 2;
let H = canvas.height = {int(height)};

const nodes = data.nodes.map((n, i) => ({{
  ...n,
  x: W/2 + Math.cos(i * 2.399) * Math.min(W, H) * 0.34,
  y: H/2 + Math.sin(i * 2.399) * Math.min(W, H) * 0.34,
  vx: 0, vy: 0,
  r: n.kind === 'domain' ? 8 : 5.5
}}));
const byId = Object.fromEntries(nodes.map(n => [n.id, n]));
const edges = data.edges.map(e => ({{ s: byId[e.source], t: byId[e.target], kind: e.kind }})).filter(e => e.s && e.t);

let dragging = null;
canvas.addEventListener('mousedown', e => {{
  const rect = canvas.getBoundingClientRect();
  const mx = e.clientX - rect.left, my = e.clientY - rect.top;
  dragging = nodes.find(n => Math.hypot(n.x - mx, n.y - my) <= n.r + 6) || null;
}});
canvas.addEventListener('mousemove', e => {{
  if (!dragging) return;
  const rect = canvas.getBoundingClientRect();
  dragging.x = e.clientX - rect.left;
  dragging.y = e.clientY - rect.top;
  dragging.vx = dragging.vy = 0;
  if (reducedMotion) draw();
}});
window.addEventListener('mouseup', () => dragging = null);

function tickPhysics() {{
  for (let i = 0; i < nodes.length; i++) {{
    for (let j = i + 1; j < nodes.length; j++) {{
      const a = nodes[i], b = nodes[j];
      let dx = b.x - a.x, dy = b.y - a.y;
      let d = Math.hypot(dx, dy) || 1;
      let f = 1400 / (d * d);
      let fx = (dx / d) * f, fy = (dy / d) * f;
      a.vx -= fx; a.vy -= fy; b.vx += fx; b.vy += fy;
    }}
  }}
  for (const e of edges) {{
    let dx = e.t.x - e.s.x, dy = e.t.y - e.s.y;
    let d = Math.hypot(dx, dy) || 1;
    let f = (d - 88) * 0.035;
    let fx = (dx / d) * f, fy = (dy / d) * f;
    e.s.vx += fx; e.s.vy += fy; e.t.vx -= fx; e.t.vy -= fy;
  }}
  for (const n of nodes) {{
    if (n === dragging) continue;
    n.vx += (W/2 - n.x) * 0.004;
    n.vy += (H/2 - n.y) * 0.004;
    n.vx *= 0.84; n.vy *= 0.84;
    n.x = Math.max(24, Math.min(W - 90, n.x + n.vx));
    n.y = Math.max(48, Math.min(H - 22, n.y + n.vy));
  }}
}}

function draw() {{
  ctx.clearRect(0, 0, W, H);
  ctx.lineWidth = 1.2;
  for (const e of edges) {{
    ctx.strokeStyle = e.kind === 'A' ? 'rgba(3,105,161,0.35)' : 'rgba(15,118,110,0.35)';
    ctx.beginPath(); ctx.moveTo(e.s.x, e.s.y); ctx.lineTo(e.t.x, e.t.y); ctx.stroke();
  }}
  ctx.font = '500 11px Inter, system-ui, sans-serif';
  for (const n of nodes) {{
    ctx.fillStyle = n.color;
    ctx.beginPath(); ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2); ctx.fill();
    ctx.strokeStyle = '#FFFFFF'; ctx.lineWidth = 1.8; ctx.stroke();
    ctx.fillStyle = '#0F172A';
    ctx.fillText(n.label, n.x + n.r + 5, n.y + 4);
  }}
}}

if (reducedMotion) {{
  for (let k = 0; k < 80; k++) tickPhysics();
  draw();
}} else {{
  let frames = 0;
  function loop() {{
    tickPhysics();
    draw();
    frames++;
    if (frames < 180 || dragging) {{
      requestAnimationFrame(loop);
    }}
  }}
  loop();
}}
</script>
</body>
</html>"""
