"""Self-contained HTML reporting for the one-command AD analyzer.

The renderer is deliberately offline: it serializes only the already-sanitized
attack graph, annotated escalation results, and optional recommended playbooks.
It does not load scripts, styles, or data from another location.
"""
from __future__ import annotations

import html
import json
from typing import Any

from purplesploit.validation.ad_explain import annotate_paths


def _h(value: Any) -> str:
    """Escape an untrusted value for HTML text/attribute context."""
    return html.escape("" if value is None else str(value), quote=True)


def _sq(value: Any) -> str:
    """Shell-single-quote an untrusted command argument."""
    return "'" + ("" if value is None else str(value)).replace("'", "'\\''") + "'"


def _json_for_script(value: Any) -> str:
    """JSON safe inside a script data block, including hostile ``</script>`` text."""
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":"))
            .replace("&", "\\u0026")
            .replace("<", "\\u003c")
            .replace(">", "\\u003e")
            .replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029"))


def _step_command(step: dict[str, Any]) -> str | None:
    technique = step.get("technique")
    if not technique:
        return None
    capability = f"validation/{technique}"
    target = step.get("target_label") or step.get("target_id") or step.get("target") or "<target>"
    return (f"purplesploit-cli registry run {_sq(capability)} --target {_sq(target)} "
            f"--domain {_sq('<domain>')} --dc-ip {_sq('<dc-ip>')} "
            f"--as-cred {_sq('<credential-selector>')}")


def _render_paths(escalations: dict[str, Any]) -> str:
    paths = escalations.get("paths", [])
    if not paths:
        return '<p class="empty">No escalation paths were found.</p>'

    rendered = []
    for index, path in enumerate(paths):
        mode = "AUTO" if path.get("fully_automatable") else "manual"
        mode_class = "auto" if path.get("fully_automatable") else "manual"
        steps = []
        for step_index, step in enumerate(path.get("steps", []), start=1):
            command = _step_command(step)
            if command is None:
                right = step.get("right") or "this structural/manual step"
                command_html = (
                    '<p class="no-command">No registered capability for '
                    f"<code>{_h(right)}</code>; follow the guidance above.</p>"
                )
            else:
                command_html = f'<pre class="command"><code>{_h(command)}</code></pre>'
            steps.append(
                '<li class="path-step">'
                f'<div class="step-title"><span class="step-number">{step_index}</span> '
                f'<strong>{_h(step.get("source_label"))}</strong> '
                f'<span aria-hidden="true">&mdash;[</span>{_h(step.get("right") or step.get("technique"))}'
                f'<span aria-hidden="true">]&rarr;</span> '
                f'<strong>{_h(step.get("target_label"))}</strong></div>'
                '<dl class="step-meta">'
                f'<div><dt>Technique</dt><dd>{_h(step.get("technique") or "not registered")}</dd></div>'
                f'<div><dt>Automation</dt><dd>{_h(step.get("automation"))}</dd></div>'
                f'<div><dt>Confidence</dt><dd>{_h(step.get("confidence"))}</dd></div>'
                '</dl>'
                f'<p>{_h(step.get("explanation"))}</p>'
                f'{command_html}'
                '</li>'
            )
        rendered.append(
            f'<article class="path-card" data-path-index="{index}">'
            '<button class="path-select" type="button" '
            f'data-select-path="{index}" aria-label="Highlight path {index + 1}">'
            f'<span class="rank">#{index + 1}</span> '
            f'<span class="route">{_h(path.get("start"))} &rarr; {_h(path.get("target"))}</span> '
            f'<span class="tag {mode_class}">{mode}</span>'
            '</button>'
            '<div class="path-body">'
            '<div class="metrics">'
            f'<span>cost <strong>{_h(path.get("cost"))}</strong></span>'
            f'<span>{_h(path.get("hops"))} hop(s)</span>'
            f'<span>terminal: {_h(path.get("terminal_effect"))}</span>'
            '</div>'
            f'<p class="explanation">{_h(path.get("explanation"))}</p>'
            f'<ol class="steps">{"".join(steps)}</ol>'
            '</div></article>'
        )
    return "".join(rendered)


def _normalise_playbooks(playbooks: Any) -> list[dict[str, Any]]:
    if isinstance(playbooks, dict):
        playbooks = playbooks.get("playbooks", [])
    if not isinstance(playbooks, list):
        return []
    return [item for item in playbooks if isinstance(item, dict)]


def _render_playbooks(playbooks: list[dict[str, Any]]) -> str:
    if not playbooks:
        return ""
    cards = []
    for playbook in playbooks:
        commands = []
        for step in playbook.get("steps", []):
            if not isinstance(step, dict):
                continue
            params = step.get("params") if isinstance(step.get("params"), dict) else {}
            command = (f"purplesploit-cli registry run {_sq(step.get('capability_id'))} "
                       f"--target {_sq(params.get('target') or '<target>')} "
                       f"--domain {_sq('<domain>')} --dc-ip {_sq('<dc-ip>')} "
                       f"--as-cred {_sq('<credential-selector>')}")
            commands.append(f'<pre class="command"><code>{_h(command)}</code></pre>')
        manual_count = len(playbook.get("manual_steps", []))
        cards.append(
            '<article class="playbook-card">'
            f'<h3>{_h(playbook.get("name") or "Recommended playbook")}</h3>'
            f'<p>{len(commands)} runnable step(s); {manual_count} manual step(s).</p>'
            f'{"".join(commands)}'
            '</article>'
        )
    return ('<section id="playbooks"><h2>Recommended playbooks</h2>'
            '<p class="section-intro">Review and run each command separately; registry safety '
            'gates still apply.</p>' + "".join(cards) + '</section>')


def render_report(graph, escalations: dict[str, Any], *, playbooks=None,
                  title: str = "AD auto analysis") -> str:
    """Return one complete, self-contained AD escalation report HTML document."""
    graph_data = graph.to_dict()
    annotated = annotate_paths(escalations)
    recommended = _normalise_playbooks(playbooks)
    report_data = _json_for_script({
        "graph": graph_data,
        "escalations": annotated,
        "playbooks": recommended,
    })
    path_count = annotated.get("path_count", len(annotated.get("paths", [])))
    nodes = graph_data.get("nodes", [])
    edges = graph_data.get("edges", [])
    paths_html = _render_paths(annotated)
    playbooks_html = _render_playbooks(recommended)

    return f'''<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{_h(title)}</title>
  <style>
    :root{{--bg:#0e1420;--panel:#172131;--panel2:#111a28;--text:#e8eef7;--muted:#9eacc0;
      --border:#314058;--accent:#8a7dff;--owned:#25a45b;--target:#d94d59;--path:#577fa8;
      --warn:#e4bd55;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}}
    *{{box-sizing:border-box}} body{{margin:0;background:var(--bg);color:var(--text);
      font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}}
    header,main{{max-width:1440px;margin:auto;padding:24px}} h1{{margin:0 0 4px;font-size:1.8rem}}
    h2{{margin-top:32px}} .subtitle,.section-intro,.empty{{color:var(--muted)}}
    .summary{{display:flex;gap:10px;flex-wrap:wrap;margin:18px 0}}
    .summary span,.metrics span{{background:var(--panel);border:1px solid var(--border);
      border-radius:999px;padding:4px 10px}}
    .graph-panel{{border:1px solid var(--border);border-radius:10px;background:var(--panel2);
      overflow:hidden}} #attack-graph{{display:block;width:100%;height:560px}}
    text{{font-family:var(--mono);fill:var(--text)}} .edge{{stroke:var(--border);stroke-width:1}}
    .edge.hot{{stroke:var(--accent);stroke-width:3}} .n-owned{{fill:var(--owned)}}
    .n-target{{fill:var(--target)}} .n-mid{{fill:var(--path)}} .n-dim{{fill:#3a4557}}
    .legend{{display:flex;gap:18px;flex-wrap:wrap;padding:10px 14px;color:var(--muted);
      border-top:1px solid var(--border)}} .legend b{{display:inline-block;width:11px;height:11px;
      border-radius:50%;margin-right:5px}}
    .path-card,.playbook-card{{border:1px solid var(--border);border-radius:10px;
      background:var(--panel);margin:12px 0;overflow:hidden}}
    .path-card.selected{{border-color:var(--accent);box-shadow:0 0 0 1px var(--accent)}}
    .path-select{{display:flex;width:100%;gap:10px;align-items:center;text-align:left;padding:14px;
      border:0;background:transparent;color:var(--text);cursor:pointer;font:inherit}}
    .path-select:hover{{background:#202c3f}} .rank{{font-family:var(--mono);color:var(--accent)}}
    .route{{font-weight:700;flex:1}} .tag{{font-size:.72rem;border-radius:4px;padding:2px 7px}}
    .tag.auto{{background:#164a2a;color:#70eda8}} .tag.manual{{background:#4a3a16;color:#f0cf70}}
    .path-body{{padding:0 16px 16px}} .metrics{{display:flex;gap:8px;flex-wrap:wrap;
      color:var(--muted);font-size:.82rem}} .metrics span{{padding:2px 8px;background:var(--panel2)}}
    .explanation{{white-space:pre-line}} .steps{{padding-left:28px}} .path-step{{padding:12px 0}}
    .step-number{{color:var(--accent);font-family:var(--mono)}} .step-meta{{display:flex;
      gap:16px;flex-wrap:wrap;margin:8px 0;color:var(--muted);font-size:.8rem}}
    .step-meta div{{display:flex;gap:5px}} .step-meta dt{{font-weight:700}} .step-meta dd{{margin:0}}
    .command{{overflow:auto;background:#090e17;border:1px solid var(--border);border-radius:6px;
      padding:10px;color:#c9d8eb;font:12px/1.5 var(--mono);white-space:pre-wrap;word-break:break-word}}
    .no-command{{color:var(--warn);font-size:.86rem}} .playbook-card{{padding:14px}}
    .playbook-card h3{{margin-top:0}} code{{font-family:var(--mono)}}
    @media (max-width:700px){{header,main{{padding:14px}}#attack-graph{{height:420px}}
      .route{{font-size:.9rem}}}}
  </style>
</head>
<body>
  <header>
    <h1>{_h(title)}</h1>
    <p class="subtitle">Offline BloodHound escalation analysis</p>
    <div class="summary">
      <span>{len(nodes)} nodes</span><span>{len(edges)} edges</span><span>{_h(path_count)} paths</span>
    </div>
  </header>
  <main>
    <section aria-labelledby="graph-heading">
      <h2 id="graph-heading">Attack graph</h2>
      <div class="graph-panel">
        <svg id="attack-graph" viewBox="0 0 1200 560" preserveAspectRatio="xMidYMid meet"
             role="img" aria-label="Active Directory attack graph"></svg>
        <div class="legend"><span><b style="background:var(--owned)"></b>owned</span>
          <span><b style="background:var(--target)"></b>high-value target</span>
          <span><b style="background:var(--path)"></b>selected path</span></div>
      </div>
    </section>
    <section id="ranked-paths" aria-labelledby="paths-heading">
      <h2 id="paths-heading">Ranked escalation paths</h2>
      <p class="section-intro">Select a path to highlight it in the graph.</p>
      {paths_html}
    </section>
    {playbooks_html}
  </main>
  <script type="application/json" id="ad-report-data">{report_data}</script>
  <script>
  'use strict';
  const DATA = JSON.parse(document.getElementById('ad-report-data').textContent);
  const GRAPH = DATA.graph || {{nodes:[],edges:[]}};
  const PATHS = (DATA.escalations && DATA.escalations.paths) || [];
  const SVG = document.getElementById('attack-graph');
  let selected = -1;
  let positions = {{}};

  function esc(s){{
    return String(s == null ? '' : s).replace(/[<>&"]/g,
      c => ({{'<':'&lt;','>':'&gt;','&':'&amp;','"':'&quot;'}}[c]));
  }}
  function sq(v){{ return "'" + String(v == null ? '' : v).replace(/'/g,"'\\\\''") + "'"; }}
  function trueFlag(v){{ return v === true || v === 1 || v === '1' || v === 'true' || v === 'True'; }}
  function nodeClass(node){{
    const props = node.properties || {{}};
    if (trueFlag(props.controlled) || trueFlag(props.owned)) return 'n-owned';
    if (trueFlag(props.high_value) || trueFlag(props.operator_target)) return 'n-target';
    return 'n-dim';
  }}
  function pathEndpoint(step, side){{
    return step[side + '_id'] || step[side];
  }}
  function layout(){{
    positions = {{}};
    const width=1200, height=560, byId={{}}, adjacency={{}}, depth={{}};
    GRAPH.nodes.forEach(n => {{ byId[n.id]=n; }});
    GRAPH.edges.forEach(e => {{ (adjacency[e.source]=adjacency[e.source]||[]).push(e.target); }});
    let starts = GRAPH.nodes.filter(n => nodeClass(n)==='n-owned').map(n => n.id);
    if (!starts.length && PATHS.length) starts = [...new Set(PATHS.map(p =>
      p.steps && p.steps.length ? pathEndpoint(p.steps[0], 'source') : null).filter(Boolean))];
    starts.forEach(id => {{ depth[id]=0; }});
    let frontier=starts.slice(), d=0;
    while(frontier.length && d<12){{
      d++; const next=[];
      frontier.forEach(id => (adjacency[id]||[]).forEach(target => {{
        if(depth[target]===undefined){{ depth[target]=d; next.push(target); }}
      }}));
      frontier=next;
    }}
    const reached=Object.values(depth);
    const maxDepth=Math.max(1, ...(reached.length ? reached : [1]));
    const columns={{}};
    GRAPH.nodes.forEach(n => {{
      const column=depth[n.id]===undefined ? maxDepth : depth[n.id];
      (columns[column]=columns[column]||[]).push(n.id);
    }});
    Object.keys(columns).sort((a,b)=>Number(a)-Number(b)).forEach(column => {{
      const ids=columns[column].sort((a,b)=>String(byId[a].label||a).localeCompare(String(byId[b].label||b)));
      ids.forEach((id,i) => {{ positions[id]={{
        x:60+(width-120)*(Number(column)/(maxDepth||1)),
        y:35+(height-70)*((i+1)/(ids.length+1))
      }}; }});
    }});
  }}
  function hotPath(){{
    const edges=new Set(), nodes=new Set();
    if(selected>=0 && PATHS[selected]) (PATHS[selected].steps||[]).forEach(step => {{
      const source=pathEndpoint(step,'source'), target=pathEndpoint(step,'target');
      if(source != null && target != null) edges.add(source+'>'+target);
      if(source != null) nodes.add(source); if(target != null) nodes.add(target);
    }});
    return {{edges,nodes}};
  }}
  function renderGraph(){{
    layout(); const hot=hotPath(); let markup='';
    GRAPH.edges.forEach(edge => {{
      const a=positions[edge.source], b=positions[edge.target]; if(!a||!b) return;
      const hotClass=hot.edges.has(edge.source+'>'+edge.target) ? ' hot' : '';
      markup += `<line class="edge${{hotClass}}" x1="${{a.x}}" y1="${{a.y}}" x2="${{b.x}}" y2="${{b.y}}"/>`;
    }});
    GRAPH.nodes.forEach(node => {{
      const point=positions[node.id]; if(!point) return;
      let cls=nodeClass(node); if(hot.nodes.has(node.id) && cls==='n-dim') cls='n-mid';
      markup += `<circle class="${{cls}}" cx="${{point.x}}" cy="${{point.y}}" r="9"><title>${{esc(node.label)}}</title></circle>`;
      markup += `<text x="${{point.x+12}}" y="${{point.y+4}}" font-size="10">${{esc(String(node.label||'').slice(0,32))}}</text>`;
    }});
    SVG.innerHTML=markup;
  }}
  function selectPath(index){{
    selected = selected===index ? -1 : index;
    document.querySelectorAll('.path-card').forEach((card,i) =>
      card.classList.toggle('selected', i===selected));
    renderGraph();
  }}
  document.querySelectorAll('[data-select-path]').forEach(button => {{
    button.addEventListener('click', () => selectPath(Number(button.dataset.selectPath)));
  }});
  renderGraph();
  </script>
</body>
</html>'''
