"""Offline, read-only HTML rendering. All report values are untrusted text."""
from html import escape
from collections import Counter
import json

def e(v):
    if v is None:return "—"
    if isinstance(v,(dict,list)):v=json.dumps(v,ensure_ascii=False,sort_keys=True)
    return escape(str(v),quote=True)

def tbl(head,rows):
    return '<div class="table-wrap"><table><thead><tr>'+''.join('<th>'+e(x)+'</th>' for x in head)+'</tr></thead><tbody>'+''.join('<tr>'+''.join('<td>'+e(x)+'</td>' for x in row)+'</tr>' for row in rows)+'</tbody></table></div>'

def pill(v):
    color={"FAIL":"bad","ERROR":"bad","REVIEW":"warn","PASS":"ok","STATIC_ONLY":"neutral","NOT_RUN":"neutral","TIMEOUT":"bad"}.get(v,"neutral")
    return '<span class="pill '+color+'">'+e(v)+'</span>'

def static_detail(r):
    i=r.get("identity",{})
    name=i.get("mod_id") or i.get("name") or "Local mod"
    findings=r.get("findings",[])
    counts=r.get("finding_counts",{})
    rows=[(f.get("severity"),f.get("code"),f.get("path"),f.get("pointer"),f.get("message")) for f in findings]
    checks=[(k,v.get("PASS",0),v.get("FAIL",0),v.get("REVIEW",0),v.get("NOTICE",0),v.get("NOT_RUN",0)) for k,v in sorted(r.get("checks",{}).items())]
    identity=[(k,i.get(k)) for k in ("category","repository","requested_ref","commit","target_engine","engine_sha","engine_sha_verified","runner_version","rulebook","source","text_and_inventory_sha256") if k in i]
    regression=r.get("regression")
    return ('<details class="mod"><summary><span>'+e(name)+'</span>'+pill(r.get("status"))+
            '<small>'+e(r.get("files"))+' files · '+e(counts.get("error",0))+' errors · '+e(counts.get("warning",0))+' warnings · cache '+e(r.get("cache",{}).get("status"))+'</small></summary>'+
            '<div class="body">'+tbl(("Identity","Value"),identity)+
            '<h3>Findings</h3>'+(tbl(("Severity","Rule","Path","Pointer","Message"),rows) if rows else '<p>No findings in executed static checks.</p>')+
            '<h3>Checks</h3>'+tbl(("Rule","PASS","FAIL","REVIEW","NOTICE","NOT_RUN"),checks)+
            ('<h3>Regression comparison</h3><pre>'+e(regression)+'</pre>' if regression else '')+
            '<p class="note">'+e(r.get("evidence_level"))+'</p></div></details>')

def render(reports):
    if not isinstance(reports,list) or not reports:raise ValueError("Provide at least one report")
    blocks=[];pins=set()
    for idx,r in enumerate(reports,1):
        if not isinstance(r,dict) or not isinstance(r.get("status"),str):raise ValueError("Invalid report object")
        if "results" in r and "identity" in r:
            i=r["identity"];pin=i.get("engine_sha")
            if pin:pins.add(pin)
            rows=[(x["scenario"]["id"],x["scenario"]["mode"],x["scenario"]["seed"],x.get("status"),x.get("exit_code"),x.get("elapsed_ms"),x.get("summary",{}).get("actions"),x.get("summary",{}).get("results"),x.get("summary",{}).get("applied")) for x in r["results"]]
            blocks.append('<section><h2>Runtime smoke '+pill(r["status"])+'</h2><p>Engine: <code>'+e(pin)+'</code></p>'+tbl(("Scenario","Mode","Seed","Outcome","Exit code","ms","Actions","Result","Applied"),rows)+
                          '<p class="note">'+e(r.get("evidence_level"))+' · '+e(i.get("mod_scope"))+'</p></section>')
        else:
            group=r.get("reports",[r])
            if not isinstance(group,list) or any(not isinstance(x,dict) or "findings" not in x for x in group):raise ValueError("Unsupported static report")
            for x in group:
                pin=x.get("identity",{}).get("engine_sha")
                if pin:pins.add(pin)
            c=Counter(x.get("status") for x in group);f=Counter()
            for x in group:f.update(x.get("finding_counts",{}))
            rows=[(x.get("identity",{}).get("mod_id") or x.get("identity",{}).get("name"),x.get("status"),x.get("files"),x.get("finding_counts",{}).get("error",0),x.get("finding_counts",{}).get("warning",0),x.get("cache",{}).get("status")) for x in group]
            stats=[("Mods",len(group)),("Errors",f["error"]),("Warnings",f["warning"]),("Cache hits",sum(x.get("cache",{}).get("status")=="HIT" for x in group))]
            cards=''.join('<div class="stat"><strong>'+e(n)+'</strong><span>'+e(k)+'</span></div>' for k,n in stats)
            group_pins=sorted({x.get("identity",{}).get("engine_sha") or "unverified/unspecified" for x in group})
            errors=r.get("errors",[]);skipped=r.get("skipped",[])
            blocks.append('<section><h2>Static QA '+pill(r["status"])+'</h2><p>Engine pin(s): <code>'+e(", ".join(group_pins))+'</code></p><div class="stats">'+cards+'</div><p>'+e(dict(c))+'</p>'+tbl(("Mod","Status","Files","Errors","Warnings","Cache"),rows)+
                          ('<h3>Input/tool errors</h3><pre>'+e(errors)+'</pre>' if errors else '')+('<h3>Skipped</h3><pre>'+e(skipped)+'</pre>' if skipped else '')+
                          '<h3>Mod details</h3>'+''.join(static_detail(x) for x in sorted(group,key=lambda x:({"FAIL":0,"REVIEW":1,"STATIC_ONLY":2}.get(x.get("status"),3),str(x.get("identity",{}).get("mod_id")))))+
                          '<p class="note">STATIC_ONLY means no errors or warnings in executed static checks, not a game test. NOT_RUN is not PASS.</p></section>')
    mixed='<div class="warnbox">Different engine pins detected. Static and runtime evidence must not be combined into an overall PASS.</div>' if len(pins)>1 else ''
    return '''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>VCMI QA report</title><style>
:root{color-scheme:light dark;--bg:#f4f6f9;--panel:#fff;--line:#dce1e8;--fg:#1e293b;--muted:#52647a}
@media(prefers-color-scheme:dark){:root{--bg:#141922;--panel:#1e2938;--line:#40506a;--fg:#e4eaf3;--muted:#a9b8cb}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}main{max-width:1450px;margin:auto;padding:24px}header{margin-bottom:18px}h1{font-size:30px;margin:0}h2{font-size:21px;margin:0 0 12px;display:flex;align-items:center;gap:12px}h3{font-size:17px;margin:20px 0 8px}p{margin:8px 0;color:var(--muted)}section{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:20px;margin:18px 0}.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px;margin:16px 0}.stat{border:1px solid var(--line);border-radius:8px;padding:14px;display:flex;flex-direction:column}.stat strong{font-size:28px}.stat span,small{color:var(--muted)}.table-wrap{overflow:auto}table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;vertical-align:top;padding:9px 10px;border-bottom:1px solid var(--line);overflow-wrap:anywhere;max-width:400px}th{font-weight:650}summary{cursor:pointer;display:flex;gap:12px;align-items:center;padding:12px;flex-wrap:wrap}summary small{margin-left:auto}.mod{margin:6px 0;border:1px solid var(--line);border-radius:7px}.body{padding:0 12px 12px}.pill{display:inline-block;font-size:12px;font-weight:650;border-radius:20px;padding:3px 9px;white-space:nowrap}.bad{background:#fee2e2;color:#991b1b}.warn{background:#fef3c7;color:#854d0e}.ok{background:#dcfce7;color:#166534}.neutral{background:#e2e8f0;color:#334155}.warnbox{background:#fef3c7;color:#854d0e;padding:12px;border-radius:8px}code,pre{font:12px/1.5 ui-monospace,monospace;overflow-wrap:anywhere}pre{white-space:pre-wrap}.note{font-size:13px}
@media(max-width:600px){main{padding:10px}section{padding:12px}summary small{margin-left:0}}
</style></head><body><main><header><h1>VCMI QA report</h1><p>Offline evidence · static checks and runtime smoke are separate.</p></header>'''+mixed+''.join(blocks)+'</main></body></html>\n'
