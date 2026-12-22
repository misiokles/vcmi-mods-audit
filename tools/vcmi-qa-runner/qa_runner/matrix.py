"""Audit matrix selection; never guesses a private/local version."""
def choose(audit, selectors=None, all_official=False):
    if all_official:
        if selectors is not None:raise ValueError("Choose --matrix or --all-official")
        selectors=[{"mod":r["mod_id"],"category":"official","repository":r["repository"]} for r in audit.rows if r["category"]=="official"]
    if not isinstance(selectors,list) or not selectors or len(selectors)>1000:raise ValueError("Expected 1–1000 selectors")
    result=[];seen=set();errors=[]
    for s in selectors:
        if not isinstance(s,dict) or not set(s)<={"mod","category","repository"} or not isinstance(s.get("mod"),str) or not s["mod"]:
            raise ValueError("Malformed matrix selector")
        if s.get("category") not in (None,"official","additional"):raise ValueError("Invalid category")
        if s.get("repository") is not None and not isinstance(s["repository"],str):raise ValueError("Invalid repository")
        try:r=audit.select(s["mod"],s.get("category"),s.get("repository"))
        except ValueError as e:errors.append({"selector":s,"error":str(e)});continue
        key=(r["category"],r["mod_id"].casefold(),r["repository"].casefold())
        if key in seen:raise ValueError(f"Duplicate selection: {s}")
        seen.add(key);result.append(r)
    return result,errors
