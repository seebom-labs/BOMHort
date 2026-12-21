import argparse
import json
import urllib.parse
import urllib.request
from collections import Counter, defaultdict

KERNEL_SUFFIX = "_[k]"


def load_stacks(path):
    stacks = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("stack_trace"):
                frames = [x for x in row["stack_trace"].split(";") if x]
                stacks.append((frames, int(row.get("count") or 0)))
    return stacks


def go_modules(syft, binary):
    modules, main = {}, ""
    for a in syft.get("artifacts") or []:
        if a.get("type") != "go-module":
            continue
        if not any(loc.get("path") == binary for loc in a.get("locations") or []):
            continue
        modules[a["name"]] = a.get("version", "")
        main = main or (a.get("metadata") or {}).get("mainModule", "")
    return modules, main


def function_name(frame):
    name = frame.split("[", 1)[0]
    return name.replace("(*", "").replace(")", "")


def package_path(frame):
    name = function_name(frame)
    slash = name.rfind("/")
    dot = name.find(".", slash + 1)
    return name[:dot] if dot > 0 else name


def module_of(package, modules, main):
    if package == "main":
        return main
    if package.startswith("vendor/") or "." not in package.split("/", 1)[0]:
        return "stdlib"
    best = ""
    for m in modules:
        if (package == m or package.startswith(m + "/")) and len(m) > len(best):
            best = m
    return best


def profile(stacks, modules, main):
    by_module, by_package, by_function = Counter(), Counter(), Counter()
    top = defaultdict(Counter)
    for frames, count in stacks:
        user = [f for f in frames if not f.endswith(KERNEL_SUFFIX)]
        packages = {package_path(f) for f in user}
        functions = {function_name(f) for f in user}
        mods = set()
        for f in user:
            m = module_of(package_path(f), modules, main)
            if m:
                mods.add(m)
                top[m][function_name(f)] += count
        for m in mods:
            by_module[m] += count
        for p in packages:
            by_package[p] += count
        for fn in functions:
            by_function[fn] += count
    return by_module, by_package, by_function, top


def symbol_hits(path, symbols, by_function):
    hits = Counter()
    for sym in symbols:
        target = path + "." + sym
        for fn, count in by_function.items():
            if fn == target or fn.startswith(target + ".func") or fn.startswith(target + ".gowrap"):
                hits[fn] += count
    return hits


def govulndb_lookup(base):
    cache = {}

    def lookup(vuln_id):
        if not base or not vuln_id.startswith("GO-"):
            return None
        if vuln_id not in cache:
            try:
                with urllib.request.urlopen("%s/ID/%s.json" % (base.rstrip("/"), vuln_id), timeout=20) as r:
                    cache[vuln_id] = json.load(r)
            except (OSError, ValueError):
                cache[vuln_id] = None
        return cache[vuln_id]

    return lookup


def module_of_purl(purl):
    if not purl.startswith("pkg:golang/"):
        return "", ""
    rest = purl[len("pkg:golang/"):]
    name, _, version = rest.partition("@")
    return urllib.parse.unquote(name.split("?", 1)[0]), urllib.parse.unquote(version.split("?", 1)[0])


def same_version(a, b):
    def norm(v):
        v = v or ""
        return v[2:] if v.startswith("go") else v[1:] if v.startswith("v") else v
    return not a or not b or norm(a) == norm(b)


def assess(findings, modules, profile_data, lookup):
    by_module, by_package, by_function, top = profile_data
    rows, seen = [], set()
    for f in sorted(findings, key=lambda x: (not str(x.get("vuln_id", "")).startswith("GO-"), str(x.get("vuln_id", "")))):
        module, version = module_of_purl(f.get("purl", ""))
        if module not in modules or not same_version(version, modules[module]):
            continue
        key = (module, f.get("cve_id") or f.get("vuln_id"))
        if key in seen:
            continue
        seen.add(key)
        record = lookup(f.get("vuln_id", "")) or {}
        imports = []
        for affected in record.get("affected") or []:
            if (affected.get("package") or {}).get("name") == module:
                imports += (affected.get("ecosystem_specific") or {}).get("imports") or []
        level, evidence = "not-seen", "linked into the binary, not seen on CPU"
        if by_module[module]:
            level, evidence = "module", "module on CPU in %d samples (`%s`)" % (by_module[module], top[module].most_common(1)[0][0])
        if imports:
            pkg_samples = {i["path"]: by_package[i["path"]] for i in imports}
            hot = {p: c for p, c in pkg_samples.items() if c}
            hits = Counter()
            for i in imports:
                hits.update(symbol_hits(i["path"], i.get("symbols") or [], by_function))
            if hits:
                fn, c = hits.most_common(1)[0]
                level, evidence = "function", "listed affected function `%s` on CPU in %d samples" % (fn, c)
            elif hot:
                p, c = max(hot.items(), key=lambda x: x[1])
                level, evidence = "package", "affected package `%s` on CPU in %d samples, vulnerable functions not seen" % (p, c)
            elif by_module[module]:
                level, evidence = "module", "affected packages %s not seen on CPU; module on CPU elsewhere" % ", ".join("`%s`" % p for p in pkg_samples)
            else:
                level, evidence = "not-seen", "affected packages %s not seen on CPU" % ", ".join("`%s`" % p for p in pkg_samples)
        rows.append({"vulnerability": f.get("vuln_id"), "cve": f.get("cve_id"), "severity": f.get("severity"),
                     "package": module, "version": modules[module], "level": level, "evidence": evidence,
                     "summary": f.get("summary", "")})
    order = {"function": 0, "package": 1, "module": 2, "not-seen": 3}
    return sorted(rows, key=lambda r: (order[r["level"]], r["package"], str(r["vulnerability"])))


def markdown(rows, stacks, modules, by_module, binary):
    samples = sum(c for _, c in stacks)
    on_cpu = sum(1 for m in modules if by_module[m])
    lines = ["## Stack-trace evidence for `%s`" % binary, "",
             "%d samples in %d stacks. %d of %d Go modules in the binary were seen on CPU." % (samples, len(stacks), on_cpu, len(modules)), "",
             "| vulnerability | severity | package | version | evidence |", "|---|---|---|---|---|"]
    for r in rows:
        vid = r["vulnerability"] + (" (%s)" % r["cve"] if r["cve"] and r["cve"] != r["vulnerability"] else "")
        lines.append("| %s | %s | %s | %s | %s |" % (vid, r["severity"], r["package"], r["version"], r["evidence"]))
    lines += ["", "Affected packages and functions come from the Go vulnerability database. Its function lists include exported entry points that reach the flaw: a listed function on CPU means the affected path is in use, not that the flaw was triggered.",
              "Sampling sees on-CPU code during the capture window only: \"not seen\" is not evidence that code is unreachable."]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Grade the findings of a Go binary by the stack traces sampled while it ran")
    parser.add_argument("--stacks", required=True, help="stack_traces rows exported from Pixie (one JSON object per line)")
    parser.add_argument("--syft", required=True, help="Syft JSON of the image")
    parser.add_argument("--binary", required=True, help="path of the binary in the image, e.g. /bin/prometheus")
    parser.add_argument("--findings", required=True, help="findings of the image SBOM as a JSON array (BOMHort)")
    parser.add_argument("--govulndb", default="https://vuln.go.dev", help="Go vulnerability database for affected packages and functions; empty to skip")
    parser.add_argument("--out", help="write the graded findings as JSON")
    parser.add_argument("--summary", help="write the table as markdown")
    args = parser.parse_args()
    with open(args.syft, encoding="utf-8") as f:
        modules, main_module = go_modules(json.load(f), args.binary)
    with open(args.findings, encoding="utf-8") as f:
        findings = json.load(f)
    stacks = load_stacks(args.stacks)
    data = profile(stacks, modules, main_module)
    rows = assess(findings, modules, data, govulndb_lookup(args.govulndb))
    table = markdown(rows, stacks, modules, data[0], args.binary)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(rows, f, indent=1)
    if args.summary:
        with open(args.summary, "w", encoding="utf-8") as f:
            f.write(table)
    print(table)


if __name__ == "__main__":
    main()
