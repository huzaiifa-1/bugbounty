#!/usr/bin/env python3
"""Find parameters a page accepts but does not advertise. GET only, one harmless marker value per name.
Usage: pages.txt on stdin | hidden.py targets/x/scope.txt OUT.tsv [names.txt]
OUT.tsv has the params.py layout, so inject.py can test what is found. Pages that change by themselves or block us are listed, not called clean."""
import collections, concurrent.futures as cf, os, random, re, string, sys
from urllib.parse import urlencode, urlsplit
import bb, params
from inject import RISKY, Point

COMMON = """id uid user user_id userid username name email page p q s search query keyword term text title msg message error err info status state code type cat category filter sort order orderby sortby dir direction limit offset per_page size count start end from to date year month lang language locale l country region currency format output view mode layout theme template tpl skin style file filename path folder doc document download attachment image img src source url uri link href redirect redirect_uri redirect_url return returnurl return_url returnto next goto target dest destination continue back ref referer referrer callback jsonp cb debug test dev trace verbose env config preview draft version v rev action act do cmd op method func function module controller component plugin tab section step item product product_id sku order_id invoice customer account group role admin token key api_key apikey hash sig signature session sid data json xml body content comment note description subject value val param params args option options fields field select include expand embed exclude columns table where report export print pdf domain host port ip site feed channel tag tags label color width height parent child level depth index num number total price amount plan coupon promo campaign zip city street phone lat lon""".split()
BAD = re.compile(r"delete|remove|logout|unsubscribe|cancel|reset|submit|save|update|create|send|pay|confirm", re.I)
STEP = 30


def mark():
    return "zq" + "".join(random.choices(string.ascii_lowercase, k=8))


def words(r, vals):
    s = r[2]
    for v in vals:
        s = s.replace(v, " ")
    s = re.sub(r"[A-Za-z0-9+/_=-]{20,}|\d{5,}|\d\d:\d\d(:\d\d)?", " N ", s)
    return r[0], (r[1].get("Location") or "").split("?")[0], collections.Counter(re.findall(r"[^\s<>\"'=&;?]+", s))


def page(t, url, names):
    """Return (state, {name: how})."""
    sent = lambda ns: (lambda kv: (t.get(url + "?" + urlencode(kv), limit=600_000), kv))({n: mark() for n in ns})
    dud = lambda k: ["zz" + mark()[2:] for _ in range(k)]
    base = [sent(dud(STEP)) for _ in range(3)]
    if any(r is None for r, _ in base):
        return "error", {}
    if any(r[0] in (247, 403, 406, 429, 464, 472, 473, 503) for r, _ in base):
        return "blocked", {}
    if base[0][0][0] >= 400:
        return "no page", {}
    echo = any(v in r[2] for r, kv in base for v in kv.values())  # the page repeats its whole address
    keys = lambda kv: [f"{k}={v}" for k, v in kv.items() if echo] + list(kv.values())  # names alone are ordinary words: keep them
    sig = [words(r, keys(kv)) for r, kv in base]
    noise = max(Point.gap(a, b) for a in sig for b in sig)
    if noise > 40:
        return "unstable", {}
    def hit(ns):
        r, kv = sent(ns)
        if r is None:
            raise ConnectionError
        if r[0] in (247, 403, 406, 429, 464, 472, 473, 503):
            raise PermissionError(f"status {r[0]}")
        back = [] if echo else [n for n, v in kv.items() if v in r[2] or v in str(r[1])]
        return back, Point.gap(sig[0], words(r, keys(kv))) > noise + 1
    def search(ns):
        back, odd = hit(ns)
        out = {n: "comes back in the answer" for n in back}
        rest = [n for n in ns if n not in out]
        if not odd or not rest:
            return out
        if len(ns) == 1:
            return {ns[0]: "changes the answer"}
        if back and not hit(rest)[1]:
            return out
        if len(rest) == 1:
            return {**out, **({rest[0]: "changes the answer"} if hit(rest)[1] else {})}
        m = len(rest) // 2
        return {**out, **search(rest[:m]), **search(rest[m:])}
    found = {}
    try:
        for i in range(0, len(names), STEP):
            found.update(search(names[i:i + STEP]))
            if len(found) > 25:
                return "unstable", {}
        for n in list(found):  # must repeat alone, and an unknown name must not do the same
            if not all(any(hit([n])) and not hit(dud(1))[1] for _ in range(4)):  # four times: a page that fails at random passes one check easily
                del found[n]
    except PermissionError:
        return "blocked", found
    except ConnectionError:
        return "error", found
    return "ok", found


def main():
    t, out = bb.Target(sys.argv[1]), sys.argv[2]
    extra = [l.strip() for l in open(sys.argv[3])] if len(sys.argv) > 3 else []
    names = [n for n in dict.fromkeys(COMMON + extra) if re.fullmatch(r"[\w.-]{1,30}", n) and not BAD.search(n)]
    pages = [u.split("?")[0].split("#")[0] for u in bb.lines()]
    pages = [u for u in dict.fromkeys(pages) if t.ok(u) and not RISKY.search(urlsplit(u).path)]
    done_f = os.environ.get("RESUME_FILE")
    old = set(open(done_f).read().split()) if done_f and os.path.exists(done_f) else set()
    pages = [u for u in pages if u not in old]
    print(len(pages), "pages,", len(names), "names")
    n, by = collections.Counter(), collections.defaultdict(list)
    for u in pages:
        by[bb.group(urlsplit(u).hostname)].append(u)
    def server(us):
        bad = 0
        for u in us:
            if bad >= 3:  # leave a server alone once it keeps refusing
                yield u, "skipped", {}
                continue
            st, f = page(t, u, names)
            bad = bad + 1 if st in ("blocked", "error") else 0
            yield u, st, f
    with open(out, "a" if old else "w") as w, cf.ThreadPoolExecutor(8) as ex:
        old or w.write("rank\tclass\tmethod\tparam\tendpoint\ttests\texample\n")
        def go(us):
            for u, st, f in server(us):
                n[st] += 1
                print(f"{st:9}{u} {' '.join(f)}", flush=True)
                for k, how in f.items():
                    c = params.classify(k, "")
                    w.write(f"{min(c[0], 2)}\t{c[1]}\tGET\t{k}\t{u}\t{how}\t{u}?{k}=1\n")
                w.flush()
                if done_f and st in ("ok", "blocked", "no page"):
                    open(done_f, "a").write(u + "\n")
        for j in [ex.submit(go, us) for us in by.values()]:
            j.result()
    print("total:", dict(n))


if __name__ == "__main__":
    main()
