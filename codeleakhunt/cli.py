"""CodeLeakHunt — an organisation's secrets in public code on GitHub: code search for its domains and internal host
names together with credential keywords (passwords, API keys, connection strings, private keys), secret patterns
in the matched fragments (AWS / Google / Slack / GitHub / Stripe keys, JWTs, private keys, passwords in URLs), and
the organisation's own public repositories. Uses the GitHub API with your token (--token or GITHUB_TOKEN); every
secret is shown masked."""
from __future__ import annotations

import json
import os
import time
from urllib.parse import quote

from . import __version__
from . import _core as core
from . import _web as web

KEYWORDS = ["password", "passwd", "pwd", "secret", "api_key", "apikey", "access_key", "secret_key", "token", "auth", "credentials",
            "connectionstring", "jdbc", "mongodb+srv", "smtp", "ldap", "BEGIN RSA PRIVATE KEY", "BEGIN OPENSSH PRIVATE KEY",
            "aws_access_key_id", "client_secret", "filename:.env", "filename:.npmrc", "filename:.git-credentials", "filename:wp-config.php",
            "filename:id_rsa", "extension:pem", "extension:ovpn", "extension:sql", "filename:settings.py", "filename:application.properties"]
COLUMNS = [("repo", "REPOSITORY"), ("path", "FILE"), ("query", "QUERY"), ("secrets", "SECRETS"), ("url", "URL")]


class GitHub:
    def __init__(self, args):
        self.api = args.api_url.rstrip("/")
        self.token = args.token or os.environ.get("GITHUB_TOKEN", "") or os.environ.get("GH_TOKEN", "")
        self.args = args
        self.last = 0.0
        self.calls = 0

    def get(self, path, accept="application/vnd.github+json", search=False):
        if search:  # code search: 10 requests a minute
            wait = self.args.search_delay - (time.time() - self.last)
            if wait > 0:
                time.sleep(wait)
            self.last = time.time()
        h = {"Accept": accept, "X-GitHub-Api-Version": "2022-11-28"}
        if self.token:
            h["Authorization"] = "Bearer " + self.token
        for attempt in range(3):
            r = web.fetch(self.api + path, headers=h, timeout=self.args.timeout, follow=2, limit=16 << 20)
            self.calls += 1
            if r.status in (403, 429) and (r.header("retry-after") or r.header("x-ratelimit-remaining") == "0"):
                reset = r.header("retry-after") or str(max(1, int(r.header("x-ratelimit-reset") or time.time()) - int(time.time())))
                delay = min(int(reset) + 1, self.args.max_wait)
                core.info("GitHub rate limit, waiting %d s" % delay, self.args.quiet)
                time.sleep(delay)
                continue
            if r.status == 401:
                raise core.TargetError("GitHub rejected the token (401)")
            if r.status >= 400:
                core.debug("GitHub %s: HTTP %d %s" % (path, r.status, r.text[:200]))
                return None
            try:
                return json.loads(r.body)
            except ValueError:
                return None
        return None

    def search(self, q):
        out = []
        for page in range(1, self.args.pages + 1):
            d = self.get("/search/code?q=%s&per_page=100&page=%d" % (quote(q), page), accept="application/vnd.github.text-match+json", search=True)
            if not d:
                break
            items = d.get("items", [])
            out += items
            if len(items) < 100:
                break
        return out

    def org_repos(self, org):
        repos = []
        for page in range(1, 11):
            d = self.get("/orgs/%s/repos?type=public&per_page=100&page=%d" % (quote(org), page)) or \
                (self.get("/users/%s/repos?per_page=100&page=%d" % (quote(org), page)) if page == 1 else None)
            if not d:
                break
            repos += d
            if len(d) < 100:
                break
        return repos


def queries(domains: list, orgs: list, extra: list, keywords: list) -> list:
    out = []
    for d in domains:
        out.append(('"%s"' % d, d))
        out += [('"%s" %s' % (d, k), d) for k in keywords]
    for o in orgs:
        out += [("org:%s %s" % (o, k), o) for k in keywords]
    for e in extra:
        out.append((e, e))
    return list(dict.fromkeys(out))


def scan_item(item: dict, terms: list) -> dict:
    frags = [m.get("fragment", "") for m in item.get("text_matches", []) or []]
    text = "\n".join(frags)
    secrets = web.find_secrets(text)
    repo = (item.get("repository") or {}).get("full_name", "")
    return {"repo": repo, "path": item.get("path", ""), "url": item.get("html_url", ""), "host": repo,
            "fork": (item.get("repository") or {}).get("fork", False),
            "secrets": len(secrets), "secret_list": [{"type": w, "value": m, "context": c} for _, _, w, m, c in secrets],
            "mentions": sorted({t for t in terms if t.lower() in text.lower()}),
            "fragment": web.mask_text(text)[:400]}


async def run(args) -> int:
    web.setup(args)
    gh = GitHub(args)
    if not gh.token:
        raise core.TargetError("GitHub code search needs a token: --token or GITHUB_TOKEN (no scopes needed)")
    domains = [t.lower() for t in web.load_domains(args)]
    orgs = args.org or []
    if not domains and not orgs and not args.query:
        raise core.TargetError("give domains, --org NAME or --query")
    kws = core.read_lines(args.keywords) if args.keywords else KEYWORDS
    qs = queries(domains, orgs, args.query or [], kws)[:args.max_queries]
    core.info("%d GitHub code search(es); at %.0f s each this takes ~%d min" % (len(qs), args.search_delay, len(qs) * args.search_delay / 60), args.quiet)
    import asyncio

    def go():
        rows, seen, repos = [], set(), []
        for q, term in qs:
            try:
                items = gh.search(q)
            except core.TargetError:
                raise
            except (OSError, ValueError) as e:
                core.debug("%s: %s" % (q, e))
                continue
            for it in items:
                key = (it.get("repository", {}).get("full_name"), it.get("path"))
                if key in seen:
                    continue
                seen.add(key)
                r = scan_item(it, domains + orgs)
                r["query"] = q
                if r["secrets"] or args.all:
                    rows.append(r)
        for o in orgs:
            for rp in gh.org_repos(o):
                repos.append({"repo": rp.get("full_name", ""), "path": "", "query": "org repository", "secrets": "",
                              "url": rp.get("html_url", ""), "host": rp.get("full_name", ""), "fork": rp.get("fork", False),
                              "pushed": rp.get("pushed_at", ""), "archived": rp.get("archived", False)})
        return rows, repos
    rows, repos = await asyncio.to_thread(go)
    report = core.Report("codeleakhunt", __version__, targets=len(qs))
    report.results = rows + (repos if args.list_repos else [])
    by_repo = {}
    for r in rows:
        if r["secrets"]:
            by_repo.setdefault(r["repo"], []).append(r)
    for repo, hits in by_repo.items():
        types = sorted({s["type"] for h in hits for s in h["secret_list"]})
        own = any(repo.lower().startswith(o.lower() + "/") for o in orgs)
        crit = any(t for t in types if any(k in t.lower() for k in ("private key", "aws", "github", "slack", "stripe", "google", "password in url")))
        report.findings.append(core.Finding(
            repo, None, "code-leak", "Secrets mentioning the target in %s%s (%s)" % (repo, " (own repository)" if own else "", ", ".join(types)[:80]),
            "high" if crit else "medium",
            "Public code matched the search and contains %d possible secret(s) in %d file(s): %s. Values are masked; open the files "
            "to confirm whether they belong to the target and are still valid." % (
                sum(h["secrets"] for h in hits), len(hits), "; ".join("%s (%s)" % (h["path"], ", ".join(s["type"] for s in h["secret_list"][:3])) for h in hits[:6])),
            {"files": [{"path": h["path"], "url": h["url"], "secrets": h["secret_list"][:10], "query": h["query"]} for h in hits[:20]]},
            "Revoke and rotate every confirmed secret first, then remove it from the code and the git history; ask the repository "
            "owner (or GitHub) to take it down if it is not yours."))
    mentions = [r for r in rows if not r["secrets"]]
    if mentions:
        report.findings.append(core.Finding(
            ", ".join(domains + orgs), None, "code-mentions", "%d public file(s) mention the target with credential keywords" % len(mentions), "info",
            "No secret pattern matched, but these files contain the target and a credential keyword: %s." % ", ".join(
                "%s/%s" % (r["repo"], r["path"]) for r in mentions[:15]), {"files": [r["url"] for r in mentions[:100]]},
            "Review by hand: configuration samples often hold real host names and accounts."))
    if repos:
        report.findings.append(core.Finding(
            ", ".join(orgs), None, "code-org-repos", "%d public repositories of %s" % (len(repos), ", ".join(orgs)), "info",
            "Public repositories leak internal host names, endpoints and old credentials in their history; scan their full history "
            "with a secret scanner.", {"repos": [r["repo"] for r in repos]}, "Review which repositories need to be public."))
    core.info("%d GitHub API call(s)" % gh.calls, args.quiet)
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("codeleakhunt", "Secrets of an organisation in public GitHub code: code search for its domains and organisation with "
                         "credential keywords, secret patterns in the matches (masked), its public repositories.", __version__,
                         epilog="examples:\n  GITHUB_TOKEN=... codeleakhunt example.com corp.example.local -o leaks.json\n"
                                "  codeleakhunt --org example-corp --list-repos\n"
                                "  codeleakhunt example.com --query '\"vpn.example.com\" password'")
    web.add_web_args(p, resolver=False)
    g = p.add_argument_group("GitHub")
    g.add_argument("--token", help="GitHub token (default: GITHUB_TOKEN / GH_TOKEN); a token without scopes is enough")
    g.add_argument("--org", action="append", metavar="NAME", help="GitHub organisation / user of the target (repeatable)")
    g.add_argument("--query", action="append", metavar="Q", help="extra code search query (repeatable)")
    g.add_argument("--keywords", metavar="FILE", help="credential keywords combined with each domain (default: %d built in)" % len(KEYWORDS))
    g.add_argument("--max-queries", type=int, default=200, help="code searches at most (default 200)")
    g.add_argument("--pages", type=int, default=1, help="result pages (100 each) per search (default 1)")
    g.add_argument("--search-delay", type=float, default=6.5, help="seconds between code searches (GitHub allows 10 a minute; default 6.5)")
    g.add_argument("--max-wait", type=int, default=120, help="longest rate-limit wait (default 120 s)")
    g.add_argument("--api-url", default="https://api.github.com", help="API base, e.g. a GitHub Enterprise server's /api/v3")
    g.add_argument("--all", action="store_true", help="list matches without a secret pattern too")
    g.add_argument("--list-repos", action="store_true", help="list the organisation's public repositories in the results")
    p.set_defaults(timeout=20.0, no_targets_ok=lambda a: bool(a.org or a.query))
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
