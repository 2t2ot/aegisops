"""Mechanical held-out selection per PREREGISTRATION.md. Encounter order,
fixed queries, filters from search metadata only. No hand-picking."""
import json, subprocess, sys

QUERIES = [
    "express jwt authentication api stars:30..2000",
    "express mongoose rest api authentication stars:30..2000",
    "nodejs express passport authentication stars:30..2000",
    "express crud authentication mongodb stars:30..2000",
    # Deviation logged in RESULTS.md: first 4 queries yielded only 3
    # repos passing all filters (staleness). Same filters, more queries.
    "express api authentication stars:30..2000",
    "express rest api jwt stars:30..2000",
    "mern authentication express stars:30..2000",
    "express backend authentication stars:30..2000",
    "node express api crud stars:30..2000",
    "express typescript api authentication stars:30..2000",
    "expressjs api stars:30..2000",
    "express server api stars:30..2000",
    "express mongodb api stars:30..2000",
    "express mysql api authentication stars:30..2000",
    "express postgresql api stars:30..2000",
    "express e-commerce api stars:30..2000",
    "express blog api stars:30..2000",
    "express chat api stars:30..2000",
]
PRIOR = {
    "aichbauer/express-rest-api-boilerplate",
    "trulymittal/API-Authentication-NodeJs",
    "adnanrahic/securing-restful-apis-with-jwt",
    "dipakkr/node-auth",
    "MarkKhramko/nodejs-express-jwt",
    "davellanedam/node-express-mongodb-jwt-rest-api-skeleton",
    "CROSP/blog-api-nodejs-example",
    "fazt/mern-crud-auth",
    "TonyMckes/conduit-realworld-example-app",
    "fsojitra/Registration-Login-and-CRUD-Action-using-MERN-stack",
}
BAD_DESC = ("graphql", "nestjs", "fastify", "vulnerable", "juice",
            "webgoat", "middleware", "library")

def main(target=30):
    seen, selected, log = set(), [], []
    for q in QUERIES:
        out = subprocess.run(
            ["gh", "search", "repos", q, "--limit", "100", "--json",
             "fullName,stargazersCount,language,isFork,isArchived,"
             "pushedAt,size,description"],
            capture_output=True, text=True, timeout=120)
        if out.returncode != 0:
            log.append({"query": q, "error": out.stderr[:200]}); continue
        for r in json.loads(out.stdout):
            name = r["fullName"]
            if name in seen:
                continue
            seen.add(name)
            desc = (r.get("description") or "").lower()
            reasons = []
            if name in PRIOR: reasons.append("prior-round-repo")
            if r["isFork"]: reasons.append("fork")
            if r["isArchived"]: reasons.append("archived")
            if r.get("language") not in ("JavaScript", "TypeScript"):
                reasons.append("language=%s" % r.get("language"))
            if (r.get("pushedAt") or "") < "2025-06-12":
                reasons.append("stale pushedAt=%s" % r.get("pushedAt"))
            if not (30 <= r["stargazersCount"] <= 2000):
                reasons.append("stars=%d" % r["stargazersCount"])
            if (r.get("size") or 0) > 8192:
                reasons.append("sizeKB=%d" % r["size"])
            if any(b in desc for b in BAD_DESC):
                reasons.append("desc-excluded")
            if "express" not in desc and "node" not in desc:
                reasons.append("desc-no-express/node")
            log.append({"repo": name, "query": q,
                        "stars": r["stargazersCount"], "sizeKB": r.get("size"),
                        "pushedAt": r.get("pushedAt"),
                        "rejected": reasons})
            if not reasons and len(selected) < target:
                selected.append(name)
        if len(selected) >= target:
            break
    json.dump({"selected": selected, "log": log},
              open("benchmarks/held-out/raw/selection.json", "w"), indent=1)
    print(len(selected)); print("\n".join(selected))

if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 30)
