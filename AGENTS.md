# Agent instructions for this repository

These rules apply to ANY agent (Hermes, Claude Code, Codex, etc.) operating in
this repository. Follow them as part of every change set — they are how the lab
keeps its public information honest.

## 1. SPEC.md stays current

Any material specification change updates `SPEC.md` in the SAME change set:
new/changed requirements, architectural decisions, milestone status. If the
change is not material to the spec, say so in the commit message and move on.

## 2. Product page stays current

After a new feature that materially changes the product in a noteworthy way,
update the product page (`site/index.html`, or `web/index.html` in this repo)
in the same change set. Ground every claim in what actually shipped — never
advertise features that do not exist.

## 3. Releases page stays current

`site/releases/index.html` (beside the product page) lists changes broken down
by category: **Feature**, **Enhancement**, **Bug Fix**, **Security Fix**.
Add an entry for every release-worthy change set. Newest first. Ground entries
in real commits — do not invent version numbers or dates.

## 4. Deploy the site (ALWAYS ask first)

The site is served from the `lab4t-web` image pipeline at `~/work/lab4t-web`:

```
cd ~/work/lab4t-web
make sync                          # stages all sources
make image TAG=vN                  # next tag; check `helm get values` for current
./scripts/load-image.sh dev lab4t-web:vN
# helm upgrade lives IN the control-plane VM (host may not reach the API server):
container exec kiac-dev-control-plane sh -c 'export KUBECONFIG=/etc/kubernetes/admin.conf; helm upgrade lab4t-web /tmp/lab4t-web.tgz --namespace default --set-string image=lab4t-web:vN'
```

**NEVER deploy without showing the user the exact commands and getting explicit
confirmation.** This includes the cluster/container-system touches implied above.
The hard rule for live systems (Apple Containers, Kubernetes) applies with full
force: read-only inspection is fine; anything that changes state needs approval.

## Conventions

- Product pages share the lab4t design system (see the `lab4t-web-site` skill).
- Never commit session transcripts/agent artifacts (they can embed secrets).
- Commit messages: state what changed and why; reference tests run.
