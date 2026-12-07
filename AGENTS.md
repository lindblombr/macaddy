# Agent instructions — Macaddy (mac-gateway)

These rules apply to ANY agent (Hermes, Claude Code, Codex, etc.) operating in
this repository. They conform to the lab4t governance standard defined in
`SPEC.md` Part II (§7) — the governing document lives in the `lab4t-web`
repo (`~/work/lab4t-web/SPEC.md`).

## The standard (GOV-1..GOV-23 — spec, docs, distribution, deploy, GitHub flow)

1. **Specification first.** This project's specification is `SPEC.md`
   (format: lab4t SPEC standard v1 — RFC 2119 levels, stable IDs, milestone table, decision log; it has been maintained across milestones M0–M8 and IS the reference implementation of the standard). All implementation derives from it. If code contradicts the
   spec, fix the code or amend the spec in the same change set.
2. **Keep the SPEC current.** Any material specification change (behavior,
   architecture, requirements) updates SPEC.md in the SAME change set.
   Non-material changes: say so in the commit message.
3. **Product page stays current.** After a new feature that materially changes
   the product in a noteworthy way, update the product page
   (`web/index.html`) in the same change set. Ground every claim in what
   actually shipped — never advertise features that do not exist.
4. **Releases page stays current.** `site/releases/index.html` (beside the
   product page) lists changes by **Feature / Enhancement / Bug Fix /
   Security Fix**, newest first, grounded in real commits — no invented
   version numbers or dates.
5. **Source repo link.** The product page carries a visible link to
   `https://github.com/lindblombr/macaddy`.
6. **Build from source — no binaries.** The product page includes
   build-from-source / getting-started instructions with prerequisites
   (macOS 15+, Xcode, Go (for `make runtime`), xcodegen). No download buttons for prebuilt binaries.
7. **Deploy completes change sets (ALWAYS ask first).** A change set with
   product-facing changes is not complete until the lab4t-web image carries
   them:

```
cd ~/work/lab4t-web
make sync                          # stages all sources (verify counts + no placeholders)
make image TAG=vN                  # next tag; check `helm get values` for current
./scripts/load-image.sh dev lab4t-web:vN
# helm upgrade lives IN the control-plane VM (host may not reach the API server):
container exec kiac-dev-control-plane sh -c 'export KUBECONFIG=/etc/kubernetes/admin.conf; helm upgrade lab4t-web /tmp/lab4t-web.tgz --namespace default --set-string image=lab4t-web:vN'
```

   **NEVER deploy without showing the user the exact commands and getting
   explicit confirmation — every time.** Live systems (Apple Containers,
   Kubernetes) are read-only-inspectable without asking; any state change
   needs prior approval. The chart's `image` is a plain string:
   `--set-string image=lab4t-web:vN` (the table form produces an invalid map).

8. **Homebrew formula (primary distribution).** This project publishes a
   formula at `lindblombr/homebrew` (`~/work/homebrew`, formula `macaddy.rb`).
   Formulas are head-based (build from `main`), so ordinary changes need no
   formula edit. **After pushing to origin**, update the formula here if and
   only if the project's BUILD SHAPE changed (new dependencies, renamed build
   targets, moved bundle output, changed install layout): edit, `brew style` +
   `brew install --HEAD lindblombr/macaddy` to verify, commit, push the tap.

9. **Push to origin — the FINAL step (GOV-17).** With the GitHub flow
   (rule 10) in place, the merged PR IS the push-to-origin event. Direct
   pushes to `main` remain the bootstrap path until the PAT is wired, and
   user-approved exceptions: before pushing directly, verify remote
   reachable, local fast-forward of remote (surface divergence explicitly),
   nothing sensitive in the pushed history. Where the user requires
   per-push confirmation, ask per repo. Then, if the build shape changed,
   do the Homebrew step above (it lives after the push by design).

10. **GitHub-native development flow (GOV-18..23).** Changes flow through
    GitHub, not direct pushes (direct pushes to `main` are bootstrap-only,
    pending the PAT, or user-approved exceptions):

    a. **Issue first.** Every change set starts as a GitHub issue on
       `https://github.com/lindblombr/macaddy`: problem, approach, acceptance criteria. The SPEC change
       (if material) is part of the same change set.
    b. **Branch + implement.** Work on a branch tied to the issue
       (`issue-<n>-<slug>`).
    c. **Pull request.** Submit a PR referencing the issue (`Closes #<n>`);
       PR body: summary, spec requirement IDs, test/verification evidence,
       deploy notes if product-facing.
    d. **Human review + merge.** The human reviews and merges (or explicitly
       approves a merge). Agents never merge their own PRs without explicit
       approval — "ready for review" is the stopping point.
    e. **Downstream after merge.** Product page + releases (if product-facing)
       → Homebrew formula (if build shape changed) → site deploy (with
       confirmation per rule 7). The merged PR is the push-to-origin event.

    **New projects:** the repo is created only after prompting the human for
    the name and getting explicit confirmation (`gh repo create
    lindblombr/<name>`). **Auth:** a PAT held by the human (`gh auth login`
    or `GH_TOKEN`); the token is never committed, echoed, or written to any
    file. Without auth: prepare the branch + PR content locally and report —
    never fake the flow.

## Conventions

- Product pages share the lab4t design system (see the `lab4t-web-site` skill).
- Secrets never committed or echoed; session/agent artifacts never committed.
- Commit messages: state what changed and why; reference tests run.
