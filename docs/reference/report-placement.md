# Report placement

This page is for the renderer and anyone changing it. It is the normative
placement specification for `THIRD_PARTY_LICENSES.md` — for any
[package entry](../glossary.md#package-entry), exactly where its row lands
and why, given the scope and verdict
[dependency-classification.md](./dependency-classification.md) already
decided. `src/render/markdown.ts` and the placement tests follow it; a
behavior change to it updates this page in the same commit. Each path in the
Path index below is verified one-to-one by `test/reportPlacement.test.ts`,
alongside its classification counterpart in
[dependency-classification.md](./dependency-classification.md); the page,
the suite, and the implementation change together.

These are the placement rules for the markdown report
(`THIRD_PARTY_LICENSES.md`) only. Classification — a package's scope and its
policy verdict — is decided upstream, in
[dependency-classification.md](./dependency-classification.md); a future
output format (a JSON export, say) would define its own placement page
against that same classification tree, not this one.
`THIRD_PARTY_NOTICES.md` already has one:
[notices-placement.md](./notices-placement.md).

Placement is one question, asked after classification already answered scope
and verdict: given a package's scope and verdict, which section does it land
in? This page answers that, then closes with the invariants that must hold
regardless.

## Section placement

`renderMarkdown` places every package into two different kinds of section, in
this fixed order: package counts, Policy verdicts (policy run only),
Copyleft and special notices (policy run only, and only when it has an entry),
Target compatibility (policy run only, and only when the target lane held an
occurrence for internal use), Imprecise licenses, Assessment conflicts, Containers, Production
dependencies, Development-only dependencies. See
[output-format.md](./output-format.md) for what each column means; this
page states only where a package lands.

### Narrative sections (verdict- or finding-driven, deduped)

- **Policy verdicts** — two parts, each with a table of one row per (purl,
  rule, reason):
  - **Blocking** — every `fail` verdict and nothing else, so it has a row
    exactly when the [gate](../glossary.md#the-gate-check) fails. With no
    `fail`, the line `✅ No blocking policy violations.` stands in for the
    table.
  - **Warnings** — every `warn` verdict and nothing else, in one of two
    tables, followed by the
    [non-blocking summary](../glossary.md#non-blocking-summary) that counts
    them. With no `warn`, neither the sub-heading nor a table renders.
    - The **system copyleft summary** has one row per container. It counts a
      `default:copyleft` warning of a system package when no part of its
      license is an imprecise family and the elected license carries no AGPL
      leaf and no `LicenseRef-` or `DocumentRef-` reference, and was not
      chosen over an alternative the tool cannot assess, be it a reference or a
      family. A warning from any other rule, such as an
      `[[allow_source_available]]` exemption, is not counted. A package whose
      license statement also holds unrecognized labels is counted, and again
      under Unrecognized labels.
    - Every other warning has its own row in the per-package table, which does
      not render when the summary counts them all.

  It is the only section that rows a `fail` or `warn` verdict, so a warned
  package with no fail appears here and not in Copyleft and special notices or
  Target compatibility. A package with a fail at one occurrence and a warn at
  another gets a row in each table, and each row's Used-in cell names only the
  occurrences its own verdicts decided. A purl carrying a fail anywhere never
  appears in Copyleft's accepted-AGPL notice list. Target compatibility's
  held-for-internal-use list is exempt from that: a `target:internal-use`
  verdict at one occurrence is never suppressed by a fail at a *different*
  occurrence of the same purl — the two describe unrelated facts (one
  occurrence discharges an out-of-scope obligation, another fails outright
  under its own profile), and the hold's own visibility guarantee (see the
  invariants below) requires the row to stay enumerable regardless of what any
  other occurrence decides.
- **Copyleft and special notices** — three independent parts, none of them
  a verdict row (a copyleft `fail` or `warn` is in Policy verdicts):
  - The suppressed-workspaces list, shown whenever policy configures any,
    whether or not it currently suppresses anything. A suppression a declared
    target governs never decides anything (the target-compatibility lane
    intercepts the occurrence first — see
    [dependency-classification.md](./dependency-classification.md)), but it
    still renders here unconditionally when configured; `policy/engine/target.ts`'s
    `suppressionOverlapNotices` is a stderr-only diagnostic, not a placement
    change.
  - Accepted-AGPL container notices: a scope-`os` package whose AGPL
    obligation (a precise leaf, or the imprecise `AGPL` token) was accepted
    through a `[[compatible]]` rule at some occurrence, OR demoted to a
    routine `ok` by a complete project target profile's `network = false`
    (`[os_dependencies] = "ignore"`) — both excluded when the purl also
    carries a fail elsewhere. Either acceptance path renders identically here
    (a bullet naming the accepting/demoting rule and its reason); the
    declared-`network` reason names the demotion basis instead of a
    `[[compatible]]` citation. A package whose AGPL license stands beside an
    unassessed `LicenseRef-` reference is not listed when the reference decides
    the verdict; it has a Warnings row that names both.
  - **System copyleft accepted by policy** — one row per container, counting
    the system packages a `[[compatible]]` entry accepts there whose elected
    license is copyleft or whose license holds an imprecise copyleft family
    (`GPL`, `LGPL`, `EUPL`). A package with both counts under each. An entry for
    a license accepts no family beside it, so a family counts only when an entry
    accepts the package. Unlike in the system copyleft summary, a license
    reference or an alternative the tool cannot assess does not keep a package
    out: it counts under its copyleft ids or family, and again under
    Unassessed references unless that alternative is denied. A copyleft
    package stays out only when it carries an AGPL obligation, which the
    notices above are for. A fail in another container does not remove a
    package, because each row speaks for one container.

  When no part has an entry, the section does not render at all, so the
  report never denies copyleft beside a copyleft warning.
  Any other package a `[[compatible]]` entry accepts rows nowhere in this
  section: an application package, and a system package whose license is
  permissive or unknown.
- **Target compatibility** — policy run only, and only rendered at all when at
  least one `target:internal-use` (status `ok`) verdict exists. It is a "held for internal
  use" bullet list, one bullet per such verdict — the usage profile takes the
  obligation out of scope, but the row stays visible for the day the profile
  flips (never silent, unlike a bare `ok` would be). NOT excluded by a fail
  at another occurrence: see the Policy verdicts note above.

  A `target:ok` verdict never rows here (it is a clean pass, exactly like
  `default:ok`); a `target:boundary`, `target:unknown-pair`, or
  `target:incompatible` verdict, `warn` or `fail`, rows in Policy verdicts
  instead.
- **Imprecise licenses** — every package whose license holds an imprecise family,
  also when a precise license or an unrecognized label stands beside it,
  unconditionally, independent of its
  verdict. This overlaps Policy verdicts by design: a bare-`AGPL` system package that fails
  `default:agpl-container`, or a bare-`GPL` package that warns
  `default:imprecise-copyleft`, rows in both.
- **Assessment conflicts** — every package whose finding carries a conflict
  marker, unconditionally, from either trigger (the ScanCode disagreement, or
  a cross-image license-claim divergence). A package here also rows in
  Blocking, since a conflict is always a fail.
  Each trigger renders its own sub-table (a ScanCode conflict's In-depth/Quick
  check columns and a cross-image divergence's per-image claims name different
  things and never share a row shape); a purl with a cross-image divergence
  also keeps its complete inventory row in every diverging container's
  subsection, same as any other package.

### Inventory sections (placement-driven, complete — nothing is ever dropped)

- **Containers** — a thin index of every analyzed container (one row per
  distinct `docker:<source>` occurrence target), classified `production` or
  `development` by the `[[docker.development]]` globs.
- **Production dependencies** — the app table (every package with a workspace
  occurrence that isn't
  [development-only](../glossary.md#development-only-and-production)) plus one
  `### Container: docker:<source>` subsection per container *not* marked
  development.
- **Development-only dependencies** — the app table (every occurrence
  development) plus one container subsection per container marked
  development.
- **Container subsection** — every package with a docker occurrence in that
  container, with no exclusion — a package with a Blocking row still rows
  here. Split into a System packages table (the OS allowlist) and an
  Application packages table (everything else), each sorted the same way as
  the inventory tables; an empty half is omitted.
- A package shared with a workspace rows in *both* its app table and each
  container subsection it occurs in — a complete inventory, not an exclusive
  choice.

### Counts

- Total: every package entry.
- One line per ecosystem, sorted by name.
- Production + Development-only = Total, a two-way partition. This pair uses
  its own placement predicate, not the app-table split directly: a package
  counts development-only when it has no occurrence in a production-classified
  container *and* is either a pure-container package or has every occurrence
  marked development. That second clause is what lets a system package —
  never development-marked itself, per
  [dependency-classification.md](./dependency-classification.md) — still
  count development-only when its only container is
  `[[docker.development]]`-marked.
- Container packages (any docker occurrence) and Unknown license are
  cross-cutting subtotals, not a third slice of the partition — a package can
  be counted in either in addition to its Production or Development-only
  bucket. An application package counts under Unknown license when one of its
  labels is not recognized, also when another names a known license.

Source: `src/render/markdown.ts` (`renderMarkdown` and its section-lines
helpers).

## Invariants

- Every package has exactly one Production/Development-only classification.
- Every `fail` verdict rows in Blocking. Every `warn` verdict is in Warnings,
  either as a row or counted in the system copyleft summary, never both. No
  other narrative section shows one: the verdicts behind Blocking are the
  violations `check` counts, and the verdicts behind Warnings are what the
  non-blocking summary counts. A package with a verdict in either keeps its
  inventory row, its
  Imprecise-licenses row, and its Assessment-conflicts row. A DIFFERENT
  occurrence of the same purl that holds (`target:internal-use`) still rows
  in Target compatibility's held list — see the invariants below.
- An AGPL obligation is always visible: a fail routes to Blocking, an
  accepted system AGPL (via `[[compatible]]` or a declared `network = false`
  demotion) routes to a special notice, and it is never silently absent. When an
  imprecise family beside it leaves the package a `warn`, the Warnings row takes
  the place of the notice, and its reason names both.
- System copyleft other than AGPL reaches the Copyleft section only when a
  `[[compatible]]` entry accepts it. Otherwise it rows under its container, and
  is in Policy verdicts when `[os_dependencies]` leaves it a `warn` or `fail`.
- A `target:internal-use` row always renders in Target compatibility's held
  list — never silently absorbed into a bare inventory row. A held license with
  an imprecise family or an unrecognized label beside it takes the verdict of
  that part instead when it is more severe, and the reason of that row in Policy
  verdicts names the hold.
- Absent a `[target]` table, the Target compatibility section never renders
  at all, and every other section's bytes are identical to the same run with
  no `[target]` table.
- The report is byte-deterministic: fixed section order, stable sorts
  throughout.

## Path index (verified end to end)

The same 73 paths as
[dependency-classification.md](./dependency-classification.md#path-index-verified-end-to-end),
one row each, stating where the package lands in the markdown report instead
of its Stage-1/Stage-2 outcome — the two tables share one slug set, verified
by the same suite (`test/reportPlacement.test.ts`). "Blocking" and "Warnings"
are the per-package tables of Policy verdicts; the system copyleft summary is
named where a package counts there instead.

| id | given | lands |
| --- | --- | --- |
| `workspace-prod-permissive` | npm workspace prod dependency, permissive license | Production dependencies (app table) |
| `workspace-dev-only` | npm workspace dependency, every occurrence dev | Development-only dependencies (app table) |
| `shared-workspace-and-container` | npm dependency in a workspace AND baked into a prod container | Production dependencies (app table) AND that container's Application packages table |
| `container-only-system` | apk/deb package, container-only | that container's System packages table only |
| `container-only-app-ecosystem` | npm package baked into a prod container, permissive, container-only | that container's Application packages table only |
| `unrecognized-ecosystem-gates` | unrecognized purl ecosystem, copyleft, in a prod container | Blocking (fails `default:copyleft`, the allowlist fails safe) + that container's Application packages table |
| `system-copyleft-os-warn` | apk GPL-2.0-only, `os_dependencies = "warn"` | system copyleft summary, no Warnings row + that container's System packages table; not Copyleft |
| `system-copyleft-os-fail` | same, `os_dependencies = "fail"` | Blocking; no system copyleft summary |
| `system-copyleft-os-ignore` | same, `os_dependencies = "ignore"` | inventory only (that container's System packages table); no system copyleft summary |
| `system-copyleft-summary-two-containers` | one deb GPL-2.0-only package in a production and a development container, beside a `GPL-2.0-only AND LGPL-2.1-or-later` one | one system copyleft summary row per container, the shared package counted in both and the other under each license + both containers' System packages tables |
| `system-copyleft-accepted-by-policy` | apk GPL-2.0-only, accepted via a `[[compatible]]` entry | System copyleft accepted by policy in Copyleft and special notices + that container's System packages table; not Policy verdicts |
| `system-copyleft-accepted-not-precise` | five apk packages, each accepted via a `[[compatible]]` entry: GPL-2.0-only, `GPL-2.0-only OR LicenseRef-Commercial`, bare `GPL`, bare `LGPL`, bare `GPL` beside `LicenseRef-Vendor-Terms` | System copyleft accepted by policy in Copyleft and special notices, all five counted, the families as `(imprecise)`, the two with a license reference also under Unassessed references + that container's System packages table; not Policy verdicts |
| `system-copyleft-summary-excludes-accepted` | one apk GPL-2.0-only package in two containers, accepted in one | System copyleft accepted by policy (the accepting container) + system copyleft summary (the other container) |
| `system-copyleft-family-alternative-keeps-row` | apk labelled `GPL-2.0-only or BSD` | Warnings, the reason naming the BSD alternative; no system copyleft summary |
| `system-copyleft-opaque-alternative-keeps-row` | apk `GPL-2.0-only OR LicenseRef-Commercial` | Warnings, the reason naming `LicenseRef-Commercial`; no system copyleft summary |
| `system-os-downgraded-unknown-keeps-row` | apk with no license, `[unknown] handling = "fail"` | Warnings; no system copyleft summary |
| `system-copyleft-reference-leaf-keeps-row` | apk `GPL-2.0-only AND LicenseRef-Vendor-Firmware` in two containers, accepted via a `[[compatible]]` entry in one | Warnings, the License cell naming the reference (the other container); System copyleft accepted by policy, also under Unassessed references (the accepting container); no system copyleft summary + both containers' System packages tables |
| `system-copyleft-unrecognized-labels-counted` | apk GPL-2.0-only package that also declares a label the tool does not recognize, beside a plain GPL-2.0-only one | system copyleft summary, both counted and one of them under Unrecognized labels; no Warnings row + that container's System packages table, where the License cell names the label |
| `system-copyleft-beside-family-keeps-row` | apk package that declares GPL-2.0-only and a bare `BSD` | Warnings + Imprecise licenses, the License cell naming both; no system copyleft summary + that container's System packages table |
| `system-source-available-exemption-keeps-row` | apk SSPL-1.0, exempted via `[[allow_source_available]]` | Warnings; no system copyleft summary |
| `system-agpl-escalates` | apk AGPL-3.0-only, `os_dependencies = "warn"` | Blocking (`default:agpl-container` — the warn knob cannot soften it) |
| `system-agpl-accepted-notice` | same, accepted via `[[compatible]]` | accepted-AGPL notice in Copyleft and special notices; not Policy verdicts |
| `system-agpl-imprecise-escalates` | imprecise bare-`AGPL` system package | Blocking AND Imprecise licenses (overlap by design) |
| `system-agpl-beside-copyleft-escalates` | apk package that declares GPL-2.0-only and a bare `AGPL`, `os_dependencies = "warn"` | Blocking AND Imprecise licenses, the reason naming both |
| `system-agpl-imprecise-accepted` | same, accepted | accepted-AGPL notice in Copyleft and special notices AND Imprecise licenses |
| `mixed-agpl-fail-and-accept` | one AGPL system purl, failing in one container, accepted in another | Blocking only, no notice |
| `app-copyleft-prod-container` | golang/npm copyleft baked into a prod container | Blocking + that container's Application packages table |
| `app-copyleft-dev-container` | app-ecosystem copyleft in a `[[docker.development]]` container | Warnings (dev-downgraded); subsection under Development-only dependencies |
| `app-copyleft-workspace-dev` | workspace dev-dependency copyleft | Warnings; Development-only dependencies (app table) |
| `blocking-row-keeps-inventory` | workspace prod copyleft, fails | Blocking only (never Copyleft); still in Production dependencies (app table) |
| `fail-and-warn-one-package` | one workspace copyleft package, a production occurrence in one workspace and a dev occurrence in another, `dev_dependencies = "warn"` | a Blocking row naming the production workspace and a Warnings row naming the dev workspace; Production dependencies (app table) |
| `imprecise-copyleft-family` | bare `GPL` app package | Warnings + Imprecise licenses; never Copyleft |
| `imprecise-permissive-family` | bare `BSD` app package | Warnings + Imprecise licenses |
| `unknown-license-counted` | [unknown] handling = "warn", no license | counted under Unknown license; Warnings; inventory row (app table) |
| `unrecognized-label-beside-copyleft-fails` | npm package that declares GPL-3.0-only and a label the tool does not recognize | Blocking, the License cell naming the license and the label; counted under Unknown license; Production dependencies (app table); not Imprecise licenses |
| `unrecognized-label-beside-permissive` | same with MIT instead of GPL-3.0-only | Warnings, the License cell naming the license and the label; counted under Unknown license; Production dependencies (app table); not Imprecise licenses |
| `unrecognized-label-beside-family` | npm package that declares MIT, a bare `GPL` and a label the tool does not recognize | Warnings + Imprecise licenses, the License cell naming all three; counted under Unknown license; Production dependencies (app table) |
| `licenseref-only-unknown` | a package whose only license content is a LicenseRef | counted under Unknown license; Warnings; inventory row; never Copyleft or Imprecise |
| `licenseref-beside-ignored-copyleft` | npm package that declares GPL-3.0-only and LicenseRef-Vendor, dev occurrence, `dev_dependencies = "ignore"` | Warnings, the License cell naming both; Development-only dependencies (app table) |
| `family-alternative-copyleft-fails` | npm package labelled `GPL-3.0-only or BSD`, no target | Blocking, the License cell and the reason naming the BSD alternative; Production dependencies (app table); never Imprecise; not counted under Unknown license |
| `opaque-alternative-copyleft-fails` | `GPL-3.0-only OR LicenseRef-Commercial`, no target | Blocking, the reason naming `LicenseRef-Commercial` as not assessed; Production dependencies (app table); not counted under Unknown license |
| `opaque-alternative-follows-target` | same, under a (MIT, external) target, then a (GPL-3.0-only, external) target | Blocking, then Production dependencies (app table) only |
| `opaque-alternative-accepted` | same, no target, accepted via a package-level `[[compatible]]` | Production dependencies (app table) only |
| `opaque-over-denied` | `LicenseRef-Commercial OR BUSL-1.1`, no exemption | Warnings; Production dependencies (app table) |
| `suppressed-workspace-copyleft` | absorption-justified `[[workspace.copyleft_suppressed]]` | suppressed-workspaces list in Copyleft and special notices; no flagged row |
| `denied-license-terminal` | a `[[deny]]` match with a `[[compatible]]` rule that would otherwise accept it | Blocking (deny is terminal) |
| `system-package-in-dev-container-counts-dev` | apk permissive package whose only container is dev-marked | counted Development-only (via the container's classification); System packages table under the Development-only subsection |
| `conflict-scancode` | npm workspace package whose in-depth scan answer disagrees with the declared claim, no `[[clarify]]` resolving it | Blocking + Assessment conflicts (ScanCode assessment vs quick check sub-table) + Production dependencies (app table) |
| `detected-mismatch` | npm workspace package a `[[clarify]]` entry recorded as `BSD` in the registry lane, now reporting GPL-3.0-only there | Blocking + Production dependencies (app table); the unapplied expression never appears |
| `cross-image-claim-divergence` | apk purl baked into two prod containers with different declared licenses | Blocking + Assessment conflicts (Cross-image license claims sub-table) + both containers' System packages tables |
| `target-ok-permissive` | MIT dep under a (MIT, network=false, external) target | Production dependencies (app table) only |
| `target-incompatible-prod` | GPL-3.0-only dep under a (MIT, external) target, prod occurrence | Blocking |
| `target-incompatible-dev-downgrade` | same finding, dev occurrence, `dev_dependencies = "warn"` | Warnings + Development-only dependencies (app table) |
| `target-apache-gpl2-incompatible` | Apache-2.0 dep under a (GPL-2.0-only, external) target | Blocking |
| `target-or-election-flip` | `Apache-2.0 OR GPL-2.0-only` dep under a (GPL-2.0-only, external) target | Production dependencies (app table); the License column shows the full unelected expression, byte-identical to the no-target run |
| `target-proprietary-boundary-external` | LGPL-2.1-only dep under a (proprietary, network=true, external) target | Warnings + Production dependencies (app table) |
| `target-unknown-pair-residual` | a matrix-uncovered pair, `unknown_pair` absent then `"fail"` | Warnings with `unknown_pair` absent, Blocking with `unknown_pair = "fail"` |
| `target-internal-holds-gpl` | GPL-3.0-only dep under a (MIT, network=false, internal) target | Target compatibility (held-for-internal-use list) + Production dependencies (app table) |
| `target-internal-hold-beside-family` | GPL-3.0-only and a bare `AGPL`, dev occurrence, under a (MIT, network=false, internal) target, `[unknown] handling = "fail"`, `dev_dependencies = "ignore"` | Target compatibility (held-for-internal-use list) + Imprecise licenses + Development-only dependencies (app table) |
| `target-internal-network-agpl-fails` | AGPL-3.0-only dep under a (MIT, network=true, internal) target | Blocking |
| `target-network-agpl-absorbed` | AGPL-3.0-only dep under an (AGPL-3.0-only, network=true, external) target, container occurrence | Production dependencies (app table) + that container's Application packages table |
| `target-network-false-agpl-internal-held` | AGPL-3.0-only dep under a (MIT, network=false, internal) target | Target compatibility (held-for-internal-use list) |
| `target-internal-nondistribution-conflict-stays` | Apache-2.0 dep under a (GPL-2.0-only, network=false, internal) target | Blocking |
| `target-workspace-divergence` | one purl, two workspace occurrences under diverging per-workspace targets | Blocking (any-fail rule), naming workspace A's profile; inventory row in both workspaces |
| `target-container-app-ecosystem` | npm GPL-3.0-only baked into a prod container, project (GPL-3.0-only, external) target | Production dependencies is n/a (container-only); that container's Application packages table |
| `target-os-agpl-network-true-escalates` | apk AGPL-3.0-only, project target `network = true` | Blocking (unchanged escalation) |
| `target-os-agpl-network-false-routine` | same package (precise and imprecise), project target `network = false`, `os_dependencies = "warn"` | Warnings (os-downgraded, not `default:agpl-container`), not the system copyleft summary + that container's System packages table; not Copyleft |
| `target-os-scope-untouched` | apk GPL-2.0-only under any target profile | system copyleft summary + that container's System packages table, both byte-identical to the no-target run |
| `target-supersedes-suppression` | a governed occurrence matching an absorption-justified `[[workspace.copyleft_suppressed]]` | Production dependencies (app table) only; no suppressed-workspaces entry decides it |
| `target-os-agpl-network-false-ignored-notice` | apk AGPL-3.0-only, project target `network = false`, `os_dependencies = "ignore"` | accepted-AGPL notice in Copyleft and special notices; not Policy verdicts |
| `target-held-survives-purl-fail` | one purl, two workspace occurrences: one fails (project MIT/external target), the other holds (a `[[target.workspace]]` MIT/internal override) | Blocking (workspace A's fail) + Target compatibility (held-for-internal-use list, workspace B's hold - never dropped by workspace A's fail) + Production dependencies (app table) |
| `voided-compatible` | a `[[compatible]]` package entry judged under one introducer, in a workspace where a package it accepts also arrives through another | Blocking, one row per package the entry governs there, each naming the chain that voided it; every one keeps its Production dependencies (app table) row |
| `invalid-justification` | npm workspace package whose `[[clarify]]` entry records a choice of licences the in-depth scan never joined | Blocking + Production dependencies (app table); the entry's expression still stands, so the recorded licence is what both rows show |
