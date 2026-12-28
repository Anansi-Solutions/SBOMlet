# Dependency classification

This page is for the classification engine — `src/merge/merge.ts`,
`src/pipeline/containerScope.ts`, `src/policy/engine/evaluate.ts` — and anyone
changing it. It is the normative [scope](../glossary.md#scope-app-and-os) and
[verdict](../glossary.md#verdict) decision tree: for any
[package entry](../glossary.md#package-entry), what kind of package it is and
what policy decides about it. The engine and its tests follow this page; a
behavior change to any of them updates this page in the same commit. Each
path in the Path index below is verified one-to-one by
`test/reportPlacement.test.ts`, alongside its markdown-placement counterpart
in [report-placement.md](./report-placement.md).

Classification never decides which document, or which section of one, a
package appears in — that is placement, an output-format concern layered on
top. This page covers only scope and verdict; the markdown report's
placement rules built on this classification live in
[report-placement.md](./report-placement.md), and a future output format
would define its own placement page against this same classification tree.

Classification is two questions, asked in order: what kind of package is this
([scope](../glossary.md#scope-app-and-os)), and what does policy say about it
(a [verdict](../glossary.md#verdict)). This page answers each in turn, then
closes with the invariants that must hold regardless.

## Stage 1 — classification

Every package gets a scope, `app` or `os`. Every docker occurrence
independently gets a development marker. Two questions decide scope; a third,
unrelated one decides the marker.

- **Does the package have a workspace (non-`docker:`) occurrence?**
  - Yes → scope `app`. If the same [purl](../glossary.md#purl) is *also* found
    baked into an image, the merge promotes that docker occurrence to `app`
    too, even though the docker collector stamps every docker input `os` at
    intake — app always wins over os on a shared purl.
  - No (every occurrence is a docker occurrence) → the purl's ecosystem
    decides:
    - Ecosystem on the OS allowlist (`deb`, `apk`, `rpm`, `alpm`) → scope
      `os`, a system package.
    - Any other ecosystem, recognized or not → scope `app`, an application
      dependency an application layer installed into the image. An
      unrecognized ecosystem lands here too: the allowlist fails safe.

```mermaid
flowchart TD
    A["Package has a workspace<br/>(non-docker:) occurrence?"] -->|yes| B["scope: app<br/>(a shared docker occurrence is promoted too)"]
    A -->|no, container-only| C{"purl ecosystem on the<br/>OS allowlist (deb/apk/rpm/alpm)?"}
    C -->|yes| D["scope: os<br/>(system package)"]
    C -->|no| E["scope: app<br/>(application dependency in the image)"]
```

- **Is a docker occurrence's container marked `[[docker.development]]`?** This
  sets that occurrence's development marker (`isDevDependency: true`) — but
  only on a package that ends up scope `app`: a re-scoped application-ecosystem
  package, or a package shared with a workspace. A genuine system package
  (stays `os`) is never development-marked, whatever its container's
  classification; `[os_dependencies]` (Stage 2) is its only downgrade lever. A
  workspace occurrence's development marker comes from its own lockfile or
  manifest signal instead, unrelated to any container.

The `docker:` occurrence-identity namespace is merge-reserved: a workspace
target that would mint one fails the run instead of silently colliding with it.

Source: `src/merge/merge.ts` (`mergeInto`, `assertNotReservedIdentity`),
`src/pipeline/pipeline.ts` (`readCommittedDockerSbom`),
`src/pipeline/containerScope.ts` (`applyContainerScopes`),
`src/policy/engine/osEcosystems.ts` (`OS_PACKAGE_ECOSYSTEMS`).

## Stage 2 — verdict routing

The policy engine decides one verdict per (package × occurrence). Precedence,
highest to lowest:

1. **Deny** — a `[[deny]]` match, or a shipped source-available default: fail,
   unless only defaults the consumer exempted via `[[allow_source_available]]`
   deny the finding (then a warn instead, unless what else the package requires
   gets a more severe verdict; an `AND` with a non-exempted denied licence
   still fails). Terminal: nothing below
   can license a denied finding back in.
2. **A stale override** — an override's precondition no longer matches what's
   observed: fail.
3. **An invalid justification** — a `[[clarify]]` entry whose recorded
   detections all still hold, but whose stated reason the current signal
   disproves: fail, `clarify:invalid[i]` — `clarifications:invalid[j]` when
   the entry came from the clarifications file, which numbers its entries
   itself. The remedy is a different one from
   the tier above — the detection record is right and the reason for
   preferring the entry's expression is not, so the entry is re-filed rather
   than re-recorded. Each value of the closed justification set asserts
   something checkable about the two lanes; the per-value conditions are in
   [policy.md](./policy.md). A value whose subject has simply gone away
   leaves the entry unnecessary rather than wrong, and never fails the gate.
4. **An assessment conflict** — fail, via one of two independent triggers for
   the assessment-conflicts surface, either one independent of everything that
   follows: the in-depth scan disagreeing with the declared/registry quick
   check, or two-or-more docker occurrences of the same purl declaring
   different license claims (a cross-image divergence, detected at merge
   time, claim-SET comparison so listing the same claims in a different order
   is never a divergence).
5. **A `[[compatible]]` package or license rule** — ok. (`[[clarify]]` isn't a
   tier of its own here: it rewrites the finding *before* this precedence walk
   runs, so a clarified package falls through the same lanes as any other
   finding. One that clears every lane below cites the entry that clarified
   it — `clarify[i]`, or `clarifications[j]` for one imported from the
   clarifications file — at the default-ok tier instead of a bare
   `default:ok`.)

   A package-mode acceptance is conditional. It states whose use of the
   package was judged, and it holds only while that is how the package
   arrives. On a target with a dependency graph, if any package the entry
   accepts there also reaches the project through a chain that passes none of
   the parents it names, the entry's statement is untrue: every occurrence it
   governs in that target fails as `compatible:voided[i]` instead, the reason
   naming the chain. Dev-only occurrences fail with the rest — a statement the
   scan contradicts is not a licence obligation to downgrade. The failure is
   the whole entry's, not one package's — splitting it into narrower entries
   is how a bulk acceptance recovers. On a target without a dependency graph
   no chain exists to check, so `self` is the only value allowed there and it
   accepts every occurrence the entry's `where` reaches — an acceptance nothing
   chain-scopes, and no verdict it decides says otherwise
   ([policy.md](./policy.md#as-dependency-of--whose-use-you-judged)).

   A license rule accepts only the license it names. When the finding also
   names a family or a label that is not recognized, the rule settles the
   precise part and the rest is judged on its own (see
   [A package with several license parts](#a-package-with-several-license-parts)).
6. **The target-compatibility lane** — entered only when a target profile
   governs this occurrence *and* the finding has a precise part. The tree
   below.
7. **The copyleft lane** — entered only when the elected SPDX branch is
   copyleft. The tree below. Election never picks an `OR` branch the deny
   set covers while another branch remains, so `GPL-3.0-only OR BUSL-1.1`
   lands here on its GPL branch; the target-compatibility lane above elects
   from the same remaining branches. Nor does it pick an opaque branch — a
   `LicenseRef-`/`DocumentRef-` reference — while a known, undenied one
   remains, in either lane: `GPL-3.0-only OR LicenseRef-Commercial` is judged
   on its GPL branch, and the reason names the alternative that was not
   assessed. A branch only an
   `[[allow_source_available]]` exemption lets through is preferred over
   copyleft: the package then takes the exemption's warn at tier 1.
8. **The imprecise-family lane** — entered once for each family the finding
   names, whether or not a precise license stands beside it.
9. **The unknown lane** — entered when no license is known, and for the labels
   an application package states beside a known license that the tool does not
   recognize: follows `[unknown]` handling (`warn` or `fail`).
10. **Default: ok.**

### A package with several license parts

The sources of one package can state a precise license and a family, or
several families: `MPL-2.0` and a bare `GPL`, for example. They can also state a
label the tool does not recognize as a license, such as `Custom License`. All of
them apply.
A family is not a part of its own when every alternative of the precise part
holds a license of it: `GPL-3.0-only` and a bare `GPL` are judged as
`GPL-3.0-only`, but `MIT OR GPL-2.0-only` and a bare `GPL` are two parts.
Tiers 1 to 4 and a `[[compatible]]` package rule decide for the whole package.
Otherwise each part gets its own verdict: the precise part walks the license
rules, the target-compatibility lane, the copyleft lane and the defaults, each
family gets the imprecise-family lane, and the unrecognized labels together get
the unknown lane. The most severe verdict decides (fail, warn, suppressed, ok),
and the reason names every part with its outcome. When two are equally severe,
a bare `AGPL` is cited first, then the precise part, then a family that could be
copyleft, then the unrecognized labels, then a permissive family, then a
`LicenseRef-` reference beside a copyleft license. A license held for internal use
(`target:internal-use`) is cited before an `AGPL` that passes too, so the hold
stays listed.

A family that a label offers as a choice, as in `Apache-2.0 or BSD`, is not one of
these parts. The package is judged on the precise license, and the reason names the
family as an alternative that cannot be assessed.

A package of scope `os` is judged on what is known of its license. Its
unrecognized labels are shown in the report and get no verdict.

An `[[allow_source_available]]` exemption at tier 1 settles only the license it
names, so its warn is weighed against the other licenses the package requires,
the families and the unrecognized labels too, unless a package rule accepts the
package. An `OR` that elects the exempted license is settled by it.

### The target-compatibility lane

Activates per occurrence only when BOTH hold: a `[target]`/`[[target.workspace]]`
profile resolves for that occurrence (a workspace occurrence takes the
most-specific covering `[[target.workspace]]` entry, else the project
profile; a docker occurrence takes the project profile only — a workspace
override never governs a container), and the finding has a precise part (it is
not only a family, nor a genuine unknown). `os`-scope packages never enter this
lane at all — they keep today's walk, with one reconciliation noted below.

**The scope-gating principle:** the profile's `network`/`distribution` flags
decide which obligation class is *in scope*; the compatibility relation (the
vetted OSADL-matrix-first tier chain) always decides the *verdict* for an
in-scope obligation — a flag never hardcodes an outcome. Five outcomes:

- **compatible** → ok, `target:ok` (a clarified package landing here still
  cites the entry that clarified it, exactly like the default-ok tier above).
- **held-internal** — a positively-known copyleft/AGPL obligation the profile
  takes out of scope (`distribution = "internal"` for copyleft; additionally
  `network = false` for AGPL, since `network = true` keeps the AGPL class in
  scope regardless of distribution) → ok, `target:internal-use`, distinct
  from a bare `target:ok` so the exposure stays enumerable for the day the
  profile flips. A non-copyleft-driven incompatibility, or an obligation
  class the vetted data cannot positively classify, is *never* held — the
  flag gates only a declared obligation class, never broader legal inference.
- **boundary** → warn, `target:boundary` (weak copyleft under a proprietary
  target — usable only behind a compliant linking boundary).
- **incompatible** → fail, `target:incompatible`, dev-downgraded per
  `[dev_dependencies]` exactly like `default:copyleft`.
- **a matrix-uncovered pair** → the `unknown_pair` knob (`warn` by default,
  `fail` also dev-downgraded) — honest residual, never a silent pass.

A ref-carrying elected branch (under the target-aware election, which can
differ from the no-target election) falls through to the unknown lane below
instead, never `target:ok` — an opaque reference's content is unknowable
regardless of a declared target.

**The AGPL-container/network reconciliation:** the container AGPL escalation
below (`default:agpl-container`) encodes "a container is network-deployed" as
a heuristic. Where a *complete* project target profile is declared, the
explicit `network` flag owns that applicability fact instead: `network =
true` leaves the escalation exactly as it is today (now declared, not
guessed); `network = false` demotes it to the routine would-be
`default:copyleft` fail, then `[os_dependencies]` decides from there, the
reason naming the declared basis. A repo with no complete project profile
keeps the heuristic byte-identically. This is the one place a declared target
profile touches an `os`-scope verdict — the target-compatibility lane itself
still never governs `os`-scope packages.

### The copyleft lane

- A target-governed occurrence never reaches this lane at all — the
  target-compatibility lane above decides it first, so a
  `[[workspace.copyleft_suppressed]]` entry a target governs is effectively
  dead there (surfaced by `policy/engine/target.ts`'s `suppressionOverlapNotices`,
  never silently).
- A justified workspace copyleft suppression (the occurrence sits under the
  suppressed path, and the workspace's own declared license absorbs every
  copyleft leaf of the elected expression, read from the OSADL matrix with the
  workspace license leading — see [policy.md](./policy.md#workspacecopyleft_suppressed)) → `suppressed`. Checked *before*
  the AGPL check below, ahead of every scope — in practice this only matters
  for a workspace-identity occurrence, since a suppression path is authored
  against workspace paths, not `docker:` ones.
- Otherwise, scope `os` and the elected expression carries an AGPL leaf → fail
  `default:agpl-container`, checked before the os downgrade so
  `[os_dependencies]` can never soften it — UNLESS a complete project target
  profile declares `network = false` (the reconciliation above), which
  demotes it to the routine would-be `default:copyleft` fail instead. The
  practical accept path for the undemoted escalation is a `[[compatible]]`
  rule (tier 5 above — it never even reaches this lane); that acceptance is
  recorded and surfaced by the output layer — see
  [report-placement.md](./report-placement.md) for the markdown report's
  accepted-AGPL notice, which a network=false-demoted row landing `ok` (via
  `[os_dependencies] = "ignore"`) also gets, so the obligation is never
  silently absent.
- Otherwise, scope `os`, any other copyleft → would-be fail
  `default:copyleft`, then `[os_dependencies]`: `fail` stays fail, `warn`
  downgrades to warn with the rule id preserved, `ignore` downgrades to ok.
- Otherwise, scope `app` → fail `default:copyleft`; a development occurrence
  then downgrades per `[dev_dependencies]` (`warn`, `ignore`, or stays `fail`).

A suppression or an ignored scope settles the copyleft obligation only. When the
elected expression also requires a `LicenseRef-`/`DocumentRef-` reference, that
reference gets the verdict it would get alone, from the license rules or the
unknown lane, and it decides when it is the more severe one: `GPL-3.0-only AND
LicenseRef-Vendor` in a suppressed workspace warns as `default:unknown`. An
ignored scope also applies to the reference: under `[unknown] handling = "fail"`
its would-be failure becomes `ok`, and the package passes. A license rule that
accepts the whole expression, by any alternative, settles its references too.

### The imprecise-family lane

- Scope `os` and the family is the bare `AGPL` token → fail
  `default:agpl-container` (the same escalation as the precise case, and the
  same network=false demotion reconciliation).
- Family is a could-be-copyleft token (bare `GPL`, `AGPL`, `LGPL`, `EUPL`) →
  `default:imprecise-copyleft`, following `[unknown]` handling exactly like the
  unknown lane below (a `fail` takes the same os/development downgrades).
- Any other family (a known-permissive one like bare `BSD`) → warn
  `default:imprecise`.

### The unknown lane

Follows `[unknown]` handling; a `fail` result applies the same os/development
downgrades as the copyleft default does. A known license beside an unrecognized
label is judged too, so `GPL-3.0-only` with `Custom License` fails as
`default:copyleft`, while `MIT` with `Custom License` ends here. Also entered when the elected
expression still carries a `LicenseRef-`/`DocumentRef-` leaf after election (a
bare ref, or an `AND` that keeps one alongside a known license) — an opaque
reference's content is unknowable to the tool, so it is never silently
`default:ok`; an `OR` with a known branch no deny rule covers, copyleft or not,
already resolves to that branch before this lane and never reaches it. An `OR`
of an opaque reference and a denied licence elects the reference and lands
here. A ref-carrying elected branch
under a target-aware election falls through here too, from the
target-compatibility lane above.

Source: `src/policy/engine/evaluate.ts` (`verdictFor`, `targetVerdict`,
`copyleftVerdict`, `impreciseVerdict`, `unknownVerdict`, `refUnknownVerdict`,
`acceptedContainerNotices`), `src/policy/engine/systemCopyleft.ts`
(`systemCopyleftSummaries`, `acceptedSystemCopyleft`),
`src/policy/engine/target.ts` (`resolveTargetProfile`),
`src/policy/compat/classify.ts` (`classifyExpression`), `src/normalize/copyleft.ts`
(`AGPL_IDS`), `src/merge/merge.ts` (`crossImageClaimDivergence`, detecting the
divergence), `src/findings/annotate.ts` (`withCrossImageConflict`,
surfacing it on the finding).

## Invariants

- Deny is terminal.
- An unrecognized purl ecosystem gates as an application dependency — the OS
  allowlist fails safe.
- An AGPL obligation is never silently softened at the verdict level: the
  container AGPL escalation (`default:agpl-container`) bypasses both
  `[os_dependencies]` and `[dev_dependencies]`; only an explicit
  `[[compatible]]` rule, or a complete project target profile's declared
  `network = false`, can change the verdict — and the declared-`network`
  path stays visible even when it lands `ok` (the accepted-AGPL notice).
- Absent a `[target]`/`[[target.workspace]]` profile, or on an occurrence no
  profile governs, verdict routing is byte-identical to a repo with no
  `[target]` table at all — the target-compatibility lane is purely additive.
- `os`-scope packages never receive a `target:*` rule; the declared `network`
  flag's only effect on an `os`-scope verdict is the AGPL-container
  reconciliation above.

## Path index (verified end to end)

The same 73 paths as
[report-placement.md](./report-placement.md#path-index-verified-end-to-end),
one row each, stating the Stage-1/Stage-2 outcome (scope, verdict status,
rule) instead of the markdown destination — the two tables share one slug
set, verified by the same suite (`test/reportPlacement.test.ts`). A shared
classification with an unremarkable outcome still gets its own row; the
tables are about slug coverage, not about every classification being unique.

| id | given | classification |
| --- | --- | --- |
| `workspace-prod-permissive` | npm workspace prod dependency, permissive license | `app · ok · default:ok` |
| `workspace-dev-only` | npm workspace dependency, every occurrence dev | `app · ok · default:ok` |
| `shared-workspace-and-container` | npm dependency in a workspace AND baked into a prod container | `app · ok · default:ok` |
| `container-only-system` | apk/deb package, container-only | `os · ok · default:ok` |
| `container-only-app-ecosystem` | npm package baked into a prod container, permissive, container-only | `app · ok · default:ok` |
| `unrecognized-ecosystem-gates` | unrecognized purl ecosystem, copyleft, in a prod container | `app · fail · default:copyleft` |
| `system-copyleft-os-warn` | apk GPL-2.0-only, `os_dependencies = "warn"` | `os · warn · default:copyleft` |
| `system-copyleft-os-fail` | same, `os_dependencies = "fail"` | `os · fail · default:copyleft` |
| `system-copyleft-os-ignore` | same, `os_dependencies = "ignore"` | `os · ok · default:copyleft` |
| `system-copyleft-summary-two-containers` | one deb GPL-2.0-only package in a production and a development container, beside a `GPL-2.0-only AND LGPL-2.1-or-later` one | `os · warn · default:copyleft` (both containers) |
| `system-copyleft-accepted-by-policy` | apk GPL-2.0-only, accepted via a `[[compatible]]` entry | `os · ok · compatible[0]` |
| `system-copyleft-accepted-not-precise` | five apk packages, each accepted via a `[[compatible]]` entry: GPL-2.0-only, `GPL-2.0-only OR LicenseRef-Commercial`, bare `GPL`, bare `LGPL`, bare `GPL` beside `LicenseRef-Vendor-Terms` | `os · ok · compatible[i]`, each package by its own entry |
| `system-copyleft-summary-excludes-accepted` | one apk GPL-2.0-only package in two containers, accepted in one | `os · ok · compatible[0]` (the accepting container) and `os · warn · default:copyleft` (the other) |
| `system-copyleft-family-alternative-keeps-row` | apk labelled `GPL-2.0-only or BSD` | `os · warn · default:copyleft` |
| `system-copyleft-opaque-alternative-keeps-row` | apk `GPL-2.0-only OR LicenseRef-Commercial` | `os · warn · default:copyleft` |
| `system-os-downgraded-unknown-keeps-row` | apk with no license, `[unknown] handling = "fail"` | `os · warn · default:unknown` |
| `system-copyleft-reference-leaf-keeps-row` | apk `GPL-2.0-only AND LicenseRef-Vendor-Firmware` in two containers, accepted via a `[[compatible]]` entry in one | `os · ok · compatible[0]` (the accepting container) and `os · warn · default:copyleft` (the other) |
| `system-copyleft-unrecognized-labels-counted` | apk GPL-2.0-only package that also declares a label the tool does not recognize, beside a plain GPL-2.0-only one | `os · warn · default:copyleft` (both packages) |
| `system-copyleft-beside-family-keeps-row` | apk package that declares GPL-2.0-only and a bare `BSD` | `os · warn · default:copyleft` |
| `system-source-available-exemption-keeps-row` | apk SSPL-1.0, exempted via `[[allow_source_available]]` | `os · warn · allow_source_available[0]` |
| `system-agpl-escalates` | apk AGPL-3.0-only, `os_dependencies = "warn"` | `os · fail · default:agpl-container` |
| `system-agpl-accepted-notice` | same, accepted via `[[compatible]]` | `os · ok · compatible[0]` |
| `system-agpl-imprecise-escalates` | imprecise bare-`AGPL` system package | `os · fail · default:agpl-container` |
| `system-agpl-beside-copyleft-escalates` | apk package that declares GPL-2.0-only and a bare `AGPL`, `os_dependencies = "warn"` | `os · fail · default:agpl-container` |
| `system-agpl-imprecise-accepted` | same, accepted | `os · ok · compatible[0]` |
| `mixed-agpl-fail-and-accept` | one AGPL system purl, failing in one container, accepted in another | `os · fail · default:agpl-container` |
| `app-copyleft-prod-container` | golang/npm copyleft baked into a prod container | `app · fail · default:copyleft` |
| `app-copyleft-dev-container` | app-ecosystem copyleft in a `[[docker.development]]` container | `app · warn · default:copyleft` |
| `app-copyleft-workspace-dev` | workspace dev-dependency copyleft | `app · warn · default:copyleft` |
| `blocking-row-keeps-inventory` | workspace prod copyleft, fails | `app · fail · default:copyleft` |
| `fail-and-warn-one-package` | one workspace copyleft package, a production occurrence in one workspace and a dev occurrence in another, `dev_dependencies = "warn"` | `app · fail · default:copyleft` (production workspace) and `app · warn · default:copyleft` (dev workspace) |
| `imprecise-copyleft-family` | bare `GPL` app package | `app · warn · default:imprecise-copyleft` |
| `imprecise-permissive-family` | bare `BSD` app package | `app · warn · default:imprecise` |
| `unknown-license-counted` | [unknown] handling = "warn", no license | `app · warn · default:unknown` |
| `unrecognized-label-beside-copyleft-fails` | npm package that declares GPL-3.0-only and a label the tool does not recognize | `app · fail · default:copyleft` |
| `unrecognized-label-beside-permissive` | same with MIT instead of GPL-3.0-only | `app · warn · default:unknown` |
| `unrecognized-label-beside-family` | npm package that declares MIT, a bare `GPL` and a label the tool does not recognize | `app · warn · default:imprecise-copyleft` |
| `licenseref-only-unknown` | a package whose only license content is a LicenseRef | `app · warn · default:unknown` |
| `licenseref-beside-ignored-copyleft` | npm package that declares GPL-3.0-only and LicenseRef-Vendor, dev occurrence, `dev_dependencies = "ignore"` | `app · warn · default:unknown` |
| `family-alternative-copyleft-fails` | npm package labelled `GPL-3.0-only or BSD`, no target | `app · fail · default:copyleft` |
| `opaque-alternative-copyleft-fails` | `GPL-3.0-only OR LicenseRef-Commercial`, no target | `app · fail · default:copyleft` |
| `opaque-alternative-follows-target` | same, under a (MIT, external) target, then a (GPL-3.0-only, external) target | `app · fail · target:incompatible` then `app · ok · target:ok` |
| `opaque-alternative-accepted` | same, no target, accepted via a package-level `[[compatible]]` | `app · ok · compatible[0]` |
| `opaque-over-denied` | `LicenseRef-Commercial OR BUSL-1.1`, no exemption | `app · warn · default:unknown` |
| `suppressed-workspace-copyleft` | absorption-justified `[[workspace.copyleft_suppressed]]` | `app · suppressed · workspace.copyleft_suppressed[0]` |
| `denied-license-terminal` | a `[[deny]]` match with a `[[compatible]]` rule that would otherwise accept it | `app · fail · denied[0]` |
| `system-package-in-dev-container-counts-dev` | apk permissive package whose only container is dev-marked | `os · ok · default:ok` |
| `conflict-scancode` | npm workspace package whose in-depth scan answer disagrees with the declared claim, no `[[clarify]]` resolving it | `app · fail · conflict:scancode` |
| `detected-mismatch` | npm workspace package a `[[clarify]]` entry recorded as `BSD` in the registry lane, now reporting GPL-3.0-only there | `app · fail · override:stale[clarify]` |
| `cross-image-claim-divergence` | apk purl baked into two prod containers with different declared licenses | `os · fail · conflict:cross-image-claims` |
| `target-ok-permissive` | MIT dep under a (MIT, network=false, external) target | `app · ok · target:ok` |
| `target-incompatible-prod` | GPL-3.0-only dep under a (MIT, external) target, prod occurrence | `app · fail · target:incompatible` |
| `target-incompatible-dev-downgrade` | same finding, dev occurrence, `dev_dependencies = "warn"` | `app · warn · target:incompatible` |
| `target-apache-gpl2-incompatible` | Apache-2.0 dep under a (GPL-2.0-only, external) target | `app · fail · target:incompatible` |
| `target-or-election-flip` | `Apache-2.0 OR GPL-2.0-only` dep under a (GPL-2.0-only, external) target | `app · ok · target:ok` |
| `target-proprietary-boundary-external` | LGPL-2.1-only dep under a (proprietary, network=true, external) target | `app · warn · target:boundary` |
| `target-unknown-pair-residual` | a matrix-uncovered pair, `unknown_pair` absent then `"fail"` | `app · warn · target:unknown-pair` then `app · fail · target:unknown-pair` |
| `target-internal-holds-gpl` | GPL-3.0-only dep under a (MIT, network=false, internal) target | `app · ok · target:internal-use` |
| `target-internal-hold-beside-family` | GPL-3.0-only and a bare `AGPL`, dev occurrence, under a (MIT, network=false, internal) target, `[unknown] handling = "fail"`, `dev_dependencies = "ignore"` | `app · ok · target:internal-use` |
| `target-internal-network-agpl-fails` | AGPL-3.0-only dep under a (MIT, network=true, internal) target | `app · fail · target:incompatible` |
| `target-network-agpl-absorbed` | AGPL-3.0-only dep under an (AGPL-3.0-only, network=true, external) target, container occurrence | `app · ok · target:ok` |
| `target-network-false-agpl-internal-held` | AGPL-3.0-only dep under a (MIT, network=false, internal) target | `app · ok · target:internal-use` |
| `target-internal-nondistribution-conflict-stays` | Apache-2.0 dep under a (GPL-2.0-only, network=false, internal) target | `app · fail · target:incompatible` |
| `target-workspace-divergence` | one purl, two workspace occurrences under diverging per-workspace targets | `app · fail · target:incompatible` (workspace A) and `app · ok · target:ok` (workspace B) |
| `target-container-app-ecosystem` | npm GPL-3.0-only baked into a prod container, project (GPL-3.0-only, external) target | `app · ok · target:ok` |
| `target-os-agpl-network-true-escalates` | apk AGPL-3.0-only, project target `network = true` | `os · fail · default:agpl-container` |
| `target-os-agpl-network-false-routine` | same package (precise and imprecise), project target `network = false`, `os_dependencies = "warn"` | `os · warn · default:copyleft` |
| `target-os-scope-untouched` | apk GPL-2.0-only under any target profile | `os · warn · default:copyleft` (byte-identical reason to the no-target run) |
| `target-supersedes-suppression` | a governed occurrence matching an absorption-justified `[[workspace.copyleft_suppressed]]` | `app · ok · target:ok` (never `suppressed`) |
| `target-os-agpl-network-false-ignored-notice` | apk AGPL-3.0-only, project target `network = false`, `os_dependencies = "ignore"` | `os · ok · default:copyleft` |
| `target-held-survives-purl-fail` | one purl, two workspace occurrences: one fails (project MIT/external target), the other holds (a `[[target.workspace]]` MIT/internal override) | `app · fail · target:incompatible` (workspace A) and `app · ok · target:internal-use` (workspace B) |
| `voided-compatible` | a `[[compatible]]` package entry judged under one introducer, in a workspace where a package it accepts also arrives through another | `app · fail · compatible:voided[0]` — for every package the entry governs there, not only the one that arrives around it |
| `invalid-justification` | npm workspace package whose `[[clarify]]` entry records a choice of licences the in-depth scan never joined | `app · fail · clarify:invalid[0]` |
