# Output format

Reference for everything the tool writes. For an operator regenerating the
inventory, for a policy author or compliance reviewer reading it, and for a
contributor changing the renderers.

For how a package gets its scope and verdict, see
[dependency-classification.md](./dependency-classification.md); for which
section that scope and verdict route it to, see
[report-placement.md](./report-placement.md).

`check` writes nothing; it regenerates these artifacts in memory and compares
them byte-for-byte against the committed files. `generate` writes them:

| Artifact | When written | Default path |
| --- | --- | --- |
| `THIRD_PARTY_LICENSES.md` | always | `--output`, defaults to `THIRD_PARTY_LICENSES.md` |
| `THIRD_PARTY_NOTICES.md` | always | `--notices`, defaults to `THIRD_PARTY_NOTICES.md` beside the output |
| the [enrichment cache](../glossary.md#enrichment-and-the-enrichment-cache) | always | `--enrichment-cache`, defaults to `.sbomlet.cache/licenses.cache.json` at the base dir |
| a [CycloneDX](../glossary.md#cyclonedx) export | only with `--cyclonedx` | `--cyclonedx <path>` (no default) |
| a model dump | only with `--dump-model` | `--dump-model <path>` (no default) |

An adopter running only `task sbomlet:generate` gets all three files on every run: the
two Markdown documents and the enrichment cache, even when nothing needed
enriching (an empty cache is still a cache). The cache's bytes change only when a
fetch resolves something new; a warm run rewrites identical bytes. The
CycloneDX export and the model dump appear only when their flag is passed; the
dump is a debug artifact and is not committed.

`generate` does **not** write `.sbomlet.cache/docker.sbom.json`. That sidecar is produced by
the separate, maintainer-only `generate-docker-sbom` subcommand and committed by
hand; `generate` and `check` only read it as a [`scope:os`](../glossary.md#scope-app-and-os)
[merge](../glossary.md#merge) input. See [the committed sidecars](#the-committed-sidecars)
below.

Two properties hold across every artifact. Each is sorted to a stable order, so
the same inventory always produces the same bytes. Each is written with `\n`
line endings only, so a Windows checkout and a Linux CI run agree. Nothing
carries a timestamp. A timestamp would change on every run, and `check` could
never tell a real change from the clock ticking, so each document records how to
regenerate it instead.

```sh
# Regenerate every committed artifact (the auto-generated headers name the
# task by its in-repo name, `task generate`)
task sbomlet:generate

# Regenerate including the CycloneDX export
task sbomlet:generate POLICY=.sbomlet.policy.toml CYCLONEDX=bom.cdx.json
```

## THIRD_PARTY_LICENSES.md

The human-readable inventory. Its section order is fixed, so a diff shows a
content change rather than a reordering.

The first two non-blank lines are the title (`# Third-Party Licenses`, taken from
`[document].title` or the default) and the auto-generated header comment that
names the regenerate command.

When the policy's `[target]` table activates the compatibility lane, two more
generated lines follow immediately, before anything else — including the
author preamble:

1. The scope-of-assertion statement: the report was audited against the
   declared target, and its findings assert licence validity only against
   that target and configuration. For example: `This report was audited
   against the declared target: proprietary, network-deployed, distributed
   externally. Its findings assert license validity against that target and
   the declared configuration only.` A project-level profile names itself;
   any declared `[[target.workspace]]` overrides are appended, sorted by
   path. A workspaces-only `[target]` table (no complete project profile)
   names its per-workspace profiles as the audited-against subject directly.
2. The attribution/disclaimer line, naming the OSADL compatibility matrix
   and copyleft class table plus the ScanCode LicenseDB category index, each
   with its vendored snapshot timestamp, closing with a
   not-legal-advice clause.

Both lines are generated, deterministic, and present only when the target
lane is active — a policy with no `[target]` table renders neither, and the
document stays byte-identical to one generated before this pair existed.
Neither line ever appears in `THIRD_PARTY_NOTICES.md`. See
[policy.md#target](policy.md#target) for the profile shape.

When the policy sets `[document].preamble`, that paragraph follows next. On a
policy run a line then points at the policy file:
`Copyleft notice rules are configured in <policy>.`

Sections appear in this order:

| Section | Heading | Shown when |
| --- | --- | --- |
| Package counts | `**Package counts:**` | always |
| Policy verdicts | `## Policy verdicts` | policy run only |
| Copyleft and special notices | `## Copyleft and special notices` | policy run only, and only when it has an entry |
| Target compatibility | `## Target compatibility` | policy run only, and only when the target lane held an occurrence for internal use |
| Imprecise licenses | `## Imprecise licenses (review / disambiguate)` | any [imprecise](../glossary.md#imprecise-family) package exists |
| Assessment conflicts | `## Assessment conflicts` | any conflict marker exists |
| Containers | `## Containers` | always |
| Production dependencies | `## Production dependencies` | always |
| Development-only dependencies | `## Development-only dependencies` | always |

A run without a policy omits the policy pointer line, the Policy verdicts section,
and the Copyleft section; every container then classifies `production`, the
conservative default. The Containers index and the two summary sections always
render their heading and table header even when they hold no rows, so the
document shape stays the same whatever the dependency mix.

### Package counts

A bullet list: the total, then one line per ecosystem (`npm`, `pypi`, `deb`,
`apk`, …) sorted by name, then four roll-up counts.

```text
**Package counts:**

- Total packages: 3616
- npm: 3502
- pypi: 114
- Production packages: 3100
- Development-only packages: 516
- Container packages: 0
- Unknown license: 502
```

Production and Development-only partition the total exactly, every package
one or the other; the exact partition predicate is placement, normatively
defined in [report-placement.md](./report-placement.md#counts). Container and
Unknown license are cross-cutting subtotals, not a
third slice of that partition: a package can also be counted in either, in
addition to its Production or Development-only bucket. Container counts every
package with at least one occurrence inside a scanned container; which
container each one came from, and whether that container is production or
development, is what the [Containers](#containers) section and its
per-container subsections show. Unknown license counts packages whose
[finding](../glossary.md#license-finding) resolved to no expression, or to one
made only of `LicenseRef-`/`DocumentRef-` references. An
[imprecise](../glossary.md#imprecise-family) finding is present, not unknown,
so it is excluded from this count. An application package that states a known
license beside a label the tool does not recognize is counted, because its whole
license is not known.

### The summary tables

The two summary sections, Production and Development-only, share five columns:

| Column | Contents |
| --- | --- |
| Name | the package name |
| Ecosystem | the [purl](../glossary.md#purl) type — `npm`, `pypi`, `deb`, … |
| Version | the package version |
| License | the [finding](../glossary.md#license-finding), see below |
| Used in | the [targets](../glossary.md#target) where the package is used, comma-joined |

The License column shows the full normalized SPDX expression when a finding
exists, the whole expression rather than one elected branch of an `OR`, and
canonicalized: the boolean-algebra simplification described below (reordering,
deduplication, absorption) applies to what this column displays, not only to
comparisons. The variations:

- A precise finding renders its canonicalized expression, for example
  `Apache-2.0 AND LGPL-3.0-or-later`; a registry declaring redundant noise like
  `(MIT OR Apache-2.0) AND (Apache-2.0 AND MIT)` renders as `Apache-2.0 AND MIT`,
  and a deprecated SPDX id renders in its current spelling (`LGPL-3.0` as
  `LGPL-3.0-only`, `GPL-2.0+` as `GPL-2.0-or-later`).
- A finding resolved from a known license name, such as `Apache License, Version
  2.0`, `GPLv3` or Debian's `Expat`, renders only its SPDX expression.
- An [imprecise](../glossary.md#imprecise-family) finding renders its family
  token plus a marker, for example `BSD (imprecise)` — a family token is not an
  expression and is never canonicalized.
- A finding with several parts renders all of them joined by `AND`, the precise
  one first: `MPL-2.0 AND GPL (imprecise)`. A precise part that offers a choice
  keeps its parentheses, as in `(Apache-2.0 OR MIT) AND BSD (imprecise)`.
- A family that a label only offers as a choice follows the license the package is
  judged on: `Apache-2.0 (imprecise alternative: BSD)` for `BSD or Apache 2.0`.
- A finding that recognized part of the license but not all of it appends the
  remainder to what is known, for example `MIT (+ tok, tok)`, so both the known
  obligation and the unrecognized labels stay visible.
- A package with no finding renders `unknown`, or, before annotation, the
  deduplicated raw [license claims](../glossary.md#license-claim) joined with
  commas, as-declared — there is no finding yet to canonicalize.

The raw, as-declared expression survives unchanged in the
[enrichment cache](#the-committed-sidecars). The
[CycloneDX export](#the-cyclonedx-export) carries the same canonical expression
as the License column whenever that is the package's whole license, and lists
the raw claims as named licenses when a family is part of it or none is known.
An application package with an unrecognized label is listed by its raw claims too.

Which packages row in these two tables versus a container's own subsection —
including a package that ships both ways — is placement, normatively defined
in [report-placement.md](./report-placement.md#section-placement); see
[Containers](#containers) below for the container-subsection shape. Lockfile-only
scans that were never enriched will show `unknown` in the License column;
that is correct pre-annotation behavior, not a defect.

A container occurrence's target takes the form `docker:<source>`: the
Dockerfile's repo-relative path for an image the tool built
(`docker:examples/docker-scan/Dockerfile`), or the image reference verbatim
for an `--image` scan (`docker:node:24-alpine`). The whole `docker:` prefix is
reserved for image occurrences: a workspace directory whose identity starts
with it fails the run loudly, so an application occurrence can never
impersonate an image one.

### Containers

Rendered as `## Containers`, immediately before Production dependencies,
regardless of whether the run used a policy. One row per analyzed container:

| Column | Contents |
| --- | --- |
| Container | the container's `docker:<source>` identity |
| Classification | `production` or `development` |
| Packages | how many packages that container's image scan found |

A container classifies `development`, a
[development container](../glossary.md#development-container), when a policy
[`[[docker.development]]`](policy.md#docker) entry's `source` glob matches its
identity; every other container classifies
`production`, the conservative default — a run with no policy, or with no
`[[docker.development]]` entries, marks every container production. Whether,
and how, this classification affects a package's verdict is classification,
normatively defined in
[dependency-classification.md](./dependency-classification.md).

Each classified half then carries one `### Container: docker:<source>`
subsection per container, right after that half's app table. A container's
subsection is its complete package inventory — every package with an occurrence
targeting that image, including one that also has an application occurrence
elsewhere. Each subsection splits into two four-column tables, in this order,
with no Used-in column since every row is already scoped to that one image:

| Table | Contents |
| --- | --- |
| **System packages** | packages on the OS package-manager allowlist (`deb`, `apk`, `rpm`, `alpm`) — base-image content |
| **Application packages** | everything else — a package an application layer installed into the image |

| Column | Contents |
| --- | --- |
| Name, Ecosystem, Version, License | as in the summary tables |

A table with no rows is omitted entirely, so a base-image-only container shows
just System packages and vice versa. Which container subsection(s) a package
rows in, including one present in several containers, is placement inventory
completeness — see
[report-placement.md](./report-placement.md#inventory-sections-placement-driven-complete--nothing-is-ever-dropped).
There is no standalone Docker section any more: every container package is
listed under Production or Development-only by that container's
classification.

### Policy verdicts

A self-contained gate report, rendered on a policy run only, before the copyleft
section so the blocking verdicts sit near the top.

It has two sub-sections:

- `### Blocking` is a table of every `fail` [verdict](../glossary.md#verdict).
  It has a row exactly when the [gate](../glossary.md#the-gate-check) fails.
  With no `fail`, the line `✅ No blocking policy violations.` stands in for
  the table.
- `### Warnings` covers every `warn` verdict, none of which fails the gate. A
  table has one row per warning, except for the copyleft of system packages,
  which the [system copyleft summary](#system-copyleft-summary) below it counts
  per container. With no `warn`, the sub-heading is omitted too.

In the Blocking and Warnings tables one row is one (purl, rule, reason) group with its targets
deduplicated and joined, and rows sort by rule, then package, then targets. A
package with a fail at one [occurrence](../glossary.md#occurrence) and a
warning at another gets one row in each table, and each row's Used-in cell
names only the occurrences its own verdicts decided. The columns:

| Column | Contents |
| --- | --- |
| Rule | the [policy lane](../glossary.md#policy-lanes) rule that decided the verdict |
| Name, Ecosystem, Version, License | as in the summary tables |
| Used in | the group's targets, deduplicated and sorted |
| Why | per-row [provenance](../glossary.md#dependency-provenance), see below |
| Reason | the verdict's reason string |

At the end of Warnings, the
[non-blocking summary](../glossary.md#non-blocking-summary) rolls the warnings up
by coarse category (copyleft, target, unknown, source-available, other) with a
count each. It counts verdicts, not rows. A parenthetical counts the warnings that `[dev_dependencies]` or
`[os_dependencies]` downgraded from a fail, and is omitted when none were.
The line ends by saying how many of them the system copyleft summary holds, when
it holds any. For example:

```text
_Non-blocking: 12 copyleft warning(s), 3 unknown warning(s) (4 dev-downgraded, 8 os-downgraded). Detailed under Warnings, 8 of them in the system copyleft summary._
```

The line is omitted when there are no warnings. `generate` and `check` also
print every warning on stderr as a `policy warn:` line.

No other section rows a `fail` or `warn` verdict. Where else a package listed
here keeps a row (its inventory table, its container subsection, Imprecise
licenses, Assessment conflicts) is placement, normatively defined in
[report-placement.md](./report-placement.md#invariants).

The Blocking table is also where the AGPL container escalation
(`default:agpl-container`) always surfaces, scoped to SYSTEM packages — the
verdict-level rule that keeps an AGPL obligation from being softened by
[`[os_dependencies]`](policy.md#os_dependencies) is
[dependency-classification.md](./dependency-classification.md)'s, not this
document's.

#### System copyleft summary

A base image brings dozens of GPL and LGPL packages, and under
`[os_dependencies] handling = "warn"` each gets the same warning. This table has
one row per container instead:

| Column | Contents |
| --- | --- |
| Container | the image's `docker:<source>` identity |
| Classification | `production` or `development`, as in the Containers index |
| System packages | how many of its system packages are counted here |
| Licenses | how many of them carry each copyleft SPDX id, an exception included; a package under two ids counts under each |
| Unrecognized labels | how many of them also declare a label the tool did not recognize as a license; the System packages table shows it as `(+ <label>)` |
| Source | where the distribution publishes the source of its packages, see below |

The names are in the container's System packages table, and every package still
has its own `policy warn:` line on stderr. Which warnings are counted here and
which keep a row is placement, normatively defined in
[report-placement.md](./report-placement.md#narrative-sections-verdict--or-finding-driven-deduped).

**Source** depends on the distribution and release the image scan recorded:

| Distribution | Address |
| --- | --- |
| Debian | `https://snapshot.debian.org/` |
| Ubuntu | `https://launchpad.net/ubuntu` |
| Alpine | the release's branch of `https://gitlab.alpinelinux.org/alpine/aports`; the repository itself for an edge release |
| any other, or none recorded | none |

`—` means that no counted package has a known address. A package has none when:

- its distribution is not in the table, as with every RPM-based one;
- the scan recorded no distribution, or one that contradicts the package's own;
- the recorded release is not a version number, as in `debian-sid`; Alpine edge
  releases are the exception;
- it is an Alpine package and the release is missing or has no minor version,
  because the address contains both numbers. Debian and Ubuntu have one address
  for all releases, so theirs is given even when no release is recorded.

When only some of the packages have no known address, the cell ends with their
number, as in `Debian 12: https://snapshot.debian.org/, none known for 3`.

The Alpine repository holds build recipes and patches. Each recipe names the
upstream archive it builds from.

The scan records the distribution of the image, not the repository each package
came from. The official nginx image, for example, is based on Debian and installs
nginx from the nginx project's own repository. The scan marks those packages as
Debian packages, but Debian does not publish the source of those builds. The line
under the table lists this among the things that are not checked.

When a GPL or LGPL package is counted, a paragraph states that distributing the
image requires making the corresponding source available. The report states this
duty and does not judge whether you meet it. The licence versions differ in how
the source may be provided:

- **GPL-3.0** (section 6) allows the source to be on a server that someone else
  runs, if you give clear directions to it. You stay responsible for the source
  being available for as long as the licence requires.
- **GPL-2.0** (section 3) asks for the source together with the binary, or from
  the same place when the binary is offered for download, or for a written offer
  valid for at least three years. Its text does not mention a third party's
  server.

This is a description of the licence texts, not legal advice.

### Copyleft and special notices

Rendered on a policy run only, and only when one of its three parts has an entry;
otherwise no heading renders at all. It holds notices, not verdict rows: a
copyleft `fail` or `warn` is in [Policy verdicts](#policy-verdicts) above.

When the policy suppresses any workspaces, the list of them comes first. These
are workspaces themselves distributed under a [copyleft](../glossary.md#copyleft)
licence, where in-family copyleft dependencies impose no extra obligation. Each
renders as `- <path> (<license>) — <description>`, sorted by path. With no
suppressed workspaces the list is omitted.

Then, when a container system package's AGPL obligation was accepted via
[`[[compatible]]`](policy.md#compatible), or demoted to `ok` by a declared
`network = false`, a bullet list of those acceptances, each naming the rule and
its reason. A package that fails at another occurrence is left out of it; its
fail is in the Blocking table.

Last, **System copyleft accepted by policy** counts the other copyleft system
packages that `[[compatible]]` entries accept, one row per container, so that the
policy's acceptances can be audited. It has the columns of the
[system copyleft summary](#system-copyleft-summary) plus two:

| Column | Contents |
| --- | --- |
| Unassessed references | how many of the packages have a license that requires a license reference (`LicenseRef-…`) the tool cannot assess, or offers one as an alternative that is not denied; each still counts under its copyleft ids or family |
| Rationale | how many packages were accepted for each [`rationale`](policy.md#compatible) |

A package whose license is known only by its family counts under the wording of
the System packages table, such as `GPL (imprecise)`. A package
with an AGPL obligation is not counted here; the notices above are for those.

An acceptance is not a warning, so nothing here is in the non-blocking
summary. It does not remove the source duty either, so the same paragraph follows
the table, and so does the line on what is not checked.

Which packages land in each part is placement, normatively defined in
[report-placement.md](./report-placement.md#narrative-sections-verdict--or-finding-driven-deduped).

### Target compatibility

Rendered only on a policy run whose `[target]` table activates the
compatibility lane, and only when the lane held at least one occurrence for
internal use; otherwise no heading renders at all. A `target:boundary`,
`target:unknown-pair`, or `target:incompatible` verdict, `warn` or `fail`, rows
in [Policy verdicts](#policy-verdicts) instead. See
[policy.md#target](policy.md#target) for the profile shape and
[dependency-classification.md](./dependency-classification.md) for how a
verdict lands in one of the lane's five outcomes.

The section is a "held for internal use" bullet list, `- <name>@<version> in
<target> - <reason>`, one bullet per `target:internal-use` (status `ok`)
verdict: a copyleft or AGPL obligation the usage profile takes out of scope.
The distinct rule id and this dedicated list keep the exposure visible - never
a silent `ok` - for the day the profile's `distribution` or `network` flag
flips back. A fail at another occurrence of the same package never removes a
bullet. Which verdicts land here is placement, normatively defined in
[report-placement.md](./report-placement.md#narrative-sections-verdict--or-finding-driven-deduped).

### Assessment conflicts

Rendered whenever any package carries a conflict marker, from either of two
independent triggers: a disagreement between the in-depth ScanCode assessment
and the declared or registry quick check, or a cross-image license-claim
divergence — two or more docker occurrences of the same purl declaring
different licenses. Finding-level, like Imprecise
licenses in the section table above: it renders whether or not the run used a
policy, unlike Policy verdicts and Copyleft and special notices. The
section, and each trigger's own sub-table below, is omitted entirely, not
rendered empty, when no package carries that kind of marker.

**ScanCode assessment vs quick check** — a row states, for one package:

| Column | Contents |
| --- | --- |
| Package | the package name |
| In-depth (ScanCode) | the ScanCode-detected value, canonicalized: a precise SPDX expression, or the bare family token when the assessment itself is imprecise |
| Quick check | the disagreeing declared/registry signal member(s), comma-joined |
| Used in | every target the package occurs in |

**Cross-image license claims** — a row states, for one package, every
diverging docker occurrence and that image's own declared claims:

| Column | Contents |
| --- | --- |
| Package | the package name |
| Claims by image | every docker occurrence, semicolon-joined as `<target>: <claims>`; an occurrence that declared no claim at all reads `(no declared license)` |

A row needs two images whose own claim sets differ. An image that declared no
license for the package does not by itself disagree with one that did; it is
listed as `(no declared license)` when two other images disagree. Claims compare
by license value, not by CycloneDX shape: `MIT` given as a license id, a license
name, or an expression is the same claim. The per-image claims come from a format-3 `docker.sbom.json`. A format-2 file, written by
earlier versions, holds one combined claim list per package that every image
reads, so it never reaches this sub-table; the next `generate-docker-sbom` run
rewrites it as format 3 ([cli.md](./cli.md#generate-docker-sbom)).

Every comparison this report and the policy gate make — ScanCode vs quick
check, the cross-image claim sets, and a `[[clarify]]` entry against its
recorded `detected` values ([policy.md#clarify](./policy.md#clarify)) — canonicalizes
the boolean-algebra structure on every side before deciding agreement,
divergence, or staleness, so a spelling-only reordering (`MIT AND CC0-1.0`
read back as `CC0-1.0 AND MIT`) never manufactures a marker or reopens a
decision by itself. The Quick check and Claims by image columns above are the
deliberate exception to the License column's own canonicalized display: they
quote disagreeing sources and still render each claim's as-observed spelling,
never canonicalized — canonicalization governs the decision here, never what
these two columns show. A conflicted package's own inventory row above still
renders its License cell canonicalized, same as every other row.

Which packages carry a marker is placement, normatively defined in
[report-placement.md](./report-placement.md#narrative-sections-verdict--or-finding-driven-deduped).
On a policy run, a conflicted package also fails — as a `conflict:scancode`
or `conflict:cross-image-claims` row depending on the trigger — in
[the Blocking table](#policy-verdicts) above — the one case exempt
from that section's usual dedup against the narrative sections, since a
conflict is always a fail
([report-placement.md](./report-placement.md#invariants)). The conflict
clears, and the row disappears on the next run, once a
[`[[clarify]]`](policy.md#clarify) override decides the finding; see
[Correct a wrongly-detected or imprecise licence](../guides/writing-policy.md#correct-a-wrongly-detected-or-imprecise-licence).

### The Why column

The Why column carries [dependency provenance](../glossary.md#dependency-provenance)
for one row, folded over the same target set the row's Used-in cell names. Its
value is one of:

- `direct` — the package is a direct dependency in every one of those targets.
- An introducer chain, for example `pkg:npm/a@1 → pkg:npm/b@2 → pkg:npm/c@3`.
  The package is transitive, and this is the path that pulled it in. Long chains
  and wide multi-parent sets are truncated with a stable `(+N more)`.
- `—` — provenance is unknown for these targets. This is the
  [honest residual](../glossary.md#honest-residual): an em dash rather than a
  guess. Provenance is available for npm and Python; Terraform, Docker OS, and
  Bun show `—`.

### Cell escaping

Every value drawn from SBOM data or the policy file is escaped before it lands
in a cell, so a package name or licence string can never break the table or
forge Markdown structure. Pipes, backticks, and brackets are backslash-escaped;
angle brackets become HTML entities; any line break collapses to a space. A
policy-supplied title and preamble are the deliberate exception: they are author
prose, rendered as written.

## THIRD_PARTY_NOTICES.md

The attribution companion. The same header and regenerate command lead it,
followed by a paragraph explaining its grouped layout. Attribution is grouped to
keep the file small, roughly half a megabyte to a megabyte at repository scale,
rather than the several megabytes that repeating each licence text verbatim
would cost. For which packages land in each part and why, see
[notices-placement.md](./notices-placement.md).

It has three parts, in order.

**Package attributions** (`## Package attributions`) — one `###` section per
package that has something concrete to attribute: extracted copyright lines, a
`NOTICE` file's contents, an author, or a verbatim licence text for a package
with no standard SPDX licence. Each section names the package as `name@version`,
states its licence, and then renders what it has. A package with nothing
concrete to attribute gets no section, an empty result rather than a fabricated
copyright. When no copyright line was found but an author is known, the author
appears as `Author: …`, which is an attribution and not a copyright claim.
`NOTICE` contents and verbatim texts render inside fenced code blocks whose fence
is computed long enough that the content cannot close it early.

**Packages with unknown licenses** (`## Packages with unknown licenses`) — a
list of every package whose licence could not be determined, each with no text
and a note saying so, then of every package known only in part, each with its
known licence and the labels that were not recognized. Omitted when there are
none.

**License texts** (`## License texts`) — the canonical appendix: one `###` entry
per SPDX identifier referenced by any normalized expression in the inventory,
sorted. Each entry carries the canonical SPDX licence text from the pinned
`spdx-license-list` data, followed by the marker
`(canonical SPDX text — package-specific copyright not located)` so that every
fallback to canonical text is auditable rather than silent. A referenced
identifier with no canonical text available, and any SPDX licence exception, are
each flagged with a line directing the reader to the package's own licence
files.

## The CycloneDX export

Written only when you pass `--cyclonedx <path>`. It is a [CycloneDX](../glossary.md#cyclonedx)
1.6 JSON document of the merged, policy-annotated inventory: the same model the
Markdown is rendered from, in the machine-readable interchange format.

The document is minimal by intent. The top level carries `bomFormat`,
`specVersion` (`"1.6"`), `version`, a `metadata.tools` block naming
`licenses-tool`, and the `components` array. It omits `serialNumber` and
`metadata.timestamp`, the two fields that would otherwise change on every run, so
a regenerated export is byte-identical and `check` can still compare it. Both
omissions are schema-valid: CycloneDX 1.6 makes those fields optional.

Each component is a `library` with `type`, `name`, `version`, `purl`, and a
`bom-ref` equal to the purl. Two optional keys follow when they have content:

`licenses` carries the finding. A normalized expression emits a single
expression entry, `[{ "expression": "MIT OR Apache-2.0" }]`. When there is no
expression for the package's whole license, as with an
[imprecise family](../glossary.md#imprecise-family), a family offered as an
alternative, or an application package with an unrecognized label, the raw
[license claims](../glossary.md#license-claim) emit named entries, `{ "license": { "name": "Public Domain" } }`.
A package with neither
omits the key. CycloneDX 1.6 allows either named entries or one expression entry,
never both, so the unrecognized labels (the Markdown's `(+ …)` suffix) are
carried by the form that fits: beside the expression of a system package, each
becomes a `licenses-tool:unrecognized-license` property; without an expression, each
is a named entry like every other claim. A name is emitted
once, and the entries are sorted by name.

`properties` carries provenance and verdicts as `{name, value}` pairs. CycloneDX
allows duplicate property names, which is how one package records several
occurrences cleanly. The per-component property names:

| Property name | Value | Emitted |
| --- | --- | --- |
| `licenses-tool:used-in` | a target | once per [occurrence](../glossary.md#occurrence) |
| `licenses-tool:scope:<target>` | `dev` or `prod` | once per occurrence |
| `licenses-tool:unrecognized-license` | a system package's label that is not recognized as a license | once per token, only beside an expression |
| `licenses-tool:verdict:<target>` | the verdict status (`ok`, `warn`, `fail`, `suppressed`) | once per matching verdict, policy runs only |
| `licenses-tool:rule:<target>` | the [policy lane](../glossary.md#policy-lanes) rule | once per matching verdict, policy runs only |

`licenses-tool:scope:<target>` follows the same partition as the Markdown's
Production and Development-only sections: an occurrence in a
[development container](../glossary.md#development-container) is `dev`, a
system package included, and outside
containers an occurrence is `dev` when it is a development dependency. It
describes placement, not gating: a system package in a development container
reads `dev` here while its verdict still comes from `[os_dependencies]`.

`licenses-tool:rule:<target>` carries whatever rule id decided the verdict,
unfiltered — a target-compatibility lane verdict (`target:ok`,
`target:incompatible`, `target:boundary`, `target:unknown-pair`,
`target:internal-use`) surfaces here exactly like `default:copyleft` or a
`compatible[i]` acceptance would; there is no separate export surface for
the target lane.

The determinism guarantees: components are sorted by purl; the JSON is indented
two spaces with exactly one trailing newline; `JSON.stringify` is the only
encoder, so the output is LF-only and no hand-built string fragment can drift.
Top-level keys are emitted in a fixed order rather than alphabetized, so
`bomFormat` is first.

```jsonc
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "metadata": { "tools": { "components": [{ "type": "application", "name": "licenses-tool" }] } },
  "components": [
    {
      "type": "library",
      "name": "expr-pkg",
      "version": "3.0.0",
      "purl": "pkg:npm/expr-pkg@3.0.0",
      "bom-ref": "pkg:npm/expr-pkg@3.0.0",
      "licenses": [{ "expression": "MIT OR Apache-2.0" }],
      "properties": [
        { "name": "licenses-tool:used-in", "value": "apps/a" },
        { "name": "licenses-tool:scope:apps/a", "value": "prod" }
      ]
    }
  ]
}
```

## The committed sidecars

Two JSON files are committed to the repository alongside the inventory. Both
follow the same determinism contract (sorted keys, two-space indent, LF, a
trailing newline, no timestamp), so they diff cleanly and `check` can compare
them byte-for-byte.

`.sbomlet.cache/licenses.cache.json` records the licences fetched from registries during
[enrichment](../glossary.md#enrichment-and-the-enrichment-cache). It is keyed by
the verbatim purl and committed on purpose, not gitignored, because it lets
[`check`](../glossary.md#the-gate-check) run with no network. `generate` reads
it, fetches on a miss, and writes the results back, including negative entries,
so a package known to have no registry licence is never re-fetched. `check` only
reads it. Each entry records the raw registry licence string (or null), which
registry answered, and whether the package is resolvable. `generate` writes the
file on every run, even when nothing needed enriching; the bytes change only
when a fetch resolves a new licence, so a warm run rewrites identical bytes.

`.sbomlet.cache/docker.sbom.json` is the Docker image package inventory, the
[`scope:os`](../glossary.md#scope-app-and-os) merge input. It holds the full
contents of each scanned image: every component the image carries, OS and
application packages alike. It is a minimal
CycloneDX-shaped document holding `bomFormat`, `specVersion`, `formatVersion`,
`components`, and a `dockerImages` array, and nothing else. This version writes
format 3 and reads formats 2 and 3. In format 3, each component carries an
`images` list naming the scanned image(s) it was found in, and
`licensesByImage`, the license claims syft found for it in each of those images,
keyed by image (an empty list for an image that carried none). A file without
`formatVersion`, or with `formatVersion` 2, is format 2, written by earlier
versions, with one combined `licenses` list per component instead; it is still
read, and the next scan rewrites it. Each `dockerImages` entry pins a
scanned image to its content digest (empty for a locally built, never-pushed
image, which has none) and records its `source` — the Dockerfile's repo-relative
path for a built image, the reference as requested for an `--image` scan —
which is where the Used-in targets `docker:<source>` come from. It
is **not** written by `generate`. It is produced by the docker scan
(`task sbomlet:generate DOCKER=1`, driving the `generate-docker-sbom` subcommand, the
only path in the tool that touches Docker or syft) — by hand over named
Dockerfiles or images, or by CI discovering and building each of the repository's
Dockerfiles — and committed separately from `generate`'s own outputs. `generate`
and `check` never run Docker; they read these committed bytes as one more merge
input. The digest pin is why a pulled image carries no timestamp: it is identified
by content, which is stable.

```sh
# Maintainer-only: scan named images, write the OS sidecar, and regenerate
task sbomlet:generate DOCKER=1 IMAGES="postgres:18 nginx:stable-alpine"
```

## Related

- [Getting started](../getting-started.md) — a first run that produces these files.
- [Dependency classification](./dependency-classification.md) — how a package
  gets its scope and verdict.
- [Report placement](./report-placement.md) — which section a scope and
  verdict route a package to.
- [Glossary](../glossary.md) — the terms used throughout this page.
- [Data model](../explanation/data-model.md) — the in-memory model these
  artifacts are rendered from.
- [Data flow](../explanation/data-flow.md) — where rendering sits in the
  pipeline, after merge, enrich, and normalize.
