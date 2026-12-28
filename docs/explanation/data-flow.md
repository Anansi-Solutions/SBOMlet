# Data flow

This page is for a contributor, someone changing the tool itself. It follows one
dependency from a raw lockfile entry to a rendered table row and a CI exit code,
names the transformation each stage performs, and explains why the chain stays
deterministic enough to be byte-compared as a gate.

For the module map, see [`architecture.md`](architecture.md); for the shape of
each in-flight type, [`data-model.md`](data-model.md); for the design rules the
flow upholds, [`design-principles.md`](design-principles.md). To run the
commands rather than read about them, see [`getting-started.md`](../getting-started.md)
and the [README](../../README.md). Domain terms link to the
[glossary](../glossary.md) on first use.

## One pipeline, two ends

`generate` and [`check`](../glossary.md#the-gate-check)
run the same pipeline core, `buildOutputs`. That core renders every output as a
string in memory and never writes a file. The two commands differ only at the
ends. `generate` takes the rendered strings and writes them to disk. `check`
reads the committed files and byte-compares them against the same in-memory
strings, writing nothing.

The write lives in the command, not the core, and that is what makes the gate
trustworthy. Both sides of a `check` comparison come from one `buildOutputs`
call, so the in-memory string is exactly what `generate` would write. There is
no regenerate-then-compare window in which the two could drift, and `check` can
never overwrite the file it is gating on.

Source: `pipeline/pipeline.ts` (`buildOutputs`, `runGenerate`), `gate/check.ts`.

```mermaid
flowchart TD
    subgraph CLI["src/cli.ts — owns process exit codes"]
        GEN["generate"]
        CHK["check"]
        DOCK["generate-docker-sbom<br/>(the only subcommand that touches docker/syft)"]
    end

    subgraph CORE["buildOutputs — write-free pipeline core (src/pipeline/pipeline.ts)"]
        direction TB
        S1["1. DISCOVER targets<br/>src/targets/discover.ts → src/pipeline/targets.ts"]
        S2["2. COLLECT per target<br/>collector registry → raw CycloneDX docs<br/>(CollectedSbom[])"]
        S2b["+ committed .sbomlet.cache/docker.sbom.json<br/>read as scope:&quot;os&quot; merge input"]
        S3["3. MERGE purl-keyed<br/>src/merge/merge.ts → CanonicalDependencies"]
        S4["4. ENRICH unknowns<br/>src/enrich/enrich.ts (cache; fetch only in generate)"]
        S4a["5. ASSESS with ScanCode<br/>src/enrich/assess.ts (replay memo; scan only on generate --intensive)"]
        S5["6. NORMALIZE + annotate<br/>src/findings/annotate.ts → finding per package"]
        S6["7. EVALUATE policy<br/>src/policy/engine/evaluate.ts → Verdict[]"]
        S7["8. RENDER in memory<br/>markdown.ts + notices.ts + cyclonedx.ts"]
        S1 --> S2 --> S2b --> S3 --> S4 --> S4a --> S5 --> S6 --> S7
    end

    GEN -->|mode: generate| CORE
    CHK -->|mode: check| CORE
    DOCK -.writes.-> OSF[".sbomlet.cache/docker.sbom.json<br/>(committed)"]
    OSF -.read by.-> S2b

    CORE -->|generate: writeFileSync| OUT["always: THIRD_PARTY_LICENSES.md + THIRD_PARTY_NOTICES.md<br/>.sbomlet.cache/licenses.cache.json (always)<br/>*.cdx.json (only with --cyclonedx)<br/>dump JSON (only with --dump-model)"]
    CORE -->|check: byte-compare| CMP{committed == rendered?}
    CMP -->|all match, no fail verdict| E0["exit 0"]
    CMP -->|≥1 fail verdict| E1["exit 1"]
    CMP -->|stale/missing output<br/>or unenriched unknown| E2["exit 2"]
    CLI -->|throw: bad flags, invalid policy, scan failure| E3["exit 3+"]
```

## The stages

Each stage takes the previous stage's product and rewrites it. The table below
lists the stages; the sections after it walk each row.

| Stage | Input | Output | Module |
| --- | --- | --- | --- |
| Discover | repo root | sorted `DiscoveredTarget[]` | `targets/discover.ts` |
| Collect | one target (one-or-many scan units for an expanded Yarn workspace) | raw CycloneDX (`CollectedSbom`) | `collectors/` via `registry.ts` |
| Merge | `CollectedSbom[]` | `CanonicalDependencies` | `merge/merge.ts` |
| Enrich | model + committed cache | model with registry claims appended | `enrich/enrich.ts` |
| Assess | model + committed ScanCode memo | model with ScanCode claims appended | `enrich/assess.ts` |
| Normalize | claims per package | a `LicenseFinding` per package | `findings/annotate.ts`, `normalize/label/` |
| Evaluate | annotated model + policy | `Verdict[]` (per package × occurrence) | `policy/engine/evaluate.ts` |
| Render | annotated model + verdicts | Markdown / notices / CycloneDX bytes | `render/` |

### Discover

The default mode walks the repository root and emits one
[`DiscoveredTarget`](../glossary.md#target) per recognized lockfile. The
recognized set is a closed list — `yarn.lock`, `package-lock.json`,
`pnpm-lock.yaml`, `bun.lock`, `poetry.lock`, `uv.lock`, `packages.lock.json`,
`maven.sbom.json`, `.terraform.lock.hcl` — each mapped to one ecosystem. When
several JS lockfiles sit in the same directory, a fixed precedence
(`bun > pnpm > yarn > npm`) picks one. Single-target mode (`--target`) wraps
one resolved directory as a yarn target so it flows through the identical loop.

Targets are scanned sequentially in sorted identity order. This is the first
thing the determinism contract depends on: the order in which targets feed the
[merge](../glossary.md#merge) is fixed before any file is read.

Source: `targets/discover.ts`, `pipeline/targets.ts`.

### Collect

The loop dispatches each target through the
[collector](../glossary.md#collector) registry, a map from lockfile kind to
collector. Adding an ecosystem is one registration, never a new branch in the
loop. Each collector drives a standard
[generator](../glossary.md#generator), or parses the lockfile in process, and
returns a [CycloneDX](../glossary.md#cyclonedx) document. The tool does not
produce license data of its own; it runs the tools that produce it.

The registry holds the per-ecosystem choices:

| Kind | What runs |
| --- | --- |
| yarn | A Yarn 4+ lockfile uses the dual-run yarn-plugin-cyclonedx adapter (a full SBOM plus a `--production` SBOM); an older, empty, or unparseable lockfile falls back to cdxgen. |
| npm, pnpm, uv | cdxgen. |
| bun | An in-process `bun.lock` parser — no upstream generator preserves `bun.lock` identity. |
| poetry | cdxgen for the inventory, with dev/prod scope derived from the `poetry.lock` group arrays because cdxgen emits no poetry group markers. |
| nuget | An in-process `packages.lock.json` parser ([ADR-0022](adr/0022-dotnet-lockfile-in-process.md)) — every side-effect-free candidate reads the same lockfile and adds nothing to it. |
| maven | An in-process reader of the committed `maven.sbom.json` the consumer's own CI produces with the pinned `cyclonedx-maven-plugin` ([ADR-0023](adr/0023-maven-committed-sidecar.md)) — no candidate that avoids running Maven itself carries the same closure and license data. |
| terraform | An in-process collector reading `.terraform/modules/modules.json`. |

Before dispatch, a Yarn target whose lockfile declares workspace members expands
into one scan unit per member ([ADR-0020](adr/0020-yarn-workspace-scan-units.md)):
the loop reads the lockfile's own `resolution: "<name>@workspace:<path>"`
entries and runs the dual-run adapter once per unit, its working directory set
to that workspace's own directory, so each unit's `--production` run sees only
that workspace's own dependencies. A lockfile declaring only the root workspace
takes the single-scan path in the table above, unchanged.

Each collector returns a `CollectedSbom`: the raw parsed CycloneDX document
(treated as an untrusted shape), a forward-slash target identity, and optional
per-target signals. The signals are the production-purl set from the dual run,
the workspace member names to drop, the scope, and the per-purl
[dependency-provenance](../glossary.md#dependency-provenance) map.

That provenance map is the exception to know about. Only two lanes carry a graph
complete enough to populate it: the Yarn 4+ plugin lane, whose BOM is a
root-anchored dependency graph, and the poetry lane, which has `poetry.lock`
plus `pyproject.toml`. The cdxgen npm lane is not one of them; it emits no such
graph, so its packages show "—" in the "Why" column rather than an
[introducer](../glossary.md#dependency-provenance) chain. Every other source
leaves provenance absent.

The loop owns the `collecting <id> via <name>@<version>` line on stderr;
collectors never write stderr themselves. It also owns the coverage decision,
the one place that decides a lockfile has nothing to inventory. The distinction
it draws is deliberate. A legitimately empty lockfile (whitespace only, a
workspace-only `yarn.lock`, a `poetry.lock` with no package tables) is
skip-classified: the loop warns loudly and moves on. A non-empty lockfile that
nonetheless scans to zero components is the genuinely broken case, and it fails
loudly with a thrown coverage assertion (exit 3) rather than degrading to a quiet
skip that would hide an incomplete inventory.

After the collect loop, `buildOutputs` reads the committed `.sbomlet.cache/docker.sbom.json`,
if present, as a [scope `os`](../glossary.md#scope-app-and-os) merge input. This file
is never scanned per run. It is produced separately by the maintainer-only
`generate-docker-sbom` subcommand, the only path in the tool that touches a
docker daemon or syft. A missing file is the offline cache-miss equivalent: no
`os` entries, no docker, no syft. When the file is present it is size-gated
before any read, as a bound against a hostile committed artifact. It then fans
out to one merge input per scanned image, identified `docker:<source>`. With a
format-3 file each input carries the license claims syft found in that image, so
the merge can see images disagree; a format-2 file gives every input the
package's one combined claim list.

Source: `collectors/registry.ts`, `pipeline/targets.ts`, `pipeline/coverage.ts`
(`coverageSkipReason`, `classifyCoverage`), `pipeline/pipeline.ts`
(`readCommittedDockerSbom`).

### Merge

`mergeSboms` folds every `CollectedSbom` into one
[`CanonicalDependencies`](../glossary.md#package-entry), keyed by
[purl](../glossary.md#purl) verbatim, with URL-encoding intact, never the
`bom-ref`. The consumed subset of each component is narrowed by an arktype
boundary, and a malformed component is skipped rather than thrown on. That is the
same skip-rather-than-throw handling the tool uses everywhere it reads
third-party data. Nested components (a component's own `components` array) are
walked like top-level ones. In a Maven module's BOM (a `pkg:maven/` root purl),
a component with a group, name and version but no usable purl, such as a
`system`-scoped jar, is inventoried under a minted
`pkg:maven/<group>/<name>@<version>` purl, without a `?type=` qualifier since
its packaging is unknown.

A skipped component is never silent. The merge counts, per target, the components
it could not identify (no purl, no name, no version, a blank name or version, or a
malformed entry), and `buildOutputs` prints one stderr line per affected target
with the component count the target reported, the number inventoried, and the
skips by reason:

```text
warning: svc: counted 2 components, inventoried 1 (1 skipped: 1 without a purl)
```

The same line reports minted purls, as
`inventoried 2 (1 purl minted from group/name/version)`, even when nothing was
skipped.

The document's own root and first-party workspace members are deliberate
exclusions, not skips. The warning does not change the exit code.

For each surviving component it produces a
[`PackageEntry`](../glossary.md#package-entry) carrying the purl, name, version,
[occurrences](../glossary.md#occurrence), raw
[license claims](../glossary.md#license-claim), and scope. Four transformations
happen here:

- License claims read all three CycloneDX license shapes (expression, SPDX id,
  name) into claims tagged `source: "generator"`. Nothing is normalized yet;
  claims stay raw.
- Scope is decided per occurrence. When a production-purl set exists (the
  yarn-plugin or poetry lanes), membership in it is authoritative; otherwise
  cdxgen's property markers decide, with a guard so an optional-but-shipped
  binary does not vanish into the dev column.
- Occurrences record one entry per consuming target.
- The first-party skip keeps workspace and portal members out of the inventory,
  but only when both a name match and a second structural signal hold, so a name
  collision alone can never drop a real third-party package.

When the same purl appears across targets, the folds are written so order does
not matter. Occurrences union by target, with production winning a same-target
dev-flag clash. Claims union, deduped by their `(kind, source, raw)` triple. A
purl shared between an app input and an `os` input is reconciled app-wins, so a
real dependency is never demoted out of the policy gate. The package list is then
sorted by `(name, version, purl)`, the second determinism contributor.

Source: `merge/merge.ts` (`mergeSboms`, `packageEntryOf`, `mergeInto`,
`comparePackages`), `validate/sbom.ts`.

### Enrich

Some lockfiles record no license, and [enrichment](../glossary.md#enrichment-and-the-enrichment-cache)
fills those gaps from the package registry. It runs before normalization on
purpose, so an appended registry claim flows through the same normalizer as a
generator claim and the precedence between sources falls out for free.

`enrichUnknowns` finds every package whose current claims still resolve to
unknown and consults the committed `.sbomlet.cache/licenses.cache.json`. The behavior splits
by what the cache says and which mode is running:

| Situation | What happens |
| --- | --- |
| Cache hit, positive | Append a `source: "registry"` claim carrying the cached license. No network, either mode. |
| Cache hit, negative | The package stays unknown. No fetch. |
| Cache miss, `generate` | Fetch from PyPI, the npm packument, the NuGet registration API, or the GitHub License API for terraform providers; append the resolved claim and record it. The updated cache is written once at the end — the only enrichment write, gated on generate mode. |
| Cache miss, `check` | Never fetch, never write. The purl is returned as a stale unknown and the gate maps it to exit 2. |

A fetch failure in generate mode propagates loudly and records nothing, so a
transient outage can never be cached as a false "no license."

This is the offline contract in one stage. `check` regenerates fully from the
committed cache; a miss that would need the network is a
[staleness](../glossary.md#staleness) condition, not a network call.

Source: `enrich/enrich.ts` (`enrichUnknowns`, `needsEnrichment`).

### Assess

[ScanCode](https://github.com/aboutcode-org/scancode-toolkit) reads a package's
own source — its LICENSE files and manifests — far more accurately than a
declared field or a registry answer, so its reading is the senior one. It runs
as its own stage after enrichment, over the whole package set rather than only
the unknowns, and keeps a committed memo, `.sbomlet.cache/scancode.cache.json`,
separate from the enrichment cache so the two version independently.

The stage has two passes:

- Replay runs in both modes over every package. A package with a positive memo
  entry gains a `source: "scancode"` claim, plus the memo's copyright lines when
  it carries no attribution yet.
- Scan runs only on `generate --intensive`. It analyzes every package not already
  in the memo — a precisely-declared one too, since a second, deeper opinion is
  the point — for the npm and PyPI ecosystems whose sources are present in the
  install tree. A positive result is memoized with its elected expression; a scan
  that finds no license is memoized as a no-result so it is skipped next run. A
  package whose sources are absent is never memoized, so an entry always means the
  tree was analyzed.

`check` only ever replays; it never scans. An intensive `generate` and a later
offline `check` therefore produce byte-identical output, and a repository with no
memo file is untouched.

Whether a ScanCode claim becomes the finding or surfaces a conflict is decided in
the next stage. Where it agrees with the declared or registry claims the
assessment becomes the finding; where it disagrees the package fails the gate as a
`conflict:scancode` verdict a `[[clarify]]` can resolve.

Source: `enrich/assess.ts` (`assessPackages`, `scanFullSet`, `replayMemo`),
`enrich/scancode/`.

### Normalize

`annotateFindings` runs unconditionally, even with no policy loaded, and attaches
one [`LicenseFinding`](../glossary.md#license-finding) to every package,
including the packages with no claims at all. For each package it runs every raw
claim string through `readLabel`. A string over 500 characters is license text
rather than a name: it is unknown unless it is an SPDX expression, which may have
up to 5,000. A registry key in front of the name (`License :: OSI Approved ::`,
`license:`, `license=`, `SPDX-License-Identifier:`) is dropped. A label
that steps 1 and 2 below do not settle may end in a parenthetical (`MIT License
(MIT)`). When both halves name a license, the result is that license when they agree
and unknown when they do not; two halves that name the same imprecise family are
that family. A parenthetical that only qualifies the name (`GPL 2.0 (or later)`,
`BSD (3 clause)`) is read with it, if need be without a `license` that ends the
name (`BSD License (3-clause)`). A name followed by a web address (`MIT License:
https://opensource.org/licenses/MIT`) is read like a name and its
parenthetical. Otherwise `readLabel` tries, in order:

1. an exact SPDX parse, kept verbatim;
2. an exact lookup in the few names this project adds
   (`normalize/label/ownLicenseNames.ts`), for labels no other step resolves;
3. for a web address, the SPDX id or expression in its path on spdx.org,
   opensource.org or licenses.nuget.org, else the license of a listed page: the
   versioned Apache, Creative Commons and Eclipse pages in the names of the OSS
   Review Toolkit (ORT). Any other address is unknown;
4. an [imprecise-family](../glossary.md#imprecise-family) intercept, where a bare
   family label like `BSD`, `Apache`, or `GPL` is recorded faithfully as
   imprecise and never guessed into a precise SPDX id. A number written as a version
   after `BSD` (`BSD 2.0`, `BSD v2`) is not a clause count, so such a label is the
   BSD family;
5. precise-label and Debian shorthand fixups that no published name covers;
6. an exact lookup in SPDX's license ids and names, which ignores case, separators,
   words such as "the" and "version", and "GNU" before `GPL`, `LGPL` or `AGPL`. Here
   and in every other lookup by name, a comma or semicolon in the label must stand
   in the listed name too (`Intel, BSD` is not `Intel BSD`), except a comma before a
   version, `or later`, `only`, or an `and` or `or` inside the name;
7. the guards: a use restriction or a version range (`GPL (>= 2.0)`) is unknown, and
   a hedged family label (`BSD-like`) is imprecise. It is unknown when a word or mark
   such as `and`, `with`, `,` or `/` adds something to it, when it holds a listed
   name of a license outside the family (`CC0 BSD-like`), or when it has more than 40
   words;
8. the same lookup in the names ScanCode LicenseDB publishes, then in SPDX's names
   without their version (`CC0`) where 1.0 is the only one registered, then in the
   names ORT lists; a name the table leaves out on purpose
   (`normalize/label/excludedLicenseNames.ts`) is unknown, or the imprecise family it
   reads as;
9. for joined names (`normalize/label/joinedNames.ts`), each name on its own by the steps
   above. The word `or` joins them with `OR`; the word `and` and the marks `/`, `,`,
   `;` and `&` with `AND` (`MIT/Apache-2.0` is `Apache-2.0 AND MIT`). A name may be
   an imprecise family: `MIT/BSD` is MIT and the BSD family, two parts that both
   apply, and `BSD and GPL` is two families. A family beside `or` is recorded as an
   alternative: `MIT or BSD` is MIT, which could be BSD instead. A mark inside
   a web address, a comma before a version, `or later` or `only`, and the slash of
   `w/` join nothing. A listed name that holds a word or mark of these stays whole,
   whatever stands beside it (`Zlib and Libpng License/CC0` is `CC0-1.0 AND Zlib`):
   of all ways to put the parts together into names, the one with the fewest
   names is taken. One pair of parentheses around the whole label is removed
   first. The label is unknown when it uses `or` beside `and` or a mark between its
   names, offers only families (`BSD or GPL`), is a list cut off by dots
   (`MIT, GPL-2.0, ...`), joins more than eight names or holds more than sixteen parts,
   can be put together into different names equally well, or has a part that is unknown,
   has an exception that names no registered one (`GPL 2 with linking exception, CC0`), or
   holds only one of a pair of parentheses. The `and` and `or` of a part that is an SPDX
   expression count too, also those that simplifying it removes (`ISC/GPL-3.0 and MIT or
   MIT` is unknown);
10. for a `with` that is followed by exactly one name of a license or family, both sides
   as if joined by `and`: `Apache 2.0 with GPL` is Apache-2.0 and the GPL family. The
   text before the `with` is one name or several joined by `AND`. Anything more after the
   name (`BSD with GPL parts`) or a choice on either side leaves the label unknown;
11. otherwise unknown.

A label that states an exception (`GPL 2.0 with Classpath exception`) and is no
SPDX name skips step 8. The license before the `with` goes through the same
steps, and the exception is attached when the text after the `with` is the name of
one registered SPDX exception, word for word. Its version may follow a comma or
stand in parentheses (`with Classpath exception, version 2.0`). Text that holds the
listed name of a license is an exception only with the word `exception` or as an
exact SPDX id. Text that ends in `exception`, with or without a version, or is a
single word, but names no registered exception (`with linking exception`) leaves the
imprecise family of that license, or unknown where the license has no family, such
as MIT. In any other case only steps 9 and 10 can read the label (`GPL 2 with Classpath
exception, CC0` joins two licenses): when the text holds a comma, semicolon, colon,
parenthesis or full stop between words, holds the listed name of a license or family
but names no registered exception (`with OpenSSL exception`), or is anything else
(`with extra terms`). A license that no list holds cannot be seen: `GPL 2 with Foobar
exception` is the GPL family.

Step 4 applies the [honest-residual](../glossary.md#honest-residual) rule: the
tool surfaces "this is some BSD" as a visible gap rather than inventing a clause
it cannot see.

Combining a package's claims keeps partial knowledge honest. Distinct normalized
expressions AND-combine, since every asserted obligation applies. A family that
another claim names is kept beside them, and so is every further family: `MPL-2.0`
and `GPL` give a finding with both parts, in whichever order they come. A label that
states several parts counts as that many claims: `MPL-2.0 and GPL` gives the same. A
family that a label only offers, as in `MIT or BSD`, is no part: the finding is `MIT`,
with `BSD` in `alternativeFamilies` unless another claim requires `MIT` anyway. The
finding's `expression` is then empty, because it would state less than the whole
license. A family adds nothing when every alternative of the precise part holds a
license of it: `GPL-3.0-only` and `GPL` give `GPL-3.0-only`, while
`MIT OR GPL-2.0-only` and `GPL` stay two parts. A claim that is not recognized as a
license hides nothing that is known, and nothing that is known hides it: the known
parts are kept and the label is recorded beside them. The finding as a whole is then
unknown, with an empty `expression`, and the label is judged as an unknown license.
In the non-gating `os` scope the finding keeps the confidence and the `expression`
of its known parts, and the label is only shown.

The same pass applies the override chain — project
[`[[clarify]]`](../glossary.md#policy-lanes) entries first, then the shipped
tool-level built-in overrides — in precedence order. An override with a stated
precondition applies only while the package's observed signal still matches it; a
mismatch marks the finding stale so the engine fails loudly rather than silently
masking a relicense. The finding also records the pre-override expression and the
full set of per-claim expressions, which the deny lane consults so a denied
license can never be licensed back in by an override.

Each `PackageEntry` now carries a finding of confidence `exact`, `named`,
`imprecise`, or `none`.

Source: `findings/annotate.ts` (`annotateFindings`), `findings/claims.ts`
(`findingFromClaims`), `findings/overrides.ts`, `normalize/label/`,
`policy/engine/builtinOverrides.ts`.

### Evaluate

When a policy was loaded, `evaluate` produces one
[`Verdict`](../glossary.md#verdict) per package and occurrence. Provenance is
per-occurrence, so dev/prod and target context have to be decided per consuming
target. Each package is assessed once (parse its precise part, elect a branch,
flag [copyleft](../glossary.md#copyleft)), and then the
[policy lanes](../glossary.md#policy-lanes) are walked highest precedence first:

| Precedence | Lane | Result |
| --- | --- | --- |
| 0 | Deny — terminal | `fail`. Checks the combined expression, the pre-override expression, and every per-claim expression against the deny allowlists, plus name-mode rules. |
| 1 | Stale override | `fail`. |
| 2 | Compatible package (exact name, optional pinned version) | `ok`. |
| 3 | Compatible license (`spdx-satisfies` against the allowlist) | `ok`. |
| 4 | Workspace copyleft suppression | `suppressed`. |
| 5 | Defaults | copyleft → `fail`; imprecise → `warn`; unknown → the policy's unknown handling; otherwise `ok`. |

A package with several license parts, such as `MPL-2.0` and a bare `GPL`, gets
one verdict per part below the package-level lanes (0 to 2, invalid
justifications and assessment conflicts). The most severe one decides, and its
reason names every part. A license rule therefore accepts only the license it
names, never a family beside it.

Two of these lanes carry safety properties that the rest of the gate relies on,
so they are stated here as rules rather than left as table cells.

Deny sits at precedence 0 and returns before any accept lever and before the
stale lane. A [source-available](../glossary.md#source-available) license like
BUSL, SSPL, or Elastic therefore cannot silently pass: it cannot be allowed by a
compatible rule, suppressed by a workspace, or licensed back in by an override.
It is denied when it cannot elect out of the deny set, so an `X OR MIT` finding
does not escape a deny on `X` by electing MIT.

Workspace [suppression](../glossary.md#policy-lanes) needs more than a path
match. The workspace's own license must be able to absorb the copyleft licence,
read directionally from the OSADL compatibility matrix, before copyleft inside
it stops being flagged; a path alone is never enough.

A would-be default `fail` — copyleft, or unknown when the policy fails on
unknown — passes through two scope downgrades before it is final. The `os`
downgrade is keyed on the package being `os` scope: under `[os_dependencies]`,
expected base-image copyleft like glibc's LGPL warns rather than fails. The dev
downgrade is keyed strictly on the occurrence being development-only: under
`[dev_dependencies]`, a dev-only would-be-fail downgrades. A production
occurrence is returned unchanged, so a shipped copyleft or unknown can never be
downgraded by the dev lane. Because deny is terminal and returns before these
downgrades run, a denied package fails regardless of scope.

Verdicts are sorted by `(purl, occurrence target)`, another determinism
contributor.

Source: `policy/engine/evaluate.ts` (`evaluate`, `assessPackage`, `verdictFor`,
`strictestPartVerdict`, `firstDeny`, `applyScopeDowngrades`, `applyOsScope`,
`applyDevScope`),
`policy/engine/deny.ts`.

### Render

`buildOutputs` renders every configured output as a string. The renderers are
pure functions, model and verdicts in, exact bytes out, and each owns its format
completely.

`renderMarkdown` produces `THIRD_PARTY_LICENSES.md` in a locked order: the H1,
the dateless auto-generated header, an optional author preamble, the policy
pointer line on a policy run, the package counts, the policy verdicts,
the copyleft section when it has an entry, the imprecise-licenses review section, and finally
the summary tables split into Production, Development-only, and Docker image
packages. Each table carries `Name`, `Ecosystem`, `Version`, `License`, and `Used in`;
the two verdict tables add a `Why` column carrying per-row
[provenance](../glossary.md#dependency-provenance) — `direct`, an introducer
chain like `a → b → c`, or the "—" residual when the source carried no usable
graph. Every interpolated value routes through an escape against Markdown
injection.

`renderNotices` produces `THIRD_PARTY_NOTICES.md`: per-package attribution
sections plus a canonical license-text appendix, one text per referenced SPDX id,
from the pinned license-list data. It is always written.

`renderCyclonedx` produces the [CycloneDX](../glossary.md#cyclonedx) 1.6 export
when `--cyclonedx` is set: components purl-sorted, each carrying namespaced
per-occurrence properties — a `used-in` and a `scope` per occurrence, and a
`verdict`/`rule` pair per matching verdict when verdicts are present. It omits the
document serial number and the metadata timestamp so the export is deterministic
and schema-valid by construction.

A `Verdict` reaches the Markdown in three ways. A `fail` or `warn` verdict is
grouped by `(purl, rule, reason)` into one row of the Blocking or the Warnings
table respectively, where the "Used in" and "Why" cells name only that row's
occurrences. The exception is the routine copyleft of a system package, which the
[system copyleft summary](../glossary.md#system-copyleft-summary) counts in its
container's row instead. Every `warn` verdict is also counted in the non-blocking
summary. An `ok` verdict renders only when it
records a decision a reader must keep seeing: an accepted copyleft system
package in the copyleft section, or a `target:internal-use` hold in the
target-compatibility section. Every other `ok` verdict, and every `suppressed`
one, gates nothing and appears only in the CycloneDX per-occurrence properties.

Source: `render/markdown.ts` (`renderMarkdown`, `whyCellOf`,
`policyVerdictsSectionLines`, `escapeCell`), `render/notices.ts`,
`render/cyclonedx.ts`.

## How a check run ends

`runCheck` takes the in-memory render and turns it into an exit code in three
steps. It reads each committed output once, normalizes CRLF to LF on the
committed text only (the in-memory render is LF by construction), and
byte-compares. A file that differs, or is missing or unreadable, is recorded as
stale; a never-generated output is stale by definition. It then records every
stale unknown the committed cache could not satisfy offline. Finally it counts
the `fail` verdicts; warn, suppressed, and ok never gate.

`exitCodeFor` is the only producer of exit codes 1 and 2, and the order encodes
which problem matters more:

```
violations > 0          → exit 1   (a fail verdict outranks staleness)
else staleFiles.length  → exit 2   (stale or missing committed output / cache)
else                    → exit 0   (clean)
```

Exit 3 and above come only from a thrown exception in `main`: an unknown
subcommand, conflicting flags, an invalid policy file printed verbatim, a scan
failure, or `--dump-model` passed to `check`. An exception can therefore never
masquerade as a clean or merely-stale result.

Source: `gate/check.ts` (`runCheck`, `exitCodeFor`), `cli.ts`.

## Determinism, end to end

Determinism is a prerequisite of the gate. If the same inputs could produce
different bytes, a byte-compare would mean nothing. The chain holds it at every
stage, and the pieces are small:

- One string comparator. `compareCodeUnits` orders by UTF-16 code unit, which is
  platform-invariant. Locale-aware comparison depends on ICU and would silently
  differ across Windows and Linux. The same comparator drives the package sort,
  the verdict sort, every table's row order, and the sorted-key JSON serializer.
- Sorted keys. The on-disk JSON — the dump model, the enrichment cache, the
  ScanCode memo, the docker SBOM — is serialized with sorted object keys,
  two-space indent, and a trailing newline. The CycloneDX emitter keeps its
  top-level keys in spec order on purpose but sorts components by purl.
- LF only. Every renderer joins with literal `"\n"`, never the platform line
  ending, and the JSON serializer never emits a carriage return, so the output is
  LF-only by construction. Evidence texts are normalized to LF at intake.
- No timestamps. Nothing the tool writes carries a timestamp; a timestamp would
  change on every run, so `check` could never tell a real change from the clock
  ticking. The Markdown header names the regenerate command in place of a date,
  the CycloneDX export drops the serial number and metadata timestamp, and the
  docker SBOM pins each image by content digest rather than scan time.
- Fixed input order. Targets scan in sorted identity order and the docker `os`
  input is appended last, so the merge order is fixed; the same-target occurrence
  folds are order-independent by design.
- `check` is offline. It forces check mode, so enrichment reads the committed
  cache and never fetches, the ScanCode memo is replayed rather than scanned,
  and the committed docker SBOM is read rather than scanned. Nothing about a
  `check` run reaches the network.

An end-to-end test asserts the result: generating twice from the same inputs
yields byte-identical documents. That identity is what `check` relies on. It
regenerates in memory, and a mismatch against the committed bytes is the
staleness signal that becomes exit 2.

Source: `model/dependencies.ts` (`compareCodeUnits`, `toSortedJson`,
`sortedKeyReplacer`), `render/`, `pipeline/pipeline.ts`.
