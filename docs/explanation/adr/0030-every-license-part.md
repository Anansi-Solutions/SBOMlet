# ADR-0030: Keep every license part a package states, and judge it on the strictest

- **Status:** Accepted
- **Date:** 2026-12-28

## Context and problem

The sources of one package often state different things: the manifest says
`MPL-2.0`, the registry says `GPL` without a version. The first is a precise SPDX
license, the second only a family. A license finding could hold one or the other,
so combining the claims dropped a part. `MPL-2.0` with `GPL` became `MPL-2.0`,
and a policy entry accepting MPL-2.0 then passed the package although nobody had
looked at the GPL. `GPL-2.0-only` with `AGPL` lost the AGPL, and with two
families the one kept depended on the order of the claims. A label that no list
recognizes hid everything beside it: `GPL-3.0-only` with `Custom License` was
unknown, a warning by default, although `GPL-3.0-only` alone fails.

## Decision drivers

- A license that a source states must not disappear before the report.
- The same claims must give the same result in every order.
- A family is not an SPDX license, so it must never enter an SPDX expression.

## Considered options

1. **Treat a mixed package as unknown.** Nothing passes by mistake, but the
   report hides what is known.
2. **Write the family into the expression as a `LicenseRef-`.** One field is
   enough, but the CycloneDX file would then state a reference no source made.
3. **Keep the expression as it was and add the families beside it.** Every reader
   of the expression has to remember that it may be incomplete.
4. **Leave the expression empty when a family applies, and hold the precise part
   and the families in fields of their own — chosen.**

## Decision

A finding keeps the precise licenses, joined by `AND`, and every family they do
not cover. With both, `expression` stays empty and the precise licenses are in
`preciseExpression`, so an `expression` that is set never leaves out a family.
`conjunctionOf` returns both parts to the policy engine and the renderers.

The precise side covers a family when every alternative it offers holds a
license of that family. `GPL` beside `GPL-3.0-only` is one license stated twice,
once less precisely, so the finding is `GPL-3.0-only`. `GPL-2.0-only OR
GPL-3.0-only` covers a bare `GPL` too. `MIT OR GPL-2.0-only` does not: one
source says GPL, the other offers a way out of it, and electing MIT would pass a
package that one of its sources calls GPL. An LGPL or AGPL license does not
belong to the GPL family, nor a GPL license to theirs. Without this rule, the
very common pair of a precise id from one source and the bare family name from
another, such as `BSD-3-Clause` beside a registry's "BSD License" tag, would ask
for a review of a license that no one could name, and an entry accepting
`GPL-3.0-only` would stop working as soon as a second source said `GPL`.

One label can state several parts too: `MIT and BSD` is MIT and the BSD family
([ADR-0028](0028-license-names-by-lookup.md)). It gives the finding and the verdict that
`MIT` and `BSD` give as two claims. A `[[clarify]]` entry still records the label as it
is written, and has to account for every part of it.

A family that a label offers as a choice is not a part, because it need not apply. `MIT
or BSD` is judged as `MIT`, and `alternativeFamilies` holds the family. The verdict's
reason and the report name it, as they name a `LicenseRef-` alternative. CycloneDX states
no `expression` for such a package, since `MIT` alone would hide the choice.

A label that is not recognized as a license is recorded beside the parts, in
`unrecognizedTokens`. For an application package it makes the license unknown as a
whole: `expression` is empty and the confidence is `none`, so the package still
counts as unknown. A system package keeps the `expression` of what is known, as
before, and its labels are only shown.

Each part gets its own verdict: the precise licenses as before, each family in
the lane for imprecise families, and the unrecognized labels of an application
package in the lane for unknown licenses. The most severe one decides, and its
reason names every part. A `[[compatible]]` entry for a license accepts that
license only; an entry for the package accepts the whole package. Deny rules, stale or
invalid `[[clarify]]` entries and conflicts still decide for the package.

A `LicenseRef-` reference is part of the precise licenses, but its terms are not
known. Beside a copyleft license it gets the verdict it would get alone, unless a
license rule accepts the whole expression. `GPL-3.0-only AND LicenseRef-Vendor`
as a development dependency under `[dev_dependencies] handling = "ignore"` warns
with the default `[unknown] handling = "warn"`. With `"fail"` it is `ok`, because
the ignored scope turns the would-be failure of the reference into a pass too.

The report and the notices show every part, as in `MPL-2.0 AND GPL
(imprecise)` or `GPL-3.0-only (+ Custom License)`. CycloneDX lists the claims by
name when `expression` is empty.

## Consequences

- **Good:** a license that only one source states, precisely or by family, is
  never dropped for what another source states, in any scope. A family that the
  precise licenses cover is stated by them.
- **Good:** a package's result no longer depends on the order of its claims.
- **Neutral:** a `[[clarify]]` entry can record the family behind a label, `BSD` for
  `BSD License`, also when another source states an unrecognized label.
- **Neutral:** a package whose claims do not mix keeps its verdict and rows, except
  one that requires other licenses beside an exempted source-available one
  ([ADR-0013](0013-source-available-deny.md)), or a `LicenseRef-` reference beside
  a copyleft license that is suppressed or ignored.
- **Neutral:** a permissive license beside its own family, such as `BSD-3-Clause`
  and `BSD`, used to warn as an imprecise BSD and now passes as `BSD-3-Clause`.
- **Bad / cost:** some packages that passed or warned now warn or fail until a
  `[[clarify]]` entry states their license. A copyleft system package with a
  family beside its license leaves the system copyleft summary for a row of its
  own.
- **Bad / cost:** a package under two versions of one family, where one source
  names a version and another only the family, is recorded under the named version
  only. This holds for every license of a family, permissive or copyleft.
- **Bad / cost:** a license with an exception covers its bare family too:
  `GPL-2.0-only WITH Classpath-exception-2.0` with `GPL` is recorded with the
  exception, although the source that says `GPL` names none. A `[[clarify]]`
  expression under `declared-more-complete` can add one in the same way, and the
  author of the entry vouches for it.

## See also

- [ADR-0007](0007-honest-residual.md) — why a family is never turned into a
  precise license
- [ADR-0029](0029-system-copyleft-summary.md) — the summary that leaves out
  packages with an imprecise family
- Code: `src/model/dependencies.ts` (`conjunctionOf`),
  `src/findings/claims.ts` (`combineKnown`), `src/policy/engine/evaluate.ts`
  (`strictestPartVerdict`)
