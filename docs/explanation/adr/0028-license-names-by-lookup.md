# ADR-0028: Resolve license names from published lists, never by guessing

- **Status:** Accepted
- **Date:** 2026-12-27

## Context and problem

Package registries often describe a license in words, such as "Apache License
2.0", where the report needs the SPDX id `Apache-2.0`. Until now `spdx-correct`,
a library that guesses the closest id, did that translation.

Its last step looks for a family word anywhere in the text. It reads "MIT No
Attribution" as `MIT`, and "Redistributable, no modification permitted" as `MIT`
too, because "permitted" contains those three letters. Checking a guess against
the version and family the text states catches some wrong answers, not these.

## Decision drivers

- A precise id in the report should mean the source named that license
  ([ADR-0007](0007-honest-residual.md)).
- Common spellings should still resolve without a policy entry.
- The data must be maintained by someone, and refreshable.
- No new runtime dependency.

## Considered options

1. **Keep guessing, with a guard.** Each kind of wrong guess needs an exception.
2. **Switch to another library.** `license-expressions`, the one other guesser
   found on npm, calls `spdx-correct` itself. The rest know few or no names.
3. **Look names up, and guess the rest.** Every wrong guess that remains is in a
   label nobody has checked.
4. **Look names up only.** A label no list or rule covers is unknown.

## Decision

We look names up and never guess. Three published lists are read in order of
authority:

- **SPDX's ids and names** come first. SPDX assigns the ids, so its name for a
  license settles the matter, even one that says "NonCommercial" or "variant".
- **ScanCode LicenseDB's names** describe a license text.
- **The OSS Review Toolkit's (ORT) names** are labels seen on real packages, each
  with the license its curators read into it.

Two rules cover what lists of names miss:

- **A web address** resolves in two cases. On spdx.org, opensource.org and
  licenses.nuget.org the path holds the SPDX id or expression. A few other pages
  are listed one by one: versioned pages that the Apache Software Foundation,
  Creative Commons and the Eclipse Foundation keep for their own licenses, and a
  listed Creative Commons page stands for its legal code page too. Any other
  address is unknown, because the page behind it can change or cover several
  licenses.
- **A name without a version**, such as "CC0", resolves when 1.0 is the only
  version SPDX registers. This ranks above ORT's names.

A small list of our own is for common labels whose meaning is clear but that
nothing above covers, such as "Original BSD License". Each entry is one person's
statement about one label, so it is read before everything except a valid SPDX
expression. A test fails when the label would resolve without its entry, which
keeps the list short. An entry for a product's license, such as "Go License",
counts only when the label holds the word "license": "Go" alone states none.

Use restrictions and hedges are checked before a name is looked up in ScanCode's
or ORT's lists or read without its version, so "MIT-like" is not MIT. Our own
list and SPDX's ids and names are read before those checks, so a name SPDX
registers stands whatever words it holds. Two spellings are one name when they
differ only in case, separators, or words such as "the" and "version". Two
addresses are one when they differ only in `http` or `https`, `www.`, a final
slash, or a final `.html` or `.txt`.

A comma or semicolon in a label can set two licenses apart, so it counts: the
label is a listed name only when that name has the same mark between the same
words. "Intel, BSD" is not the listed "Intel BSD". A comma that is only a pause makes
no difference: before a version ("Apache License, Version 2.0"), before "or later" or
"only" ("GPL 2, or later"), and before the "and" or "or" inside a name ("Zlib, and
Libpng License"). A label may leave out a comma the listed name has, because
published lists write such names both ways.

"BSD" followed by a number written as a version ("BSD 2.0", "BSD v3") is the BSD
family with the version unknown, with or without a comma ("BSD, (3)"), because "BSD
License 2.0" is also a name of the 3-clause license. A clause count ("BSD 2",
"BSD-3") is read as one.

"GNU" before GPL, LGPL or AGPL adds nothing, so "GNU GPL v2" is read as "GPL v2".
A label that gives a name and an address, or a name and a second name in
parentheses, resolves when both stand for the same license and is unknown when
they stand for two.

An exception after "with" is attached to its license only when the text is the
name of one registered exception, its words in their order and no others among
them. A leading "the", "a", "an" or "GNU", a trailing "license" and the word
"version" before a number make no difference. Text that names a license, such as
"GPL 3 linking", is an exception only with the word "exception" or as an exact
SPDX id.
Anything more after the "with" is never dropped: "GPL 2 with Classpath Exception
plus CC0" is unknown, because reading only the exception would hide CC0. For the
same reason a family such as "BSD" is not the answer when the label also names
another license that the lists hold ("BSD-style, CC0"). A license no list holds
cannot be seen: "GPL 2 with Foobar exception" is the GPL family, whatever Foobar is.

A label no step reads as a whole may join names, such as "MIT and Apache 2.0" or
"MIT/Apache-2.0". It resolves when it joins at most eight names, and every part
names a license or a family on its own and closes each parenthesis it opens; otherwise
it is unknown. One pair of parentheses around the whole label is ignored.

The word "or" is read as `OR`. The word "and" and the marks "/", ",", ";" and "&"
are read as `AND`, and may be mixed with each other. A comma before "and" or "or"
belongs to the word. A label that uses "or" beside any of them between its names is
unknown, and so is "and/or". What counts is the label's own words and marks, not the
simplified result: "GPL-3.0 and MIT or MIT/Apache-2.0" is unknown although "GPL-3.0
and MIT or MIT" is a valid SPDX expression that simplifies to MIT. This holds
too for an expression followed by a second name, an address or an exception, as in
"GPL-3.0 and MIT or MIT (MIT License)". A label that is an SPDX expression as a whole
is never split; SPDX says how it groups.

A family among the names is kept as a family: "BSD-style and SSPL-1.0" is SSPL-1.0 and
the BSD family, "BSD and GPL" both families, and neither is written into an SPDX
expression ([ADR-0030](0030-every-license-part.md)). Leaving the label unknown would
hide SSPL-1.0 from a deny rule. A license whose exception names no registered one ("GPL 2
with linking exception, CC0") is not such a name, because its family alone would leave
out the version and the exception.

A choice between a license and a family is read as the license, and the family is
recorded as an alternative: "BSD or Apache License, Version 2.0" is Apache-2.0, with BSD
as the alternative. Choosing the known license is always open to the user of the package,
while nobody can tell which BSD license is offered. A choice of families only ("BSD or
GPL") is unknown.

"with" before exactly one name of a license or family joins it like "and": "Apache 2.0
with GPL" is Apache-2.0 and the GPL family, "GPL 2 with CC0" both licenses. A registered
exception after "with" is still read as one, and anything more than the one name ("BSD
with GPL parts") leaves the label unknown.

A list cut off by dots ("MIT, GPL-2.0, ...", with "..." or "…", at its end or
between names) is unknown, because some of its names are missing. Dots after a
single name ("MIT...") change nothing.

A listed name can hold a word or mark that joins others. Of all ways to put the
label's parts together into names, the one with the fewest names is taken, so a
listed name stays whole whatever stands beside it. "Zlib and Libpng License/CC0" is
Zlib and CC0, not Libpng too; "MIT/X11, ISC" is X11 and ISC, as "MIT/X11" is X11;
"GPL 2 or later/MIT" is GPL-2.0-or-later and MIT. When two such ways name different
licenses or families, the label is unknown. So is one of more than sixteen parts.

A mark inside a web address, a comma before a version, "or later" or "only", and the
slash of "w/" join nothing.

Some packages write "and" or a mark where they offer a choice, and the label does
not say which is meant. Reading it as both licenses drops no obligation, and a
`[[clarify]]` entry justified `dual-license-choice` can state the choice, as long as
it offers exactly the licenses the label joins, and for each family a license of it
([policy reference](../../reference/policy.md#justification--the-closed-set)). "+"
is not read this way: after a version it grants later ones.

A listed name that could mean two licenses, or states a term its license does not
carry, is left out by hand, with a reason. Tests find most such names. The
resolved table is committed, so new data shows as a diff of the names it changes.

## Consequences

- **Good:** every precise id comes from an SPDX expression, a listed name or
  address, or one of the two rules, or joins such ids as the label does, and can
  be traced to its source.
- **Bad / cost:** upgrading changes outcomes. A label that was guessed is now
  either named or unknown, and the `(corrected from "…")` note is gone from the
  report. Unknown can fail the policy until a `[[clarify]]` entry states the
  license. "GNU GPLv3", guessed as `-or-later` before, is now `-only`.
- **Bad / cost:** some unknown labels now resolve, such as "MIT/Apache-2.0" and
  "Python Software Foundation". A `[[clarify]]` entry justified by
  `license-not-found` that records one is rejected when the policy is read:
  `justification "license-not-found" says no source states a licence, but
  detected.registry records "MIT/Apache-2.0", which states Apache-2.0 AND MIT.` Drop
  the entry if the new reading is right. If the label means a choice, change the
  justification to `dual-license-choice` and the expression to that choice.
- **Bad / cost:** a label that joins a family to other names or offers one, or has one
  license name after "with", now has the verdicts of the licenses it names, not the one
  for an unknown license. It can be stricter: "BSD-style and SSPL-1.0" fails a rule that
  denies SSPL-1.0, and "BSD or GPL-3.0" fails as copyleft. It can also be milder: "MIT
  and BSD" warns as an imprecise BSD where `[unknown] handling = "fail"` failed it, and
  "BSD or Apache 2.0" passes as Apache-2.0. A `license-not-found` entry that records such
  a label with a precise license in it is rejected as above, and a `dual-license-choice`
  entry has to match the licenses and families the label names.
- **Bad / cost:** two justifications are checked more strictly, and an entry that
  fails is `clarify:invalid[i]`. A `dual-license-choice` entry is invalid when the
  label is a single license or joins others than the recorded ones. A
  `declared-more-complete` entry is invalid when its expression leaves out a license
  the label requires.
- **Bad / cost:** a clear label that no list spells the same way is unknown until
  it is added, such as "Mozilla Public License v2 (MPL)".
- **Bad / cost:** vendored files to refresh, and exclusions to review.

## See also

- Related: [ADR-0007](0007-honest-residual.md),
  [ADR-0015](0015-abstain-over-fragile-parsing.md)
- Data: `src/normalize/label/data/license-name-table.json`,
  `src/policy/compat/PROVENANCE.md`
- Code: `src/normalize/label/licenseNames.ts`, `src/normalize/label/licenseAddress.ts`,
  `src/normalize/label/licenseMentions.ts`, `src/normalize/label/statedException.ts`,
  `src/normalize/label/registeredVersions.ts`, `src/normalize/label/ownLicenseNames.ts`,
  `src/normalize/label/excludedLicenseNames.ts`, `src/normalize/label/joinedNames.ts`,
  `src/normalize/label/reader.ts`
