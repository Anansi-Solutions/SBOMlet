# ADR-0029: Count routine system copyleft per container, and state the source duty once

- **Status:** Accepted
- **Date:** 2026-12-28

## Context and problem

A Debian-based image brings dozens of GPL and LGPL packages. Each one had its own
row under Warnings, with the same rule and the same reason. A reader had to
scroll past them to find the warnings that needed a decision.

The rows also left out what matters about these packages: whoever distributes the
image has to make their source available. The project's own documentation said
that shipping the image satisfied that obligation, which is wrong. And a package
the policy file accepted appeared only in the inventory, so nobody could audit
those acceptances from the report.

## Decision drivers

- Warnings that need a decision must stand out.
- No warning may disappear: the totals still count every one.
- The report should state the duty and show the acceptances behind it.

## Considered options

1. **Keep one row per package.** Complete, but the repetition hides the rest.
2. **Put one row per container into the existing Warnings table.** Its Name,
   Version and License columns would no longer hold what they say.
3. **List one bullet per container.** Containers are hard to compare in prose.
4. **Add a small table with one row per container — chosen.**
5. **Link every package to its source.** This brings back one row per package.

## Decision

The warnings of copyleft system packages are counted in a separate table under
Warnings, one row per container: how many packages, how many under each license,
and where the distribution publishes the source. The source duty is stated once,
under the table.

AGPL packages, packages whose license holds a reference the tool cannot assess,
and packages with an unknown or imprecise license keep their own row. Packages
that also declare unrecognized labels are counted, and a column says how many
there are. They are common on Debian images, so a row each would bring the
repetition back.

Packages that the policy file accepts are not warnings, so they are not in that
table. A second table of the same shape, under Copyleft and special notices,
counts them with the rationale each acceptance gives. It leaves out only AGPL
packages, which have their own notice: a table for auditing acceptances has to
show the vague ones too, so an imprecise family counts under its name, and a
column counts the licenses with a reference the tool cannot assess. The duty is
repeated there, because accepting a package does not remove it.

## Consequences

- **Good:** an image takes one row under Warnings instead of dozens, and the
  acceptances of its copyleft packages can be audited in the report.
- **Neutral:** the report states the source duty and does not judge whether it is
  met. It lists what is not checked, such as packages from another repository,
  whose source the distribution does not publish.
- **Neutral:** verdicts, exit codes, warning totals and stderr do not change.
- **Bad / cost:** a package name is no longer next to its warning. The reader
  finds it in the container's System packages table.
- **Bad / cost:** every report with such a package has to be regenerated once,
  and the source addresses (Debian, Ubuntu, Alpine) are maintained by hand.

## See also

- Amends [ADR-0024](0024-container-aware-licenses-report.md), which kept routine
  system copyleft out of the Copyleft section entirely
- Corrects [ADR-0009](0009-dev-prod-os-scopes.md) and
  [ADR-0012](0012-docker-os-via-syft.md), which say that shipping the image or the
  distribution itself takes care of the licenses
- Code: `src/policy/engine/systemCopyleft.ts`,
  `src/render/distributionSource.ts`, `src/render/markdown.ts`
