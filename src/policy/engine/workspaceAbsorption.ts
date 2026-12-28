/** Whether a workspace's own license absorbs a copyleft dependency, by the OSADL matrix. */
import { asSpdxLicenseLeaf, type SpdxLicenseLeaf } from "../../model/dependencies";
import { absorptionCell } from "../compat/classify";

/**
 * The OSADL `Check dependency` cells of the AGPL-3.0-only row that the GNU licences' own text
 * resolves: GPLv3 section 13 permits combining GPLv3 code with an AGPLv3 work, LGPLv3 is GPLv3 plus
 * permissions, and the remaining ids can be taken under GPLv3 (their "or later" clause, or LGPL-2.1
 * section 3).
 */
export const AGPL_WORKSPACE_SECTION_13: ReadonlySet<SpdxLicenseLeaf> = new Set(
  [
    "GPL-1.0-or-later",
    "GPL-2.0-or-later",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
  ].map(asSpdxLicenseLeaf),
);

/**
 * Whether a workspace distributed under `workspace` absorbs one copyleft leaf: the OSADL matrix
 * answers `Yes` or `Same`, or an AGPL-3.0-only workspace meets a `Check dependency` cell in {@link
 * AGPL_WORKSPACE_SECTION_13}. A workspace license or leaf the matrix does not cover, and every
 * `No`, is never absorbed.
 */
export function workspaceAbsorbs(workspace: string, leaf: SpdxLicenseLeaf): boolean {
  const cell = absorptionCell(workspace, leaf);

  if (cell === "Yes" || cell === "Same") {
    return true;
  }

  return (
    cell === "Check dependency" &&
    workspace === "AGPL-3.0-only" &&
    AGPL_WORKSPACE_SECTION_13.has(leaf)
  );
}
