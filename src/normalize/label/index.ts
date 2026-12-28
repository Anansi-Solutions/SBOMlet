/** The license label reader. Code outside this folder reads a label through this file only. */
import { normalizeRaw } from "./reader";
import type { CanonicalLicense, LicenseFamily, RawLicense } from "../../model/dependencies";

/** What a license label states. */
export type LabelReading =
  | {
      readonly kind: "license";
      readonly expression: CanonicalLicense;
      /** Whether the label is itself an SPDX expression, or a name that stands for one. */
      readonly statedAs: "expression" | "name";
    }
  | { readonly kind: "family"; readonly family: LicenseFamily }
  | { readonly kind: "unrecognized" };

/** Reads a license label, the free text of a registry's or manifest's license field. */
export function readLabel(label: RawLicense): LabelReading {
  const { expression, source, impreciseFamily } = normalizeRaw(label);

  if (expression !== null) {
    return { kind: "license", expression, statedAs: source === "named" ? "name" : "expression" };
  }

  return impreciseFamily === undefined
    ? { kind: "unrecognized" }
    : { kind: "family", family: impreciseFamily };
}
