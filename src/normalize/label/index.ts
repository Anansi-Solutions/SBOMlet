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
      /** Families the label offers as a choice beside the license, never judged. */
      readonly alternativeFamilies?: readonly LicenseFamily[];
    }
  | { readonly kind: "family"; readonly family: LicenseFamily }
  /** Several parts that all apply, at least one of them a family. */
  | {
      readonly kind: "combination";
      /** The precise licenses as one expression; null when there are none. */
      readonly expression: CanonicalLicense | null;
      /** Distinct and sorted; two at least when `expression` is null. */
      readonly families: readonly LicenseFamily[];
    }
  | { readonly kind: "unrecognized" };

/** Reads a license label, the free text of a registry's or manifest's license field. */
export function readLabel(label: RawLicense): LabelReading {
  const { expression, source, impreciseFamily, alternativeFamilies, combination } =
    normalizeRaw(label);

  if (expression !== null) {
    return {
      kind: "license",
      expression,
      statedAs: source === "named" ? "name" : "expression",
      ...(alternativeFamilies === undefined ? {} : { alternativeFamilies }),
    };
  }

  if (combination !== undefined) {
    return { kind: "combination", ...combination };
  }

  return impreciseFamily === undefined
    ? { kind: "unrecognized" }
    : { kind: "family", family: impreciseFamily };
}
