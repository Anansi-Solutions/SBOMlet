/**
 * Resolves a label that is one web address: `https://opensource.org/licenses/MIT` names its license
 * in its path, and SPDX records `https://creativecommons.org/licenses/by/4.0/legalcode` for one.
 */
import parse from "spdx-expression-parse";

import { asRawLicense, type CanonicalLicense } from "../model/dependencies";
import { canonicalizeExpression, type ExpressionNode, leafIds } from "./expression";
import {
  CANONICAL_LICENSE_ID,
  DEPRECATED_ID_RENAME,
  DEPRECATED_ID_SUCCESSOR,
  DEPRECATED_IDS_KEPT,
} from "./spdxCasing";
import { SPDX_LICENSE_ADDRESSES } from "./spdxLicenseList";

const WEB_ADDRESS = /^https?:\/\/(?:www\.)?([^\s/]+)(\/\S*)?$/i;

/** The sites whose path is `licenses/<SPDX id>`. */
const ID_PATH = /^(?:spdx\.org\/licenses\/([^/]+?)(?:\.json)?|opensource\.org\/licenses\/([^/]+))$/;

/** NuGet's license site, whose path is a percent-encoded SPDX expression. */
const EXPRESSION_PATH = /^licenses\.nuget\.org\/(.+)$/;

/** True when `label` is one web address and nothing else. */
export function isWebAddress(label: string): boolean {
  return WEB_ADDRESS.test(label);
}

/**
 * What two spellings of one web address share: host and path, without the scheme, a leading `www.`,
 * a final `/` and a final `.html` or `.txt`. Undefined for text that is no web address.
 */
function addressKey(address: string): string | undefined {
  const [, host, path = ""] = WEB_ADDRESS.exec(address) ?? [];

  return host === undefined
    ? undefined
    : `${host.toLowerCase()}${path}`.replace(/\/$/, "").replace(/\.(?:html|txt)$/, "");
}

/** True for an SPDX id that is deprecated, or that SPDX writes with a `+` for later versions. */
function isDeprecated(id: string): boolean {
  return (
    id.endsWith("+") ||
    DEPRECATED_ID_SUCCESSOR.has(id) ||
    DEPRECATED_ID_RENAME.has(id) ||
    DEPRECATED_IDS_KEPT.has(id)
  );
}

/** Address key → the current licenses SPDX records at it: several for a page licenses share. */
const LICENSES_BY_ADDRESS: ReadonlyMap<string, readonly string[]> = Array.from(
  SPDX_LICENSE_ADDRESSES,
).reduce((byAddress, [id, address]) => {
  const key = addressKey(address);

  return key === undefined || isDeprecated(id)
    ? byAddress
    : byAddress.set(key, [...(byAddress.get(key) ?? []), id]);
}, new Map<string, readonly string[]>());

/** `text` as an expression of registered ids that have a current spelling, else undefined. */
function registeredExpression(text: string): CanonicalLicense | undefined {
  let node: ExpressionNode;
  const expression = CANONICAL_LICENSE_ID.get(text.toLowerCase()) ?? text;

  try {
    node = parse(expression) as ExpressionNode;
  } catch {
    return undefined;
  }

  const isRegistered = (id: string): boolean =>
    CANONICAL_LICENSE_ID.has(id.toLowerCase()) && !DEPRECATED_IDS_KEPT.has(id);

  return leafIds(node).ids.every(isRegistered)
    ? canonicalizeExpression(asRawLicense(expression))
    : undefined;
}

/** `text` percent-decoded, or undefined when an escape in it is malformed. */
function percentDecoded(text: string): string | undefined {
  try {
    return decodeURIComponent(text);
  } catch {
    return undefined;
  }
}

/**
 * The license the web address `address` names: the SPDX id or expression in its path, else the one
 * current license SPDX records at that address. Undefined for any other address, and for a page
 * several licenses share, such as gnu.org's for the `-only` and `-or-later` grants.
 */
export function licenseAtAddress(address: string): CanonicalLicense | undefined {
  const key = addressKey(address);

  if (key === undefined) {
    return undefined;
  }

  const [, spdxId, osiId] = ID_PATH.exec(key) ?? [];
  const [, encoded] = EXPRESSION_PATH.exec(key) ?? [];
  const stated = spdxId ?? osiId ?? (encoded === undefined ? undefined : percentDecoded(encoded));
  const expression = stated === undefined ? undefined : registeredExpression(stated);

  if (expression !== undefined) {
    return expression;
  }

  const [recorded, ...others] = LICENSES_BY_ADDRESS.get(key) ?? [];

  return recorded === undefined || others.length > 0
    ? undefined
    : canonicalizeExpression(asRawLicense(recorded));
}
