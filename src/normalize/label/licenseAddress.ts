/**
 * Reads the SPDX id or expression some sites write in a license's web address:
 * `https://opensource.org/licenses/MIT` names its license in its path.
 */
import parse from "spdx-expression-parse";

import { asRawLicense, type CanonicalLicense } from "../../model/dependencies";
import { canonicalizeExpression, type ExpressionNode, leafIds } from "../expression";
import { CANONICAL_LICENSE_ID, DEPRECATED_IDS_KEPT } from "../spdxCasing";

/** The most characters an address may have; a longer one names no license. */
const MAX_ADDRESS_LENGTH = 500;

const WEB_ADDRESS = /^https?:\/\/(?:www\.)?([^\s/]+)(\/\S*)?$/i;

/** The sites whose path is `licenses/<SPDX id>`; opensource.org also writes `license/<id>`. */
const ID_PATH =
  /^https:\/\/(?:spdx\.org\/licenses\/([^/]+?)(?:\.json)?|opensource\.org\/licenses?\/([^/]+))$/;

/** NuGet's license site, whose path is a percent-encoded SPDX expression. */
const EXPRESSION_PATH = /^https:\/\/licenses\.nuget\.org\/(.+)$/;

/** A Creative Commons legal code page: the license page it belongs to, then any language. */
const LEGAL_CODE =
  /^(https:\/\/creativecommons\.org\/(?:licenses|publicdomain)\/[^/]+\/[^/]+)\/legalcode(\.[a-z]{2,3}(?:-[a-z]+)?)?$/;

/** The license pages whose legal code Creative Commons also publishes in other languages. */
const TRANSLATED_PAGE = /\/(?:licenses\/[^/]+\/4\.0|publicdomain\/zero\/1\.0)$/;

/** True when `label` is one web address and nothing else. */
export function isWebAddress(label: string): boolean {
  return WEB_ADDRESS.test(label);
}

/**
 * What two spellings of one web address share: its host and path after `https://`, without a
 * leading `www.`, a final `/` and a final `.html` or `.txt`. Undefined for text that is no web
 * address.
 */
export function addressKey(address: string): string | undefined {
  const [, host, path = ""] = WEB_ADDRESS.exec(address) ?? [];

  return host === undefined
    ? undefined
    : `https://${host.toLowerCase()}${path}`.replace(/\/$/, "").replace(/\.(?:html|txt)$/, "");
}

/**
 * The license page a Creative Commons legal code address belongs to: `…/by/4.0/legalcode.de`
 * belongs to `…/by/4.0`. Undefined for any other address.
 */
export function licensePageOfLegalCode(address: string): string | undefined {
  const [, page, language] = LEGAL_CODE.exec(addressKey(address) ?? "") ?? [];

  return language === undefined || (page !== undefined && TRANSLATED_PAGE.test(page))
    ? page
    : undefined;
}

/** The license the registered id `text`, in any case, stands for; undefined for other text. */
function registeredLicense(text: string): CanonicalLicense | undefined {
  const id = CANONICAL_LICENSE_ID.get(text.toLowerCase());

  return id === undefined || DEPRECATED_IDS_KEPT.has(id)
    ? undefined
    : canonicalizeExpression(asRawLicense(id));
}

/** `text` as an expression of registered ids that have a current spelling, else undefined. */
function registeredExpression(text: string): CanonicalLicense | undefined {
  let node: ExpressionNode;

  try {
    node = parse(text) as ExpressionNode;
  } catch {
    return undefined;
  }

  const isRegistered = (id: string): boolean =>
    CANONICAL_LICENSE_ID.has(id.toLowerCase()) && !DEPRECATED_IDS_KEPT.has(id);

  return leafIds(node).ids.every(isRegistered)
    ? canonicalizeExpression(asRawLicense(text))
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
 * The license whose SPDX id or expression stands in the path of `address`, on the sites that write
 * one there. Undefined for any other address.
 */
export function licenseAtAddress(address: string): CanonicalLicense | undefined {
  const key = address.length > MAX_ADDRESS_LENGTH ? undefined : addressKey(address);

  if (key === undefined) {
    return undefined;
  }

  const [, spdxId, osiId] = ID_PATH.exec(key) ?? [];
  const id = spdxId ?? osiId;

  if (id !== undefined) {
    return registeredLicense(id);
  }

  const [, encoded] = EXPRESSION_PATH.exec(key) ?? [];
  const stated = encoded === undefined ? undefined : percentDecoded(encoded);

  return stated === undefined
    ? undefined
    : (registeredLicense(stated) ?? registeredExpression(stated));
}
