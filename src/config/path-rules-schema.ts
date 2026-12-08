import { z } from "zod"

const pathRuleAction = z.enum(["allow", "block", "ask"])
const pathSelector = z.string().refine(
  (selector) => selector.trim().length > 0 && !selector.includes("\0") && selector !== "__proto__",
  "Invalid path selector",
).refine(
  // ECMAScript enumerates array-index keys before all other keys, in numeric
  // order, even when they were declared elsewhere in the source object.
  (selector) => !/^(?:0|[1-9][0-9]{0,9})$/.test(selector) || Number(selector) >= 0xffff_ffff,
  "Use a directory-qualified selector instead of a bare array-index key",
)

// V2 validates this shape, but cannot activate until every enforcement
// surface implements the same policy.
export const pathRulesSchema = z.record(pathSelector, z.strictObject({
  read: pathRuleAction.optional(),
  write: pathRuleAction.optional(),
}))
