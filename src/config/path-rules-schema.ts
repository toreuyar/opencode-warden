import { z } from "zod"
import { recordInput } from "./record-schema.js"

const pathRuleAction = z.enum(["allow", "block", "ask"])
const pathSelector = z.string().refine(
  (selector) => selector.trim().length > 0 && !selector.includes("\0"),
  "Invalid path selector",
).refine(
  // ECMAScript enumerates array-index keys before all other keys, in numeric
  // order, even when they were declared elsewhere in the source object.
  (selector) => !/^(?:0|[1-9][0-9]{0,9})$/.test(selector) || Number(selector) >= 0xffff_ffff,
  "Use a directory-qualified selector instead of a bare array-index key",
)

// Validate selector keys before the rules reach the V2 path policy.
export const pathRulesSchema = recordInput.pipe(z.record(pathSelector, z.strictObject({
  read: pathRuleAction.optional(),
  write: pathRuleAction.optional(),
})))
