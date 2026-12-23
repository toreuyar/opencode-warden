import { z } from "zod"

// Zod 4 skips __proto__ before checking record keys and values. Reject it
// before parsing so a configured policy entry cannot silently disappear.
export const recordInput = z.unknown().refine(
  value => value === null || typeof value !== "object" || !Object.hasOwn(value, "__proto__"),
  "Invalid record key",
)
