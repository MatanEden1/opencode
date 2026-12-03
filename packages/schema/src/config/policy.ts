export * as ConfigPolicy from "./policy.js"

import { Effect as Effect_, Schema, SchemaGetter, SchemaIssue } from "effect"
import { optional } from "../schema.js"

export const Effect = Schema.Literals(["allow", "deny"])
export type Effect = typeof Effect.Type

/**
 * - `provider.use`: resource is a provider ID.
 * - `tool.use`: resource is `<tool>:<input>`, such as `shell:git *`.
 * - `integration.connect`: resource is an integration ID; controls which integrations can be listed and connected.
 * - `integration.use`: resource is `<integration>#<account>`, or the bare integration ID when the providers, models,
 *   web search, MCP servers, or config an integration supplies come from no account (env keys, local config, the
 *   signed-out free tier).
 * - `mcp.use`, `skill.use`, `plugin.use`: resource is an MCP server name, skill ID, or plugin target. `mcp.use` may
 *   instead carry a `command` (a local server's exact launch command) or a `url` (a remote server's exact URL) in
 *   place of `resource`.
 * - `websearch.use`: resource is a web search provider ID, such as `opencode` or `exa`.
 */
export const Action = Schema.Literals([
  "provider.use",
  "tool.use",
  "integration.connect",
  "integration.use",
  "mcp.use",
  "skill.use",
  "plugin.use",
  "websearch.use",
])
export type Action = typeof Action.Type

const Command = Schema.Array(Schema.String).check(Schema.isMinLength(1)).annotate({
  description:
    "`mcp.use` only. Matches a local MCP server whose launch command equals this array element by element: same length, same order, no wildcards.",
})
const Url = Schema.String.check(Schema.isMinLength(1)).annotate({
  description: "`mcp.use` only. Matches a remote MCP server whose URL equals this string exactly, without wildcards.",
})

// What a statement is written as: every selector optional, so a mixture still decodes far enough to be rejected below.
// A union of the valid shapes would instead ignore the extra selector, since decoding ignores unknown properties, and
// quietly turn `{ resource, command }` into a name rule.
const Written = Schema.Struct({
  action: Action,
  resource: Schema.String.pipe(optional),
  command: Command.pipe(optional),
  url: Url.pipe(optional),
  effect: Effect,
})

// What a statement is once decoded: exactly one selector. Only `mcp.use` can select by `command` or `url`.
const Decoded = Schema.Union([
  Schema.Struct({ action: Action, resource: Schema.String, effect: Effect }),
  Schema.Struct({ action: Schema.Literal("mcp.use"), command: Command, effect: Effect }),
  Schema.Struct({ action: Schema.Literal("mcp.use"), url: Url, effect: Effect }),
])

// Before `mcp.use`, `skill.use` and `plugin.use` existed, `integration.use` covered them with a resource prefix.
// Every policy source decodes through this schema, so this is the only place that knows the legacy form. Only prefixed
// resources convert: a bare `integration.use` `*` keeps its action and now covers providers and accounts.
const legacy = new Map<string, Action>([
  ["mcp", "mcp.use"],
  ["skill", "skill.use"],
  ["plugin", "plugin.use"],
])

// This is a decode step rather than a schema check because a rule across fields has no portable representation for
// generated clients.
const select = SchemaGetter.transformEffect(
  (policy: typeof Written.Type): Effect_.Effect<typeof Decoded.Type, SchemaIssue.Issue> => {
    const { action, resource, command, url, effect } = policy
    if (resource !== undefined && command === undefined && url === undefined) {
      const separator = action === "integration.use" ? resource.indexOf(":") : -1
      const converted = separator === -1 ? undefined : legacy.get(resource.slice(0, separator))
      if (!converted) return Effect_.succeed({ action, resource, effect })
      return Effect_.succeed({ action: converted, resource: resource.slice(separator + 1), effect })
    }
    if (action === "mcp.use" && resource === undefined && url === undefined && command !== undefined)
      return Effect_.succeed({ action, command, effect })
    if (action === "mcp.use" && resource === undefined && command === undefined && url !== undefined)
      return Effect_.succeed({ action, url, effect })
    return Effect_.fail(new SchemaIssue.InvalidValue({ message: invalid(policy) }, policy))
  },
)

function invalid(policy: typeof Written.Type) {
  if (policy.action === "mcp.use") return "A policy needs exactly one of resource, command, or url"
  if (policy.command !== undefined || policy.url !== undefined) return "Only mcp.use can select by command or url"
  return "A policy other than mcp.use needs a resource"
}

export const Info = Written.pipe(
  Schema.decodeTo(Schema.toType(Decoded), { decode: select, encode: SchemaGetter.passthrough() }),
)
export type Info = typeof Info.Type
