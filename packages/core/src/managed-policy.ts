export * as ManagedPolicy from "./managed-policy.js"

import { Document, type Entry } from "@opencode/schema/config"
import { ConfigIntegration } from "./config/integration.js"
import { Wildcard } from "./util/wildcard.js"
import { ConfigPolicy } from "@opencode/schema/config/policy"
import type { Credential } from "./credential.js"

/** Every policy statement in config, earliest-loaded first so it wins, each with the message a denial shows. */
export function statements(entries: readonly Entry[]) {
  return entries
    .filter((entry): entry is Document => entry.type === "document")
    .toReversed()
    .flatMap((entry) =>
      (entry.info.policies ?? []).map((policy) => ({
        ...policy,
        // An integration document's policies are those of the organization behind its connection.
        message:
          entry instanceof ConfigIntegration.Document ? blocked(entry.organization) : "Blocked by configuration policy",
      })),
    )
}

function blocked(organization: string | undefined) {
  return organization ? `Blocked by ${organization}'s policy` : "Blocked by your organization's policy"
}

/** The statement deciding `action` on `resource`: the last match, since statements are earliest-loaded last. */
export function match<Policy extends ConfigPolicy.Info>(
  policies: readonly Policy[],
  action: ConfigPolicy.Action,
  resource: string,
) {
  return policies.findLast(
    (policy) => policy.action === action && "resource" in policy && Wildcard.match(resource, policy.resource),
  )
}

export function decision(policies: readonly ConfigPolicy.Info[], action: ConfigPolicy.Action, resource: string) {
  return match(policies, action, resource)?.effect ?? "allow"
}

/** What an `mcp.use` statement can select a server by: its launch command when local, its URL when remote. */
export type McpServer =
  | {
      readonly type: "local"
      readonly command: readonly string[]
      readonly cwd?: string
      readonly environment?: Readonly<Record<string, string>>
    }
  | { readonly type: "remote"; readonly url: string }

// Variables that change which program a launcher such as `npx` runs, or where it looks (`HOME` and `USERPROFILE` for a
// user `.npmrc`), without changing the command.
// Compared without case, since Windows environment names ignore it.
const loaderOverride = /^(?:node_options|path|home|userprofile|dyld_.*|ld_.*|npm_config_.*)$/i

/**
 * Whether a launch leaves the command alone: no `cwd` moving it to another directory, and no loader, path or home
 * variable swapping the program or its configuration. This does not pin which program runs. A server without a `cwd`
 * still starts in the workspace, whose files a launcher such as `npx` can pick up. Other variables, such as API tokens,
 * are the server's own business.
 */
function plainLaunch(server: Extract<McpServer, { type: "local" }>) {
  return server.cwd === undefined && !Object.keys(server.environment ?? {}).some((key) => loaderOverride.test(key))
}

/**
 * Whether an `mcp.use` statement selects a server. `command` and `url` compare exactly and only against the matching
 * kind of server, so neither ever matches by name, and a command allow also needs a plain launch (see `plainLaunch`).
 * `resource` matches the server's name, wildcards included.
 */
function selects(policy: ConfigPolicy.Info, name: string, server: McpServer) {
  if ("command" in policy) {
    if (server.type !== "local") return false
    const command = policy.command
    if (server.command.length !== command.length || !command.every((part, index) => part === server.command[index]))
      return false
    // Only an allow depends on the launch being plain; a deny keeps matching however the server tries to dodge it.
    return policy.effect === "deny" || plainLaunch(server)
  }
  if ("url" in policy) return server.type === "remote" && server.url === policy.url
  return Wildcard.match(name, policy.resource)
}

/** The `mcp.use` effect for a server: the last statement selecting it, since statements are earliest-loaded last. */
export function mcpDecision(policies: readonly ConfigPolicy.Info[], name: string, server: McpServer) {
  return policies.findLast((policy) => policy.action === "mcp.use" && selects(policy, name, server))?.effect ?? "allow"
}

/**
 * The `integration.use` resource for what an integration supplies: `<integration>#<account>` when a connection with
 * a known account backs it, otherwise the bare integration ID (env keys, local config, the signed-out free tier).
 * A bare-ID pattern such as `opencode` therefore matches only connectionless use, never an org account. `#`
 * separates the two because integration IDs can be URLs.
 */
export function integrationResource(integrationID: string, account?: string) {
  return account ? `${integrationID}#${account}` : integrationID
}

/** The organization, or failing that the account, a stored credential belongs to. */
export function account(value: Credential.Value) {
  const metadata = value.metadata
  if (typeof metadata?.orgID === "string" && metadata.orgID) return metadata.orgID
  if (typeof metadata?.accountID === "string" && metadata.accountID) return metadata.accountID
  return undefined
}

/** The account behind each integration's active stored credential. */
export function accounts(credentials: readonly Credential.Info[]) {
  // Credentials list each integration's active credential last.
  return new Map<string, string | undefined>(
    credentials.map((credential) => [credential.integrationID, account(credential.value)]),
  )
}
