export * as SessionGenerate from "./generate.js"

import type { FileSystem } from "../filesystem.js"
import { AIError, LLMClient, Message, SystemPart, ToolChoice } from "@opencode/ai/effect"
import { Effect, type JsonSchema } from "effect"
import { Agent } from "../agent.js"
import { Bus } from "../bus.js"
import { Database } from "../database/database.js"
import { Instance } from "../instance/service.js"
import { Plugin } from "../plugin/service.js"
import type { Instructions } from "../instructions/index.js"
import { SessionContext } from "./context.js"
import { SessionEvent } from "./event.js"
import type { AgentNotFoundError } from "./error.js"
import { SessionHistory } from "./history.js"
import { SessionModelRequest } from "./model-request.js"
import { ModelRetry } from "../model-retry.js"
import type { Model } from "../model.js"
import { Tool } from "@opencode/schema/tool"
import type { Snapshot } from "../tool.js"
import type { SessionRunnerModel } from "./runner/model.js"
import type { SessionSchema } from "./schema.js"
import { SessionUsage } from "./usage.js"

export type Error =
  | AgentNotFoundError
  | Instructions.InitializationBlocked
  | SessionRunnerModel.Error
  | AIError
  | FileSystem.DirectoryNotFoundError

export type Result = SessionUsage.Recorded & {
  readonly text: string
  /** With `output`, the arguments the model passed to the forced output tool, not yet checked against the schema. */
  readonly output?: unknown
  /** True when the request ran in prompt-JSON mode (no output tool offered; answer is in `text`). */
  readonly promptJson?: boolean
}

/** The forced tool a request with `output` answers through. */
export const OUTPUT_TOOL = "respond"

export type Turn = {
  readonly role: "user" | "assistant"
  readonly text: string
}

export interface Input {
  readonly session: SessionSchema.Info
  readonly prompt: string
  /** Without history, the request carries only `system` and `prompt`, not the Session's instructions or messages. */
  readonly history?: boolean
  readonly system?: string
  /** Serve this request with another model than the Session's. */
  readonly model?: Model.Ref
  /** A JSON Schema with an object root. The model answers through {@link OUTPUT_TOOL} or prompt-JSON fallback. */
  readonly output?: JsonSchema.JsonSchema
  /** Unwrapped JSON Schema used in prompt-JSON mode so non-object roots are not wrapped in `{ value }`. */
  readonly rawOutput?: JsonSchema.JsonSchema
  /** Prior conversation turns appended before `prompt` (used for multi-turn structured-output repair). */
  readonly turns?: ReadonlyArray<Turn>
}

// In-memory latch per `providerID/modelID` when a provider rejects `tools` at runtime despite catalog metadata,
// so parallel or subsequent calls go straight to prompt-JSON mode without repeating the failing 400.
const toolsUnsupported = new Set<string>()

type OutputPlan =
  | { readonly mode: "none" }
  | { readonly mode: "prompt-json"; readonly rawSchema: JsonSchema.JsonSchema }
  | {
      readonly mode: "tool"
      readonly schema: JsonSchema.JsonSchema
      readonly rawSchema: JsonSchema.JsonSchema
      readonly choice: "named" | "auto" | "omitted"
      readonly modelKey: string
    }

const planOutput = (input: Input, model: SessionRunnerModel.Resolved): OutputPlan => {
  if (input.output === undefined) return { mode: "none" }
  const rawSchema = input.rawOutput ?? input.output
  const modelKey = `${model.ref.providerID}/${model.ref.id}`
  if (model.capabilities.tools === false || toolsUnsupported.has(modelKey)) return { mode: "prompt-json", rawSchema }
  const modes = model.capabilities.toolChoice
  const choice = modes === undefined || modes.includes("tool") ? "named" : modes.includes("auto") ? "auto" : "omitted"
  return { mode: "tool", schema: input.output, rawSchema, choice, modelKey }
}

const promptJsonInstruction = (schema: JsonSchema.JsonSchema) =>
  `Respond ONLY with a single raw JSON value matching this JSON Schema. No markdown fences, no commentary.\n${JSON.stringify(schema)}`

/**
 * Generates text from current Session context without mutating history.
 * Usage is reported like a step's and added to the Session's totals.
 */
export const generate = Effect.fn("SessionGenerate.generate")(function* (input: Input) {
  const instances = yield* Instance.Service
  const database = yield* Database.Service
  const llm = yield* LLMClient.Service
  const bus = yield* Bus.Service

  return yield* Effect.gen(function* () {
    yield* Plugin.awaitActivation
    const context = yield* SessionContext.Service
    const outputNudge = SystemPart.make(`Return your answer by calling the \`${OUTPUT_TOOL}\` tool.`)
    const conversation = [
      ...(input.turns ?? []).map((turn) =>
        turn.role === "assistant" ? Message.assistant(turn.text) : Message.user(turn.text),
      ),
      Message.user(input.prompt),
    ]
    const outputSystem = (plan: OutputPlan) => {
      if (plan.mode === "prompt-json") return [SystemPart.make(promptJsonInstruction(plan.rawSchema))]
      if (plan.mode === "tool" && plan.choice !== "named") return [outputNudge]
      return []
    }
    const outputToolChoice = (plan: OutputPlan) => {
      if (plan.mode !== "tool") return undefined
      if (plan.choice === "named") return OUTPUT_TOOL
      if (plan.choice === "auto") return "auto" as const
      return undefined
    }
    // Without history, skip context.select() (MCP flush, tool snapshot, and instruction loading) so parallel llm() calls
    // don't pay full session-preflight overhead only to discard the result.
    const prepared = yield* input.history === false
      ? Effect.gen(function* () {
          const agent = input.session.agent ?? Agent.defaultID
          const model = yield* context.resolveModel(
            input.model === undefined ? input.session : { ...input.session, model: input.model },
            { kind: "generate", agent },
          )
          const plan = planOutput(input, model)
          const toolChoice = outputToolChoice(plan)
          const req = yield* context.request.generate({
            session: input.session,
            agent,
            model,
            tools: plan.mode === "tool" ? outputTools(plan.schema) : undefined,
            system: [...(input.system === undefined ? [] : [SystemPart.make(input.system)]), ...outputSystem(plan)],
            messages: conversation,
            ...(toolChoice === undefined ? {} : { toolChoice }),
          })
          return { session: input.session, model, plan, prepared: req }
        })
      : Effect.gen(function* () {
          const selection = yield* context.select(input.session.id)
          const model = yield* context.resolveModel(
            input.model === undefined ? selection.session : { ...selection.session, model: input.model },
            { kind: "generate", agent: selection.agent.id },
          )
          const plan = planOutput(input, model)
          const toolChoice = outputToolChoice(plan)
          const history = yield* SessionHistory.preview(
            database.db,
            selection.session.id,
            selection.instructions,
            model.ref,
          )
          const transcript = SessionModelRequest.baseTranscript({
            agent: selection.agent.info,
            model,
            tools: selection.tools,
            initial: history.initial,
            messages: history.messages,
          })
          const req = yield* context.request.generate({
            session: selection.session,
            agent: selection.agent.id,
            model,
            tools:
              plan.mode === "tool"
                ? outputTools(plan.schema)
                : plan.mode === "prompt-json"
                  ? undefined
                  : selection.tools,
            system: [
              ...transcript.system,
              ...(input.system === undefined ? [] : [SystemPart.make(input.system)]),
              ...outputSystem(plan),
            ],
            messages: [
              ...transcript.messages,
              ...(history.instructionUpdate ? [Message.system(history.instructionUpdate)] : []),
              ...conversation,
            ],
            ...(toolChoice === undefined ? {} : { toolChoice }),
          })
          return { session: selection.session, model, plan, prepared: req }
        })
    yield* Effect.logInfo("sending session generation request", {
      sessionID: prepared.session.id,
      providerID: prepared.model.ref.providerID,
      modelID: prepared.model.ref.id,
    })
    const sent = yield* send(llm, prepared.prepared, prepared.plan, outputNudge)
    const usage = SessionUsage.record(sent.response.usage, prepared.model.cost)
    yield* bus.publish(SessionEvent.UsageRecorded, { sessionID: prepared.session.id, source: "generate", ...usage })
    const call =
      input.output === undefined || sent.promptJson
        ? undefined
        : sent.response.toolCalls.find((item) => item.name === OUTPUT_TOOL)
    return {
      text: sent.response.text,
      ...(call === undefined ? {} : { output: call.input }),
      ...(sent.promptJson ? { promptJson: true } : {}),
      ...usage,
    }
  }).pipe(instances.provide(input.session))
})

const send = (
  llm: (typeof LLMClient.Service)["Service"],
  prepared: Pick<SessionModelRequest.Prepared, "request" | "options">,
  plan: OutputPlan,
  outputNudge: SystemPart,
) => {
  const initial = llm.generate(prepared.request, prepared.options).pipe(ModelRetry.retry)
  if (plan.mode === "none") return initial.pipe(Effect.map((response) => ({ response, promptJson: false })))
  if (plan.mode === "prompt-json") return initial.pipe(Effect.map((response) => ({ response, promptJson: true })))

  const sendPromptJson = Effect.suspend(() => {
    toolsUnsupported.add(plan.modelKey)
    return llm
      .generate(
        {
          ...prepared.request,
          tools: [],
          toolChoice: undefined,
          system: [
            ...prepared.request.system.filter((part) => part !== outputNudge),
            SystemPart.make(promptJsonInstruction(plan.rawSchema)),
          ],
        },
        prepared.options,
      )
      .pipe(
        ModelRetry.retry,
        Effect.map((response) => ({ response, promptJson: true })),
      )
  })

  const sendAuto = llm
    .generate(
      {
        ...prepared.request,
        toolChoice: new ToolChoice({ type: "auto" }),
        system: [...prepared.request.system, outputNudge],
      },
      prepared.options,
    )
    .pipe(
      ModelRetry.retry,
      Effect.map((response) => ({ response, promptJson: false })),
      Effect.catchIf(isToolsRejected, () => sendPromptJson),
    )

  // Providers or gateways that reject tools at runtime downgrade to prompt-JSON and latch per model.
  // Those that only accept tool_choice: "auto" reject named toolChoice (#45953) and fall back to "auto".
  const sendTool = initial.pipe(
    Effect.map((response) => ({ response, promptJson: false })),
    Effect.catchIf(isToolsRejected, () => sendPromptJson),
  )
  return plan.choice === "named" ? sendTool.pipe(Effect.catchIf(isToolChoiceRejected, () => sendAuto)) : sendTool
}

const TOOLS_REJECTED_PATTERNS = [
  /(?:does not|doesn't|do not|don't|not|no|cannot|can't|un)\s*support(?:s|ed|ing)?[^\n]{0,40}\b(?:tools?|tool[_ ]?(?:use|calling)|functions?|function[_ ]?calling)\b/i,
  /\b(?:tools?|tool[_ ]?(?:use|calling)|functions?|function[_ ]?calling)\b[^\n]{0,40}(?:not supported|unsupported|not allowed|not enabled|disabled|not available|invalid|unexpected|unknown)/i,
  /(?:unknown|unexpected|unrecognized|unsupported)\s+(?:parameter|field|property)[^\n]{0,20}\b(?:tools?|functions?)\b/i,
]

const isToolsRejectedReason = (reason: AIError["reason"]): boolean => {
  if (reason._tag === "UnsupportedOperation")
    return (
      /\btools?\b|\bfunction/i.test(`${reason.operation}\n${reason.message}`) &&
      !/tool[_ ]?choice/i.test(`${reason.operation}\n${reason.message}`)
    )
  if (reason._tag !== "InvalidRequest") return false
  if (reason.parameter === "tools" || reason.parameter === "functions") return true
  const text = `${reason.message}\n${reason.body ?? ""}`
  if (/tool[_ ]?choice/i.test(text)) return false
  return TOOLS_REJECTED_PATTERNS.some((pattern) => pattern.test(text))
}

const isToolsRejected = (error: unknown): error is AIError =>
  error instanceof AIError && isToolsRejectedReason(error.reason)

const isToolChoiceRejected = (error: unknown): error is AIError => {
  if (!(error instanceof AIError)) return false
  if (error.reason._tag === "UnsupportedOperation")
    return (
      /tool[_ ]?choice/i.test(`${error.reason.operation}\n${error.reason.message}`) ||
      !isToolsRejectedReason(error.reason)
    )
  if (error.reason._tag !== "InvalidRequest") return false
  if (error.reason.parameter === "tool_choice" || error.reason.parameter === "toolChoice") return true
  return /tool[_ ]?choice/i.test(`${error.reason.message}\n${error.reason.body ?? ""}`)
}

// Only the output tool, so the model has nothing else to call; the forced choice makes it answer through it.
const outputTools = (schema: JsonSchema.JsonSchema): Snapshot => ({
  definitions: [
    { type: "tool", name: OUTPUT_TOOL, description: "Return your answer by calling this tool.", inputSchema: schema },
  ],
  execute: () => new Tool.Error({ message: `${OUTPUT_TOOL} only carries the answer; it does not run.` }),
})
