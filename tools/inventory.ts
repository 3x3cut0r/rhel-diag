import { tool } from "@opencode-ai/plugin"
import { readFile } from "node:fs/promises"
import path from "node:path"
import YAML from "yaml"

const allowed = [
  "hosts.yaml",
  "networks.yaml",
  "services.yaml",
  "capture-sources.yaml",
  "log-sources.yaml",
  "external-interfaces.yaml",
  "tests.yaml",
  "actions.yaml",
]

function contains(value: unknown, query: string): boolean {
  return JSON.stringify(value).toLowerCase().includes(query.toLowerCase())
}

export const lookup = tool({
  description: "Look up structured host, network, service, capture, test, action or application knowledge",
  args: {
    domain: tool.schema
      .enum(["hosts", "networks", "services", "captures", "logs", "external_interfaces", "tests", "actions", "applications"])
      .describe("Knowledge domain"),
    query: tool.schema.string().min(1).max(120).describe("Case-insensitive lookup term"),
  },
  async execute(args, context) {
    if (args.domain === "applications" && !/^[A-Za-z0-9._-]{1,120}$/.test(args.query)) {
      throw new Error("application query must be a simple application id")
    }
    const knowledge = path.join(context.directory, "knowledge")
    const files =
      args.domain === "applications"
        ? [path.join("applications", `${args.query}.yaml`)]
        : [allowed[["hosts", "networks", "services", "captures", "logs", "external_interfaces", "tests", "actions"].indexOf(args.domain)]]
    const matches = []

    for (const file of files) {
      const target = path.join(knowledge, file)
      try {
        const parsed = YAML.parse(await readFile(target, "utf8"))
        if (args.domain === "applications" || contains(parsed, args.query)) {
          matches.push({ file: target, data: parsed })
        }
      } catch (error) {
        matches.push({ file: target, error: String(error) })
      }
    }
    return JSON.stringify({ domain: args.domain, query: args.query, matches }, null, 2)
  },
})
