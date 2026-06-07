import { tool } from "@opencode-ai/plugin"
import { readdir, stat } from "node:fs/promises"
import path from "node:path"
import {
  CAPTURE_ROOT,
  assertGeneratedSize,
  boundedFilter,
    boundedInt,
    capturePath,
    compactCommand,
    incidentId,
    isoTime,
    outputPath,
    runLimited,
    tempInputPath,
  } from "../lib/runtime.ts"

const fileList = tool.schema.array(tool.schema.string()).min(1).max(10)
let editcapDiscardSecretsSupported: boolean | undefined

async function assertEditcapDiscardSecrets(): Promise<void> {
  if (editcapDiscardSecretsSupported) return
  const help = await runLimited("editcap", ["--help"], 10_000, 200_000)
  if (`${help.stdout}\n${help.stderr}`.includes("--discard-all-secrets")) {
    editcapDiscardSecretsSupported = true
    return
  }
  throw new Error("editcap must support --discard-all-secrets before temporary PCAP extracts are allowed")
}

async function walk(root: string, maxFiles: number): Promise<string[]> {
  const found: string[] = []
  const queue = [root]
  let visitedDirectories = 0
  while (queue.length && found.length < maxFiles * 5 && visitedDirectories < 500) {
    const current = queue.shift()!
    visitedDirectories += 1
    for (const entry of await readdir(current, { withFileTypes: true })) {
      const candidate = path.join(current, entry.name)
      if (entry.isDirectory()) queue.push(candidate)
      else if (/\.(pcap|pcapng)(\.gz)?$/i.test(entry.name)) found.push(candidate)
      if (found.length >= maxFiles * 5) break
    }
  }
  return found
}

export const catalog = tool({
  description: "Find a bounded set of capture files by host/path hint and modification-time window",
  args: {
    incident_id: tool.schema.string(),
    host_or_path_hint: tool.schema.string().max(120).default(""),
    from: tool.schema.string().describe("ISO-8601 start time"),
    to: tool.schema.string().describe("ISO-8601 end time"),
    max_files: tool.schema.number().int().min(1).max(50).default(20),
  },
  async execute(args, context) {
    const incident = incidentId(args.incident_id)
    const from = new Date(isoTime(args.from, "from")).getTime()
    const to = new Date(isoTime(args.to, "to")).getTime()
    if (to <= from || to - from > 24 * 60 * 60 * 1_000) {
      throw new Error("catalog window must be positive and no longer than 24 hours")
    }
    const maxFiles = boundedInt(args.max_files, 1, 50, "max_files")
    const all = await walk(CAPTURE_ROOT, maxFiles)
    const hint = args.host_or_path_hint.toLowerCase()
    const candidates = []
    for (const file of all) {
      if (hint && !file.toLowerCase().includes(hint)) continue
      const info = await stat(file)
      if (info.mtimeMs >= from && info.mtimeMs <= to) {
        candidates.push({ file, bytes: info.size, modified: info.mtime.toISOString() })
      }
    }
    candidates.sort((a, b) => a.modified.localeCompare(b.modified))
    const result = {
      capture_root: CAPTURE_ROOT,
      selection_basis: "filesystem mtime; adapt to filename schema before production",
      files: candidates.slice(0, maxFiles),
      truncated: candidates.length > maxFiles,
    }
    return JSON.stringify(result, null, 2)
  },
})

export const inspect = tool({
  description: "Read bounded capture metadata with capinfos",
  args: {
    incident_id: tool.schema.string(),
    files: fileList,
  },
  async execute(args, context) {
    const incident = incidentId(args.incident_id)
    const files = await Promise.all(args.files.map(capturePath))
    const command = await runLimited("capinfos", ["-T", "-B", "-a", "-e", "-u", "-c", "-s", "-l", "-o", ...files])
    const result = compactCommand(command, 80)
    return JSON.stringify({ result }, null, 2)
  },
})

export const conversations = tool({
  description: "Generate compact TCP, UDP and IP conversation statistics for one capture",
  args: {
    incident_id: tool.schema.string(),
    file: tool.schema.string(),
    display_filter: tool.schema.string().min(1).max(600),
  },
  async execute(args, context) {
    const incident = incidentId(args.incident_id)
    const file = await capturePath(args.file)
    const filter = boundedFilter(args.display_filter)
    const command = await runLimited("tshark", [
      "-n", "-q", "-r", file,
      "-z", `conv,tcp,${filter}`,
      "-z", `conv,udp,${filter}`,
      "-z", `endpoints,ip,${filter}`,
    ], 90_000, 600_000)
    const result = compactCommand(command, 180)
    return JSON.stringify({ result }, null, 2)
  },
})

export const anomalies = tool({
  description: "Find a bounded sample of TCP resets, retransmissions, duplicate ACKs and expert errors",
  args: {
    incident_id: tool.schema.string(),
    file: tool.schema.string(),
    base_filter: tool.schema.string().min(1).max(600),
    max_rows: tool.schema.number().int().min(1).max(200).default(80),
  },
  async execute(args, context) {
    const incident = incidentId(args.incident_id)
    const file = await capturePath(args.file)
    const base = boundedFilter(args.base_filter)
    const anomaly = [
      "tcp.flags.reset == 1",
      "tcp.analysis.retransmission",
      "tcp.analysis.fast_retransmission",
      "tcp.analysis.duplicate_ack",
      "tcp.flags.syn == 1 && tcp.flags.ack == 0",
      "_ws.expert.severity == error",
    ].join(" || ")
    const command = await runLimited("tshark", [
      "-n", "-r", file, "-Y", `(${base}) && (${anomaly})`,
      "-T", "fields",
      "-E", "header=y", "-E", "separator=|", "-E", "occurrence=f",
      "-e", "frame.number", "-e", "frame.time_epoch", "-e", "ip.src", "-e", "ipv6.src",
      "-e", "tcp.srcport", "-e", "ip.dst", "-e", "ipv6.dst", "-e", "tcp.dstport",
      "-e", "tcp.flags", "-e", "_ws.expert.message",
    ], 90_000, 750_000)
    const compact = compactCommand(command, boundedInt(args.max_rows, 1, 200, "max_rows"))
    return JSON.stringify({ sample_only: true, result: compact }, null, 2)
  },
})

export const extract = tool({
  description: "Create a small time-bounded temporary PCAPNG copy",
  args: {
    incident_id: tool.schema.string(),
    file: tool.schema.string(),
    from: tool.schema.string(),
    to: tool.schema.string(),
  },
  async execute(args, context) {
    const incident = incidentId(args.incident_id)
    const file = await capturePath(args.file)
    const from = isoTime(args.from, "from")
    const to = isoTime(args.to, "to")
    const duration = new Date(to).getTime() - new Date(from).getTime()
    if (duration <= 0 || duration > 15 * 60 * 1_000) {
      throw new Error("extract window must be positive and no longer than 15 minutes")
    }
    await assertEditcapDiscardSecrets()
    const output = await outputPath(context.directory, incident, "time-extract", "pcapng")
    const command = await runLimited("editcap", ["-A", from, "-B", to, "--discard-all-secrets", file, output], 120_000, 64_000, output)
    const bytes = command.exitCode === 0 && !command.generatedOutputLimited ? await assertGeneratedSize(output) : null
    const result = { temporary_file: output, bytes, ...compactCommand(command, 30) }
    return JSON.stringify({ result }, null, 2)
  },
})

export const filter = tool({
  description: "Create a display-filtered PCAPNG from an incident-local time extract",
  args: {
    incident_id: tool.schema.string(),
    input: tool.schema.string(),
    display_filter: tool.schema.string().min(1).max(600),
    max_packets_read: tool.schema.number().int().min(1).max(500000).default(100000),
  },
  async execute(args, context) {
    const incident = incidentId(args.incident_id)
    const input = await tempInputPath(context.directory, incident, args.input)
    const displayFilter = boundedFilter(args.display_filter)
    const output = await outputPath(context.directory, incident, "flow-filter", "pcapng")
    const command = await runLimited("tshark", [
      "-n", "-r", input, "-Y", displayFilter, "-c",
      String(boundedInt(args.max_packets_read, 1, 500000, "max_packets_read")),
      "-w", output,
    ], 120_000, 64_000, output)
    const bytes = command.exitCode === 0 && !command.generatedOutputLimited ? await assertGeneratedSize(output) : null
    const result = { temporary_file: output, bytes, ...compactCommand(command, 30) }
    return JSON.stringify({ result }, null, 2)
  },
})

export const compare = tool({
  description: "Compare bounded flow signatures and timing across two capture files",
  args: {
    incident_id: tool.schema.string(),
    file_a: tool.schema.string(),
    file_b: tool.schema.string(),
    display_filter: tool.schema.string().min(1).max(600),
    max_rows_per_file: tool.schema.number().int().min(1).max(200).default(100),
  },
  async execute(args, context) {
    const incident = incidentId(args.incident_id)
    const fileA = await capturePath(args.file_a)
    const fileB = await capturePath(args.file_b)
    const displayFilter = boundedFilter(args.display_filter)
    const maxRows = boundedInt(args.max_rows_per_file, 1, 200, "max_rows_per_file")
    const fields = [
      "-T", "fields", "-E", "separator=|", "-E", "occurrence=f",
      "-e", "frame.number", "-e", "frame.time_epoch", "-e", "ip.src", "-e", "ipv6.src",
      "-e", "tcp.srcport", "-e", "udp.srcport", "-e", "ip.dst", "-e", "ipv6.dst",
      "-e", "tcp.dstport", "-e", "udp.dstport", "-e", "tcp.seq", "-e", "tcp.ack",
      "-e", "tcp.flags", "-e", "frame.len",
    ]
    const [a, b] = await Promise.all([
      runLimited("tshark", ["-n", "-r", fileA, "-Y", displayFilter, ...fields], 90_000, 500_000),
      runLimited("tshark", ["-n", "-r", fileB, "-Y", displayFilter, ...fields], 90_000, 500_000),
    ])
    const result = { file_a: compactCommand(a, maxRows), file_b: compactCommand(b, maxRows) }
    return JSON.stringify({ interpretation: "Compare signatures with possible clock offset; matching rows are not automatically duplicate errors.", result }, null, 2)
  },
})

export const frames = tool({
  description: "Export a bounded header-only frame sample; payload fields are intentionally unavailable",
  args: {
    incident_id: tool.schema.string(),
    input: tool.schema.string(),
    display_filter: tool.schema.string().min(1).max(600),
    max_rows: tool.schema.number().int().min(1).max(100).default(30),
  },
  async execute(args, context) {
    const incident = incidentId(args.incident_id)
    const input = await tempInputPath(context.directory, incident, args.input)
    const displayFilter = boundedFilter(args.display_filter)
    const maxRows = boundedInt(args.max_rows, 1, 100, "max_rows")
    const command = await runLimited("tshark", [
      "-n", "-r", input, "-Y", displayFilter,
      "-T", "fields", "-E", "header=y", "-E", "separator=|", "-E", "occurrence=f",
      "-e", "frame.number", "-e", "frame.time_epoch", "-e", "frame.len",
      "-e", "eth.src", "-e", "eth.dst", "-e", "ip.src", "-e", "ipv6.src",
      "-e", "ip.dst", "-e", "ipv6.dst", "-e", "_ws.col.Protocol",
      "-e", "tcp.srcport", "-e", "udp.srcport", "-e", "tcp.dstport", "-e", "udp.dstport",
      "-e", "tcp.seq", "-e", "tcp.ack", "-e", "tcp.flags", "-e", "_ws.expert.message",
    ], 60_000, 500_000)
    const result = compactCommand(command, maxRows)
    return JSON.stringify({ payload_exported: false, result }, null, 2)
  },
})
