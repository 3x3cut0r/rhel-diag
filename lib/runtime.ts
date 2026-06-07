import { spawn } from "node:child_process"
import { mkdir, readdir, realpath, stat, unlink } from "node:fs/promises"
import path from "node:path"

export const CAPTURE_ROOT = process.env.RHEL_DIAG_PCAP_ROOT || "/var/log/dumpcap"

const DEFAULT_TIMEOUT_MS = Number(process.env.RHEL_DIAG_TOOL_TIMEOUT_MS || 60_000)
const DEFAULT_MAX_BYTES = Number(process.env.RHEL_DIAG_TOOL_MAX_BYTES || 512_000)
const DEFAULT_MAX_GENERATED_BYTES = Number(process.env.RHEL_DIAG_MAX_GENERATED_BYTES || 536_870_912)
const DEFAULT_TEMP_MAX_AGE_MS = Number(process.env.RHEL_DIAG_TEMP_MAX_AGE_MS || 24 * 60 * 60 * 1_000)
const TOOL_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"

export function incidentId(value: string): string {
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/.test(value)) {
    throw new Error("incident_id must match [A-Za-z0-9][A-Za-z0-9._-]{0,79}")
  }
  return value
}

export function boundedInt(value: number, min: number, max: number, name: string): number {
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`)
  }
  return value
}

export function boundedFilter(value: string): string {
  const filter = value.trim()
  if (!filter || filter.length > 600 || /[\r\n\0]/.test(filter)) {
    throw new Error("display_filter must be 1-600 characters without control characters")
  }
  return filter
}

export function isoTime(value: string, name: string): string {
  const parsed = new Date(value)
  if (!value || Number.isNaN(parsed.getTime())) {
    throw new Error(`${name} must be an ISO-8601 timestamp`)
  }
  return parsed.toISOString()
}

function isWithin(root: string, candidate: string): boolean {
  const relative = path.relative(root, candidate)
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative))
}

export async function capturePath(value: string): Promise<string> {
  const root = await realpath(CAPTURE_ROOT)
  const candidate = await realpath(path.resolve(value))
  if (!isWithin(root, candidate)) {
    throw new Error(`capture path is outside ${CAPTURE_ROOT}`)
  }
  if (!/\.(pcap|pcapng)(\.gz)?$/i.test(candidate)) {
    throw new Error("capture path must end in .pcap, .pcapng, .pcap.gz or .pcapng.gz")
  }
  return candidate
}

export async function tempPcapDir(worktree: string, incident: string): Promise<string> {
  const safeIncident = incidentId(incident)
  const root = path.join(worktree, "tmp", safeIncident, "pcap")
  await mkdir(root, { recursive: true, mode: 0o750 })
  await cleanupOldTempFiles(root)
  return root
}

async function cleanupOldTempFiles(root: string): Promise<void> {
  const maxAgeMs = boundedInt(DEFAULT_TEMP_MAX_AGE_MS, 60_000, 30 * 24 * 60 * 60 * 1_000, "temp_max_age_ms")
  const now = Date.now()
  for (const entry of await readdir(root, { withFileTypes: true })) {
    if (!entry.isFile()) continue
    const file = path.join(root, entry.name)
    try {
      const info = await stat(file)
      if (now - info.mtimeMs > maxAgeMs) {
        await unlink(file)
      }
    } catch {
      // Best-effort cleanup only.
    }
  }
}

export async function tempInputPath(worktree: string, incident: string, value: string): Promise<string> {
  const root = await realpath(await tempPcapDir(worktree, incident))
  const candidate = await realpath(path.resolve(value))
  if (!isWithin(root, candidate)) {
    throw new Error(`input must be a generated temporary file below ${root}`)
  }
  return candidate
}

export async function outputPath(
  worktree: string,
  incident: string,
  label: string,
  extension: string,
): Promise<string> {
  const root = await tempPcapDir(worktree, incident)
  const stamp = new Date().toISOString().replace(/[:.]/g, "-")
  return path.join(root, `${stamp}-${label}.${extension}`)
}

export async function assertGeneratedSize(file: string): Promise<number> {
  const info = await stat(file)
  if (info.size > DEFAULT_MAX_GENERATED_BYTES) {
    await unlink(file)
    throw new Error(
      `generated capture exceeded ${DEFAULT_MAX_GENERATED_BYTES} bytes and was removed`,
    )
  }
  return info.size
}

export type CommandResult = {
  command: string
  args: string[]
  exitCode: number | null
  timedOut: boolean
  outputLimited: boolean
  generatedOutputLimited: boolean
  stdout: string
  stderr: string
}

export async function runLimited(
  command: string,
  args: string[],
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxBytes = DEFAULT_MAX_BYTES,
  generatedOutput?: string,
): Promise<CommandResult> {
  boundedInt(timeoutMs, 1_000, 300_000, "timeout_ms")
  boundedInt(maxBytes, 4_096, 2_000_000, "max_bytes")

  return await new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      shell: false,
      stdio: ["ignore", "pipe", "pipe"],
      env: {
        PATH: TOOL_PATH,
        LANG: process.env.LANG || "C.UTF-8",
        LC_ALL: process.env.LC_ALL || "C.UTF-8",
        WIRESHARK_CONFIG_DIR: "/nonexistent",
      },
    })
    let stdout = Buffer.alloc(0)
    let stderr = Buffer.alloc(0)
    let outputLimited = false
    let generatedOutputLimited = false
    let timedOut = false

    const collect = (target: "stdout" | "stderr", chunk: Buffer) => {
      const current = target === "stdout" ? stdout : stderr
      const remaining = maxBytes - stdout.length - stderr.length
      if (remaining <= 0) {
        outputLimited = true
        child.kill("SIGTERM")
        return
      }
      const next = Buffer.concat([current, chunk.subarray(0, remaining)])
      if (target === "stdout") stdout = next
      else stderr = next
      if (chunk.length > remaining) {
        outputLimited = true
        child.kill("SIGTERM")
      }
    }

    child.stdout.on("data", (chunk: Buffer) => collect("stdout", chunk))
    child.stderr.on("data", (chunk: Buffer) => collect("stderr", chunk))
    child.on("error", reject)

    const timer = setTimeout(() => {
      timedOut = true
      child.kill("SIGTERM")
      setTimeout(() => child.kill("SIGKILL"), 2_000).unref()
    }, timeoutMs)
    const generatedTimer = generatedOutput
      ? setInterval(async () => {
          try {
            if ((await stat(generatedOutput)).size > DEFAULT_MAX_GENERATED_BYTES) {
              generatedOutputLimited = true
              child.kill("SIGTERM")
              await unlink(generatedOutput).catch(() => undefined)
            }
          } catch {
            // The output file may not exist yet.
          }
        }, 500)
      : undefined

    child.on("close", (exitCode) => {
      clearTimeout(timer)
      if (generatedTimer) clearInterval(generatedTimer)
      resolve({
        command,
        args,
        exitCode,
        timedOut,
        outputLimited,
        generatedOutputLimited,
        stdout: redactOutput(stdout.toString("utf8")),
        stderr: redactOutput(stderr.toString("utf8")),
      })
    })
  })
}

export function redactOutput(value: string): string {
  return value
    .replace(/([A-Za-z_][A-Za-z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY)[A-Za-z0-9_]*=)[^\s|;]+/gi, "$1[REDACTED]")
    .replace(/(Authorization:\s*(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]+/gi, "$1[REDACTED]")
    .replace(/((?:https?|ftp):\/\/[^\s:@/]+:)[^\s@/]+(@)/gi, "$1[REDACTED]$2")
    .replace(/-----BEGIN [^-]+PRIVATE KEY-----[\s\S]*?-----END [^-]+PRIVATE KEY-----/g, "[REDACTED PRIVATE KEY]")
}

export function compactCommand(result: CommandResult, maxLines = 120) {
  const lines = result.stdout.split(/\r?\n/).filter(Boolean)
  return {
    exit_code: result.exitCode,
    timed_out: result.timedOut,
    output_limited: result.outputLimited,
    generated_output_limited: result.generatedOutputLimited,
    stderr: result.stderr.slice(0, 4_000),
    output: lines.slice(0, maxLines),
    omitted_lines: Math.max(0, lines.length - maxLines),
  }
}
