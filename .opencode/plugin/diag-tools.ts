import type { Plugin } from "@opencode-ai/plugin"
import { lookup } from "../../tools/inventory.ts"
import {
  catalog,
  inspect,
  conversations,
  anomalies,
  extract,
  filter,
  compare,
  frames,
} from "../../tools/pcap.ts"

export default (async () => {
  return {
    tool: {
      inventory_lookup: lookup,
      pcap_catalog: catalog,
      pcap_inspect: inspect,
      pcap_conversations: conversations,
      pcap_anomalies: anomalies,
      pcap_extract: extract,
      pcap_filter: filter,
      pcap_compare: compare,
      pcap_frames: frames,
    },
  }
}) satisfies Plugin
