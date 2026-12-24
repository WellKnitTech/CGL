import type { CollectionKind } from "./types";

export function kindLabel(kind: CollectionKind): string {
  switch (kind) {
    case "uac_synology":
      return "UAC · Synology";
    case "uac_esxi":
      return "UAC · ESXi";
    case "uac_linux":
      return "UAC · Linux";
    case "uac_macos":
      return "UAC · macOS";
    case "uac_unix":
      return "UAC · Unix";
    case "velo_windows":
      return "Velociraptor · Windows";
    case "velo_files":
      return "Velociraptor · Files";
    case "velo_offline":
      return "Velociraptor · Offline";
    case "disk_image":
      return "Disk Image";
    case "memory_image":
      return "Memory Image";
    case "cloud_aws":
      return "Cloud · AWS";
    case "cloud_azure":
      return "Cloud · Azure";
    case "cloud_gcp":
      return "Cloud · GCP";
    case "cloud_m365":
      return "Cloud · M365";
    case "network_pcap":
      return "Network · PCAP";
    case "network_flow":
      return "Network · Flow";
    case "zeek":
      return "Zeek";
    case "email_mailbox":
      return "Email · Mailbox";
    case "browser_artifacts":
      return "Browser Artifacts";
    case "mobile_backup":
      return "Mobile Backup";
    case "identity_logs":
      return "Identity Logs";
    case "container_image":
      return "Container Image";
    case "database":
      return "Database";
    default:
      return "Unclassified";
  }
}

/** Badge class strings reused from `src/components/ui/badge.tsx` variants —
 *  no new CSS. Queued-for-Linux-worker kinds use `warn`; everything
 *  classified uses `kind`; unclassified uses `default`. */
export function kindBadgeClass(kind: CollectionKind): string {
  if (kind === "disk_image" || kind === "memory_image" || kind === "network_pcap" || kind === "network_flow" || kind === "zeek" || kind === "email_mailbox" || kind === "browser_artifacts" || kind === "mobile_backup" || kind === "identity_logs" || kind === "container_image" || kind === "database") return "bg-warn/20 text-warn";
  if (kind === "unknown") return "bg-surface-2 text-muted";
  return "bg-accent/15 text-fg";
}

export function osFamily(kind: CollectionKind): string {
  if (kind === "velo_windows" || kind === "velo_files" || kind === "velo_offline") return "windows";
  if (kind === "uac_macos") return "macos";
  if (kind === "uac_esxi") return "esxi";
  if (kind === "uac_unix") return "unix";
  if (kind === "uac_synology" || kind === "uac_linux") return "linux";
  return "unknown";
}
