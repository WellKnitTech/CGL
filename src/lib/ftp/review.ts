export type ReviewStatus = "pending" | "in_progress" | "finished" | "na";

export type ReviewEntry = {
  status: ReviewStatus;
  /** Required when status is "na" (.1 C2) — short free text, min 3 chars. */
  reason: string;
  by: string;
  at: string;
  /** OS user stamped by the server (USERNAME, UPN when available) — .1 C3. */
  osUser?: string;
};

export type ReviewMap = Record<string, ReviewEntry>;

const KEY = (db: string) => `ftp50.review::${db}`;

/** .1 C2: map the pre-.1 checkbox vocabulary onto the sign-off states. */
export function mapLegacyStatus(raw: string): ReviewStatus {
  if (raw === "open") return "pending";
  if (raw === "done") return "finished";
  return raw as ReviewStatus;
}

/** Legacy-map every entry of a stored ReviewMap (old localStorage cases). */
export function normalizeReviewMap(map: ReviewMap): ReviewMap {
  const out: ReviewMap = {};
  for (const [id, e] of Object.entries(map)) {
    out[id] = { ...e, status: mapLegacyStatus(e.status) };
  }
  return out;
}

export function loadReview(dbPath: string): ReviewMap {
  if (typeof window === "undefined") return {};
  try {
    const raw = localStorage.getItem(KEY(dbPath));
    return raw ? normalizeReviewMap(JSON.parse(raw) as ReviewMap) : {};
  } catch {
    return {};
  }
}

export function saveReview(dbPath: string, map: ReviewMap) {
  if (typeof window === "undefined") return;
  localStorage.setItem(KEY(dbPath), JSON.stringify(map));
}
