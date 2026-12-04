import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { authMiddleware } from "@/lib/auth/middleware";

/**
 * Server-mediated, disk-backed review + mill status (.1 Slices 2–3).
 * Same pattern as settings/IRIS: thin server functions over a server-only
 * store. A second browser on the same VM reads the same sidecar, so sign-off
 * is cross-seat canonical — localStorage becomes a demo/offline cache only.
 */

const reviewInput = z
  .object({
    eventId: z.string().max(64).optional(),
    artifactId: z.string().min(1).max(512),
    status: z.enum(["pending", "in_progress", "finished", "na"]),
    by: z.string().max(8),
    reason: z.string().max(512).optional(),
    seatId: z.string().max(64).optional(),
  })
  .superRefine((v, ctx) => {
    // .1 C2: NA without a reason is an invalid write — fail closed at the boundary.
    if (v.status === "na" && (v.reason ?? "").trim().length < 3) {
      ctx.addIssue({
        code: "custom",
        message: "N/A requires a reason (at least 3 characters).",
      });
    }
  });

export const loadMillReview = createServerFn({ method: "GET" })
  .middleware([authMiddleware])
  .handler(async () => {
    const { loadReviewLog } = await import("./mill-store.server");
    return loadReviewLog();
  });

export const saveMillReviewEvent = createServerFn({ method: "POST" })
  .middleware([authMiddleware])
  .validator(reviewInput)
  .handler(async ({ data }) => {
    const { appendReviewEvent } = await import("./mill-store.server");
    return appendReviewEvent(data);
  });

export const loadMillDiskStatus = createServerFn({ method: "GET" })
  .middleware([authMiddleware])
  .handler(async () => {
    const { readMillStatus } = await import("./mill-store.server");
    return readMillStatus();
  });
