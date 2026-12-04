import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { authMiddleware } from "@/lib/auth/middleware";

const text = z.string().max(2048).nullable().optional();
const secret = z.string().max(4096).nullable().optional();

const providerPatch = z.object({
  baseUrl: text,
  apiKey: secret,
  enabled: z.boolean().optional(),
});

const patchInput = z.object({
  iris: z.object({ baseUrl: text, caseId: text, apiKey: secret }).optional(),
  enrichment: z.object({ virustotalApiKey: secret, mispUrl: text, mispAuthKey: secret }).optional(),
  models: z.object({ providers: z.record(z.string(), providerPatch).optional() }).optional(),
});

export const loadSettings = createServerFn({ method: "GET" })
  .middleware([authMiddleware])
  .handler(async () => {
    const { getSettingsView } = await import("./store.server");
    return getSettingsView();
  });

export const saveSettings = createServerFn({ method: "POST" })
  .middleware([authMiddleware])
  .validator(patchInput)
  .handler(async ({ data }) => {
    const { saveSettingsPatch } = await import("./store.server");
    return saveSettingsPatch(data);
  });
