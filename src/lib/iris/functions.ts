import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { authMiddleware } from "@/lib/auth/middleware";

const createInput = z.object({
  kind: z.enum(["task", "evidence", "ioc", "asset"]),
  payload: z.record(z.string(), z.unknown()),
});

export const loadIrisWorkspace = createServerFn({ method: "GET" })
  .middleware([authMiddleware])
  .handler(async () => {
    const { getCaseWorkspace } = await import("./api.server");
    return getCaseWorkspace();
  });

export const createIrisCaseObject = createServerFn({ method: "POST" })
  .middleware([authMiddleware])
  .validator(createInput)
  .handler(async ({ data }) => {
    const { createCaseObject } = await import("./api.server");
    return createCaseObject(data.kind, data.payload);
  });
