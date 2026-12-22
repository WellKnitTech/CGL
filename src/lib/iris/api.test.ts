import assert from "node:assert/strict";
import { createServer } from "node:http";
import { test } from "node:test";
import { createCaseObject, getCaseWorkspace, getIrisConfig, getIrisConfigFromStore, type IrisConfig } from "./api.server.ts";

const API_KEY = "synthetic-server-only-key";
const config: IrisConfig = {
  baseUrl: "http://127.0.0.1:0/iris",
  caseId: 73,
  apiKey: API_KEY,
};

type RequestRecord = { method: string; url: string; authorization: string | undefined; body: unknown };

async function withMockIris(
  handler: (request: RequestRecord, response: { status: number; data: unknown }) => unknown,
  run: (serverConfig: IrisConfig, requests: RequestRecord[]) => Promise<void>,
) {
  const requests: RequestRecord[] = [];
  const server = createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    const record: RequestRecord = {
      method: req.method ?? "GET",
      url: req.url ?? "/",
      authorization: req.headers.authorization,
      body: body ? JSON.parse(body) : undefined,
    };
    requests.push(record);
    const result = (await handler(record, { status: 200, data: {} })) as {
      status?: number;
      data?: unknown;
      message?: string;
    };
    res.writeHead(result.status ?? 200, { "content-type": "application/json" });
    res.end(JSON.stringify({ status: "success", message: "", data: result.data ?? {} }));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert(address && typeof address === "object");
  const serverConfig = { ...config, baseUrl: `http://127.0.0.1:${address.port}/iris` };
  try {
    await run(serverConfig, requests);
  } finally {
    await new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
  }
}

test("reads the configured IRIS case through the documented v2.0.4 routes without returning credentials", async () => {
  await withMockIris(
    (request) => {
      if (request.method !== "GET") return { data: {} };
      if (request.url.startsWith("/iris/case/tasks/list")) {
        return { data: { tasks: [{ task_id: 8, task_title: "Review host", task_status_id: 1, status_name: "To do" }], tasks_status: [{ id: 1, status_name: "To do" }] } };
      }
      if (request.url.startsWith("/iris/case/evidences/list")) {
        return { data: { evidences: [{ id: 4, filename: "host.E01", file_hash: "abc" }] } };
      }
      if (request.url.startsWith("/iris/case/ioc/list")) {
        return { data: { ioc: [{ ioc_id: 5, ioc_value: "198.51.100.8", ioc_type: "ip-dst" }] } };
      }
      if (request.url.startsWith("/iris/case/assets/list")) {
        return { data: { assets: [{ asset_id: 6, asset_name: "LAB-01", asset_ip: "198.51.100.10" }] } };
      }
      return { status: 404, data: {} };
    },
    async (serverConfig, requests) => {
      const workspace = await getCaseWorkspace(serverConfig);
      assert.equal(workspace.configured, true);
      assert.equal(workspace.caseId, 73);
      assert.equal(workspace.tasks[0]?.title, "Review host");
      assert.equal(workspace.tasks[0]?.status, "To do");
      assert.equal(workspace.evidences[0]?.filename, "host.E01");
      assert.equal(workspace.iocs[0]?.value, "198.51.100.8");
      assert.equal(workspace.assets[0]?.name, "LAB-01");
      assert.equal(requests.length, 4);
      assert.deepEqual(
        requests.map(({ method, url }) => `${method} ${url}`).sort(),
        [
          "GET /iris/case/assets/list?cid=73",
          "GET /iris/case/evidences/list?cid=73",
          "GET /iris/case/ioc/list?cid=73",
          "GET /iris/case/tasks/list?cid=73",
        ],
      );
      assert.ok(requests.every((request) => request.authorization === `Bearer ${API_KEY}`));
      assert.equal(JSON.stringify(workspace).includes(API_KEY), false);
    },
  );
});

test("creates case-scoped metadata using only documented POST endpoints and payload fields", async () => {
  const posted: RequestRecord[] = [];
  await withMockIris(
    (request) => {
      if (request.method === "POST") {
        posted.push(request);
        return { data: { id: posted.length, ...request.body as object } };
      }
      if (request.url.startsWith("/iris/case/tasks/list")) return { data: { tasks: [], tasks_status: [] } };
      if (request.url.startsWith("/iris/case/evidences/list")) return { data: { evidences: [] } };
      if (request.url.startsWith("/iris/case/ioc/list")) return { data: { ioc: [] } };
      if (request.url.startsWith("/iris/case/assets/list")) return { data: { assets: [] } };
      return { status: 404, data: {} };
    },
    async (serverConfig) => {
      await createCaseObject("task", {
        task_title: "Review LAB-01",
        task_description: "Check parsed findings",
        task_status_id: 1,
        task_assignees_id: [],
        task_tags: "cgl",
      }, serverConfig);
      await createCaseObject("evidence", {
        filename: "LAB-01.E01",
        file_size: "1024",
        file_hash: "abc123",
        file_description: "Metadata only; no binary upload",
      }, serverConfig);
      await createCaseObject("ioc", {
        ioc_type_id: 3,
        ioc_tlp_id: 1,
        ioc_value: "198.51.100.8",
        ioc_description: "Synthetic IOC",
        ioc_tags: "cgl",
      }, serverConfig);
      await createCaseObject("asset", {
        asset_type_id: "9",
        asset_name: "LAB-01",
        asset_ip: "198.51.100.10",
        cid: 999,
        api_key: API_KEY,
      }, serverConfig);
      assert.deepEqual(
        posted.map((request) => request.url),
        [
          "/iris/case/tasks/add?cid=73",
          "/iris/case/evidences/add?cid=73",
          "/iris/case/ioc/add?cid=73",
          "/iris/case/assets/add?cid=73",
        ],
      );
      assert.deepEqual(posted[0]?.body, {
        task_assignees_id: [],
        task_description: "Check parsed findings",
        task_status_id: 1,
        task_tags: "cgl",
        task_title: "Review LAB-01",
      });
      assert.deepEqual(posted[1]?.body, {
        filename: "LAB-01.E01",
        file_size: "1024",
        file_hash: "abc123",
        file_description: "Metadata only; no binary upload",
      });
      assert.deepEqual(posted[2]?.body, {
        ioc_type_id: 3,
        ioc_tlp_id: 1,
        ioc_value: "198.51.100.8",
        ioc_description: "Synthetic IOC",
        ioc_tags: "cgl",
      });
      assert.deepEqual(posted[3]?.body, {
        asset_type_id: "9",
        asset_name: "LAB-01",
        analysis_status_id: "1",
        asset_ip: "198.51.100.10",
      });
      assert.ok(posted.every((request) => request.authorization === `Bearer ${API_KEY}`));
      assert.ok(posted.every((request) => !request.url.includes("upload")));
    },
  );
});

test("a repeated exact IOC registration is recognized instead of POSTed twice", async () => {
  const posted: RequestRecord[] = [];
  const iocs: Record<string, unknown>[] = [];
  await withMockIris(
    (request) => {
      if (request.url.startsWith("/iris/case/ioc/list")) return { data: { ioc: iocs } };
      if (request.method === "POST" && request.url.startsWith("/iris/case/ioc/add")) {
        posted.push(request);
        const created = { ioc_id: 15, ...request.body as object };
        iocs.push(created);
        return { data: created };
      }
      return { status: 404, data: {} };
    },
    async (serverConfig) => {
      const payload = {
        ioc_type_id: 3,
        ioc_tlp_id: 1,
        ioc_value: "198.51.100.8",
        ioc_description: "Synthetic IOC",
        ioc_tags: "cgl",
      };
      const first = await createCaseObject("ioc", payload, serverConfig);
      const second = await createCaseObject("ioc", payload, serverConfig);
      assert.equal(first.duplicate, false);
      assert.equal(second.duplicate, true);
      assert.equal(posted.length, 1);
      assert.equal(JSON.stringify(second).includes(API_KEY), false);
    },
  );
});

test("asset duplicate matching includes type as well as supplied identifying fields", async () => {
  const posted: RequestRecord[] = [];
  const assets: Record<string, unknown>[] = [
    { asset_id: 6, asset_name: "LAB-01", asset_type_id: 9, asset_ip: "192.0.2.10", asset_domain: "lab.invalid" },
  ];
  await withMockIris(
    (request) => {
      if (request.url.startsWith("/iris/case/assets/list")) return { data: { assets } };
      if (request.method === "POST" && request.url.startsWith("/iris/case/assets/add")) {
        posted.push(request);
        const created = { asset_id: 7, ...request.body as object };
        assets.push(created);
        return { data: created };
      }
      return { status: 404, data: {} };
    },
    async (serverConfig) => {
      const payload = {
        asset_type_id: "1",
        asset_name: "LAB-01",
        asset_ip: "192.0.2.10",
        asset_domain: "lab.invalid",
      };
      const first = await createCaseObject("asset", payload, serverConfig);
      const second = await createCaseObject("asset", payload, serverConfig);
      assert.equal(first.duplicate, false);
      assert.equal(second.duplicate, true);
      assert.equal(posted.length, 1);
    },
  );
});

test("partial IRIS config means the integration is off, not an error", async () => {
  assert.equal(getIrisConfig({ CGL_IRIS_BASE_URL: "https://iris.example.test" }), null);
  assert.equal(getIrisConfig({ CGL_IRIS_BASE_URL: "https://iris.example.test", CGL_IRIS_CASE_ID: "73" }), null);
  assert.equal(getIrisConfigFromStore({ CGL_IRIS_BASE_URL: "http://192.0.2.10", CGL_IRIS_CASE_ID: "73", CGL_IRIS_API_KEY: API_KEY }), null);
  const workspace = await getCaseWorkspace(getIrisConfigFromStore({ CGL_IRIS_BASE_URL: "https://iris.example.test" }));
  assert.equal(workspace.configured, false);
});

test("configuration and HTTP failures never expose the server API key", async () => {
  const unconfigured = await getCaseWorkspace(null);
  assert.equal(unconfigured.configured, false);
  assert.equal(JSON.stringify(unconfigured).includes(API_KEY), false);
  assert.throws(
    () => getIrisConfig({ CGL_IRIS_BASE_URL: "http://192.0.2.10", CGL_IRIS_CASE_ID: "73", CGL_IRIS_API_KEY: API_KEY }),
    (error: unknown) => error instanceof Error && !error.message.includes(API_KEY),
  );
  await withMockIris(
    () => ({ status: 503, data: { api_key: API_KEY } }),
    async (serverConfig) => {
      await assert.rejects(getCaseWorkspace(serverConfig), (error: unknown) =>
        error instanceof Error && error.message.includes("503") && !error.message.includes(API_KEY),
      );
    },
  );
});
