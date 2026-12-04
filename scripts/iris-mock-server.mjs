import { createServer } from "node:http";

const caseId = Number(process.env.IRIS_MOCK_CASE_ID || "123");
const port = Number(process.env.IRIS_MOCK_PORT || "8091");
const caseData = {
  tasks: [
    { id: 101, task_title: "Review LAB-01 logon activity", task_status_id: 1, status_name: "To do", task_description: "Synthetic task for the CGL prototype.", task_tags: "synthetic,cgl", task_assignees: [] },
  ],
  tasks_status: [
    { id: 1, status_name: "To do" },
    { id: 2, status_name: "In progress" },
    { id: 3, status_name: "Done" },
  ],
  evidences: [
    { id: 201, filename: "LAB-01.E01", file_size: 1024, file_hash: "a".repeat(64), file_description: "Synthetic metadata only.", date_added: "2026-01-01T00:00:00Z" },
  ],
  ioc: [
    { ioc_id: 301, ioc_value: "198.51.100.23", ioc_type_id: 3, ioc_type: "ip-dst", ioc_description: "Documentation-only TEST-NET address.", ioc_tags: "synthetic", tlp_name: "clear" },
  ],
  assets: [
    { asset_id: 401, asset_name: "LAB-01", asset_type_id: 9, asset_type: "Windows - Computer", asset_ip: "192.0.2.10", asset_domain: "lab.invalid", asset_description: "Synthetic asset.", asset_tags: "synthetic", asset_compromise_status: "Unspecified" },
  ],
};

const routes = new Map([
  ["/case/tasks/list", { key: "tasks", method: "GET" }],
  ["/case/tasks/add", { key: "tasks", method: "POST" }],
  ["/case/evidences/list", { key: "evidences", method: "GET" }],
  ["/case/evidences/add", { key: "evidences", method: "POST" }],
  ["/case/ioc/list", { key: "ioc", method: "GET" }],
  ["/case/ioc/add", { key: "ioc", method: "POST" }],
  ["/case/assets/list", { key: "assets", method: "GET" }],
  ["/case/assets/add", { key: "assets", method: "POST" }],
]);

const server = createServer(async (request, response) => {
  const url = new URL(request.url || "/", "http://127.0.0.1");
  const route = routes.get(url.pathname);
  if (!request.headers.authorization?.startsWith("Bearer ")) {
    return send(response, 401, "API bearer is required", null);
  }
  if (url.searchParams.get("cid") !== String(caseId)) {
    return send(response, 403, "Wrong or missing case ID", null);
  }
  if (!route || request.method !== route.method) return send(response, 404, "Unsupported mock route", null);

  if (route.method === "GET") {
    return send(response, 200, "", route.key === "tasks"
      ? { tasks: caseData.tasks, tasks_status: caseData.tasks_status }
      : { [route.key]: caseData[route.key] });
  }

  let payload;
  try {
    let raw = "";
    for await (const chunk of request) raw += chunk;
    payload = JSON.parse(raw);
  } catch {
    return send(response, 400, "Expected JSON body", null);
  }
  const id = Math.max(0, ...caseData[route.key].map((item) => Number(item.id ?? item.ioc_id ?? item.asset_id))) + 1;
  let item;
  if (route.key === "tasks") {
    const status = caseData.tasks_status.find((entry) => entry.id === payload.task_status_id);
    item = { id, ...payload, status_name: status?.status_name || "Unknown", task_open_date: new Date().toISOString(), task_assignees: [] };
  } else if (route.key === "evidences") {
    item = { id, ...payload, file_size: Number(payload.file_size || 0), date_added: new Date().toISOString() };
  } else if (route.key === "ioc") {
    item = { ioc_id: id, ...payload, ioc_type: `type-${payload.ioc_type_id}`, tlp_name: `TLP-${payload.ioc_tlp_id}` };
  } else {
    item = { asset_id: id, ...payload, asset_type: `type-${payload.asset_type_id}` };
  }
  caseData[route.key].push(item);
  return send(response, 200, "Synthetic object created", item);
});

server.listen(port, "127.0.0.1", () => {
  console.log(`Synthetic IRIS mock listening at http://127.0.0.1:${port} (case ${caseId})`);
});

function send(response, status, message, data) {
  response.writeHead(status, { "content-type": "application/json" });
  response.end(JSON.stringify({ status: status < 400 ? "success" : "error", message, data }));
}
