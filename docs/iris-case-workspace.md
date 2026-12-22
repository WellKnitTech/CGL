# CGL ↔ DFIR-IRIS case workspace prototype

The workbench's **IRIS case** tab is an optional, server-mediated view of one explicitly configured IRIS case. CGL still owns local collection processing provenance and per-CSV review state; IRIS owns its case objects and its task assignment/status. This prototype is separate from the unattended mill and does not change the Windows `.1` mill path.

## Configure one case

Set these variables in the **CGL server process environment**, then restart the app:

```sh
export CGL_IRIS_BASE_URL="https://iris.example.invalid"
export CGL_IRIS_CASE_ID="123"
export CGL_IRIS_API_KEY="<IRIS API key>"
npm run dev -- --host 127.0.0.1
```

PowerShell equivalent:

```powershell
$env:CGL_IRIS_BASE_URL = "https://iris.example.invalid"
$env:CGL_IRIS_CASE_ID = "123"
$env:CGL_IRIS_API_KEY = "<IRIS API key>"
npm run dev -- --host 127.0.0.1
```

Use the IRIS web/API origin, not a browser-side URL. Production URLs must use HTTPS. Plain HTTP is accepted only for localhost mock testing. Do not use `VITE_` variables, put the key in browser code, commit it, or store it in browser storage. The browser calls authenticated CGL server functions; only those functions read `CGL_IRIS_API_KEY` and send it as `Authorization: Bearer …`. The case ID is server-configured and is never accepted from a browser request.

The app expects all three values. With none or only some set, IRIS is simply off and the IRIS tab explains how to configure it — nothing else in the workbench depends on IRIS. Invalid values only matter once all three are present; `getIrisConfigFromStore` never throws, so a bad IRIS config can never take the app down. One CGL app instance maps to one IRIS case. Use a separate configured workspace for another case.

The prototype uses CGL's existing `authMiddleware` and same-site request checks. The shipped dev default has authentication disabled and a shared development identity; do not expose that development server to an untrusted network. For a shared deployment, enable and configure CGL authentication before enabling IRIS writes.

## Supported API surface

The implementation is pinned to the **IRIS 2.4.27 documentation / API v2.0.4**: [versioned API reference](https://docs.dfir-iris.org/2.4.27/_static/iris_api_reference_v2.0.4.html). API v2.0 requires a `cid` query parameter for case-scoped requests. This prototype uses the routes and field names documented by that reference; it does not substitute newer `/api/v2/...` routes.

| Method | IRIS route | Purpose |
|---|---|---|
| GET | `/case/tasks/list?cid=<configured case>` | Read tasks and task statuses |
| GET | `/case/evidences/list?cid=<configured case>` | Read evidence metadata |
| GET | `/case/ioc/list?cid=<configured case>` | Read IOCs |
| GET | `/case/assets/list?cid=<configured case>` | Read assets |
| POST | `/case/tasks/add?cid=<configured case>` | Create one task |
| POST | `/case/evidences/add?cid=<configured case>` | Register evidence metadata only |
| POST | `/case/ioc/add?cid=<configured case>` | Create one IOC |
| POST | `/case/assets/add?cid=<configured case>` | Create one asset |

The create bodies follow the v2.0.4 schema: tasks use `task_assignees_id` (integer array), `task_status_id` (integer), `task_title`, `task_description`, and `task_tags`; evidence uses `filename` plus optional string metadata fields such as `file_size`, `file_hash`, and `file_description`; IOCs use integer `ioc_type_id` and `ioc_tlp_id` plus `ioc_value`, `ioc_description`, and `ioc_tags`; assets use string `asset_type_id`, `asset_name`, and optional documented fields. The form asks for IDs where IRIS needs IDs; it does not guess lookup values.

Every read is read-only. Writes require submitting a visible form. Evidence registration sends metadata only: no binary upload. The prototype has no delete/update controls, no bulk IOC promotion, and no automatic asset linking or merging. API errors and offline state are shown in the tab; credentials and raw IRIS response bodies are not returned to the browser.

## Duplicate/retry behavior and limits

Before a create, the server reads that object's list for the configured case and checks for a matching task, evidence filename/hash, IOC value/type, or asset name/type and any supplied IP/domain. A detected match is shown as a no-op; identical in-flight submissions in one server process are coalesced. This reduces accidental duplicate writes and handles a retry after a successful response was lost when the new object is visible in the list.

IRIS API v2.0.4 does not expose an idempotency-key contract for these legacy create routes. A network interruption can leave the outcome uncertain, and independent CGL server workers can race. If a create times out, refresh the case and inspect IRIS before trying again; do not assume the request failed. Duplicate detection is a prototype guard, not a distributed transaction guarantee. This integration does not synchronize CGL per-CSV review events or local processing records into IRIS.

## Mock test

The repository includes a local-only synthetic IRIS server. It binds to `127.0.0.1:8091`, serves one synthetic case (CID `123`), supports only the documented list/create routes, and keeps create actions in memory. It contains no real case data or credentials.

Terminal 1:

```sh
npm run mock:iris
```

Terminal 2:

```sh
export VITE_AUTH_ENABLED="false" # local mock only; do not expose this development server
export CGL_IRIS_BASE_URL="http://127.0.0.1:8091"
export CGL_IRIS_CASE_ID="123"
export CGL_IRIS_API_KEY="local-mock-key"
npm run dev -- --host 127.0.0.1
```

Open the workbench's **IRIS case** tab. The synthetic task, evidence, IOC, and asset should be visible; create actions update the in-memory mock until it stops. These localhost-only settings are for the mock and must not be used as production configuration.

The API test separately starts its own loopback mock server and exercises the actual fetch client, route/query construction, bearer header, schema payloads, and duplicate detection. It never contacts a real IRIS server:

```sh
node --experimental-strip-types --test src/lib/iris/api.test.ts
```

## Real-instance smoke checklist (staging case only)

- [ ] Confirm IRIS is version **2.4.27** and reports API **v2.0.4** in Server settings.
- [ ] Create or choose a disposable staging case; use a least-privilege API account that can read and add only the object types being tested.
- [ ] Set the three `CGL_IRIS_*` variables only in the CGL server environment; confirm the key is absent from browser storage, page source, and browser network responses.
- [ ] Open **IRIS case** and verify the configured CID and all four context sections match that case.
- [ ] Add one synthetic task, evidence metadata record, IOC, and asset; confirm each appears only in the configured case in IRIS.
- [ ] Confirm the asset appears in the case list with the default **Unspecified** analysis status.
- [ ] Confirm evidence registration did not upload a file, and no asset was silently merged or linked.
- [ ] Submit one matching object again and verify the UI reports a duplicate/no-op. Test a simulated offline/timeout condition and inspect IRIS before retrying.
- [ ] Verify errors remain visible, then remove synthetic test objects manually in IRIS if required; the CGL prototype has no destructive controls.
- [ ] Rotate/revoke the test API key and restart CGL to verify server-side configuration handling.

No real IRIS instance or production credentials were available during prototype verification; this smoke checklist remains outstanding.
