import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";
import { DEMO_CASES } from "./demo-cases.ts";
import { inventoryCsv, toCsv } from "./csv.ts";
import { buildFleet } from "./inventory.ts";
import { idleStages, planStages } from "./plan.ts";
import { kindBadgeClass, kindLabel, osFamily } from "./kind.ts";
import { millCommand, millTaskCommand, pathWarnings, pathsConfig, trimPaths, parsedDiskPath, folderOf, joinWin } from "./paths.ts";
import { foldAssignments, foldEvents, foldLead, foldRoster, isSeatInitials, makeAssign, makeEvent, makeLead, makeRoster, mergeEventLogs, normalizeInitials, teamList } from "./collab.ts";
import { mapLegacyStatus } from "./review.ts";
import { appendReviewEvent, loadReviewLog, millDiskPaths, readMillStatus, reviewSidecarPath } from "./mill-store.server.ts";
import { runPipeline } from "./pipeline.ts";

describe("ftp 5.0 auto mill", () => {
  it("Synology auto-runs sqlite+history and skips Hayabusa", () => {
    const r = runPipeline(DEMO_CASES.find((c) => c.id === "nas-02")!);
    assert.equal(r.kind, "uac_synology");
    assert.equal(r.stages.hayabusa, "skipped");
    assert.equal(r.stages.json_csv, "skipped");
    assert.ok(r.conn.length);
    assert.ok(r.history.some((h) => h.shell === "ash"));
  });

  it("ESXi auto-runs log signals and skips RECmd", () => {
    const r = runPipeline(DEMO_CASES.find((c) => c.id === "esx-n3")!);
    assert.equal(r.kind, "uac_esxi");
    assert.equal(r.stages.recmd, "skipped");
    assert.ok(r.esxi.length);
  });

  it("Velociraptor auto-runs Windows mill and skips UAC stages", () => {
    const r = runPipeline(DEMO_CASES.find((c) => c.id === "win-184")!);
    assert.equal(r.kind, "velo_windows");
    assert.equal(r.stages.hayabusa, "success");
    assert.equal(r.stages.synology_sqlite, "skipped");
  });

  it("Linux auto-parses auth/audit/nginx and skips Hayabusa", () => {
    const r = runPipeline(DEMO_CASES.find((c) => c.id === "app-01")!);
    assert.equal(r.kind, "uac_linux");
    assert.equal(r.stages.hayabusa, "skipped");
    assert.ok(r.linux.length);
  });

  it("plan never enables Hayabusa on UAC", () => {
    assert.equal(planStages("uac_synology").hayabusa, "skip");
    assert.equal(planStages("uac_esxi").json_csv, "skip");
    assert.equal(planStages("velo_windows").synology_sqlite, "skip");
    assert.equal(planStages("uac_linux").linux_logs, "run");
  });

  it("disk_image queues Linux-worker stages and skips Windows/UAC stages", () => {
    const p = planStages("disk_image");
    assert.equal(p.linux, "queued");
    assert.equal(p.image_probe, "queued");
    assert.equal(p.sleuth_kit, "queued");
    assert.equal(p.plaso_timeline, "queued");
    assert.equal(p.volatility, "skip");
    assert.equal(p.extract, "run");
    assert.equal(p.classify, "run");
    assert.equal(p.digest, "run");
    for (const s of ["json_csv", "recmd", "hayabusa", "ez_tools", "synology_sqlite", "esxi_logs", "linux_common", "linux_logs", "cloud_jsonl", "velo_unzip"] as const) {
      assert.equal(p[s], "skip", s);
    }
  });

  it("memory_image queues volatility and skips sleuth_kit", () => {
    const p = planStages("memory_image");
    assert.equal(p.linux, "queued");
    assert.equal(p.volatility, "queued");
    assert.equal(p.image_probe, "queued");
    assert.equal(p.plaso_timeline, "queued");
    assert.equal(p.sleuth_kit, "skip");
    assert.equal(p.hayabusa, "skip");
    assert.equal(p.json_csv, "skip");
  });

  it("cloud kinds run cloud_jsonl, queue plaso, skip Hayabusa", () => {
    for (const kind of ["cloud_aws", "cloud_azure", "cloud_gcp", "cloud_m365"] as const) {
      const p = planStages(kind);
      assert.equal(p.cloud_jsonl, "run", kind);
      assert.equal(p.plaso_timeline, "queued", kind);
      assert.equal(p.hayabusa, "skip", kind);
      assert.equal(p.json_csv, "skip", kind);
      assert.equal(p.linux, "skip", kind);
    }
  });

  it("velo_files runs RECmd/Hayabusa/EZ, skips JSON→CSV and velo_unzip", () => {
    const p = planStages("velo_files");
    assert.equal(p.json_csv, "skip");
    assert.equal(p.recmd, "run");
    assert.equal(p.hayabusa, "run");
    assert.equal(p.ez_tools, "run");
    assert.equal(p.velo_unzip, "skip");
    assert.equal(p.linux, "skip");
  });

  it("velo_offline is velo_files plus velo_unzip", () => {
    const p = planStages("velo_offline");
    assert.equal(p.velo_unzip, "run");
    assert.equal(p.json_csv, "skip");
    assert.equal(p.recmd, "run");
    assert.equal(p.hayabusa, "run");
    assert.equal(p.ez_tools, "run");
  });

  it("new kinds have labels, badge classes, and OS families", () => {
    assert.equal(kindLabel("disk_image"), "Disk Image");
    assert.equal(kindLabel("memory_image"), "Memory Image");
    assert.equal(kindLabel("cloud_aws"), "Cloud · AWS");
    assert.equal(kindLabel("cloud_azure"), "Cloud · Azure");
    assert.equal(kindLabel("cloud_gcp"), "Cloud · GCP");
    assert.equal(kindLabel("cloud_m365"), "Cloud · M365");
    assert.equal(kindLabel("velo_files"), "Velociraptor · Files");
    assert.equal(kindLabel("velo_offline"), "Velociraptor · Offline");
    assert.equal(kindLabel("unknown"), "Unclassified");
    assert.equal(kindBadgeClass("disk_image"), "bg-warn/20 text-warn");
    assert.equal(kindBadgeClass("memory_image"), "bg-warn/20 text-warn");
    assert.equal(kindBadgeClass("cloud_aws"), "bg-accent/15 text-fg");
    assert.equal(kindBadgeClass("unknown"), "bg-surface-2 text-muted");
    assert.equal(osFamily("velo_files"), "windows");
    assert.equal(osFamily("velo_offline"), "windows");
    assert.equal(osFamily("disk_image"), "unknown");
    assert.equal(osFamily("cloud_gcp"), "unknown");
  });

  it("StageStatus vocabulary is unchanged: queued plans still idle/skip, no new status", () => {
    assert.deepEqual(new Set(Object.values(idleStages())), new Set(["idle"]));
    assert.equal(planStages("disk_image").linux, "queued"); // plan value only
  });

  it("fleet inventory tracks hostnames and cross-OS users", () => {
    const nas = runPipeline(DEMO_CASES.find((c) => c.id === "nas-02")!);
    const win = runPipeline(DEMO_CASES.find((c) => c.id === "win-184")!);
    const linux = runPipeline(DEMO_CASES.find((c) => c.id === "app-01")!);
    assert.equal(nas.host, "fileserver-02");
    assert.equal(win.host, "WKSTN-184");
    const fleet = buildFleet([nas.asset, win.asset, linux.asset]);
    const cbravo = fleet.users.find((u) => u.name === "cbravo");
    assert.ok(cbravo);
    assert.ok(cbravo!.hosts.includes("fileserver-02"));
    assert.ok(cbravo!.hosts.includes("WKSTN-184"));
    const csv = inventoryCsv(fleet);
    assert.ok(csv.hostsCsv.includes("fileserver-02"));
    assert.ok(csv.usersCsv.includes("cbravo"));
    assert.equal(toCsv(["a", "b"], [["x,y", 'he said "hi"']]), 'a,b\r\n"x,y","he said ""hi"""\r\n');
  });

  it("macOS and FreeBSD auto-run Unix logs, skip Hayabusa", () => {
    const mac = runPipeline(DEMO_CASES.find((c) => c.id === "mbp-12")!);
    assert.equal(mac.kind, "uac_macos");
    assert.equal(mac.stages.hayabusa, "skipped");
    const bsd = runPipeline(DEMO_CASES.find((c) => c.id === "fw-01")!);
    assert.equal(bsd.kind, "uac_unix");
  });

  it("path config builds mill command for Windows lab VMs", () => {
    const p = trimPaths({
      sourceRoot: "E:\\data_ingest",
      unzipRoot: "E:\\Results\\Extracted",
      outputRoot: "E:\\Results\\CSVOutput",
      dbPath: "E:\\Results\\ftp50.case.db",
      analyst: "AA",
    });
    assert.equal(pathWarnings(p).length, 0);
    const cmd = millCommand(p);
    assert.match(cmd, /^py -3 /);
    assert.match(cmd, /--source E:\\data_ingest/);
    assert.match(cmd, /--analyst AA/);
    assert.equal(pathsConfig(p).case_db, p.dbPath);
    const withTools = trimPaths({
      ...p,
      recmdExe: "C:\\tools\\ZimmermanTools\\net9\\RECmd\\RECmd.exe",
      hayabusaDir: "C:\\tools\\hayabusa",
      sevenzipExe: "C:\\Program Files\\7-Zip\\7z.exe",
      krollBatch: "C:\\Tools\\KAPE\\Modules\\bin\\RECmd\\BatchExamples\\Kroll_Batch.reb",
    });
    const cfg = pathsConfig(withTools);
    assert.equal(cfg.recmd_exe, withTools.recmdExe);
    assert.match(millCommand(withTools), /--recmd-exe /);
    assert.match(millCommand(withTools), /--7zip /);
    assert.equal(pathsConfig(p).recmd_exe, undefined);
    assert.equal(
      parsedDiskPath(p.outputRoot, "app-01", "linux_ir_signals.csv"),
      "E:\\Results\\CSVOutput\\app-01\\linux_ir_signals.csv",
    );
    const nas = runPipeline(DEMO_CASES.find((c) => c.id === "nas-02")!);
    assert.ok(nas.artifacts.some((a) => a.outFile === "SYNOCONNDB.csv"));
    assert.ok(nas.artifacts.some((a) => a.outFile === "shell_history.csv"));
    assert.equal(folderOf(joinWin("E:\\Results\\CSVOutput", "host", "shell_history.csv")), "E:\\Results\\CSVOutput\\host");
  });

  it("keys parsed output paths by collection-name, not hostname (.1 C1)", () => {
    const nas = runPipeline(DEMO_CASES.find((c) => c.id === "nas-02")!);
    assert.ok(nas.collection.length > 0);
    assert.notEqual(nas.collection, nas.host);
    for (const a of nas.artifacts) {
      assert.equal(a.collection, nas.collection);
      assert.equal(
        parsedDiskPath("E:\\Results\\CSVOutput", a.collection, a.outFile),
        `E:\\Results\\CSVOutput\\${a.collection}\\${a.outFile}`,
      );
    }
  });

  it("concurrent seats last-write-wins per artifact", () => {
    const a = makeEvent("h::auth.log", "finished", "AA", "a");
    const b = makeEvent("h::syslog", "finished", "AL", "b");
    const later = { ...makeEvent("h::auth.log", "pending", "AL", "b"), at: "2099-01-01T00:00:00Z" };
    const folded = foldEvents(mergeEventLogs([a, b], [later]));
    assert.equal(folded["h::auth.log"].status, "pending");
    assert.equal(folded["h::syslog"].status, "finished");
  });

  it("legacy open/done review events fold into the .1 sign-off vocabulary", () => {
    assert.equal(mapLegacyStatus("open"), "pending");
    assert.equal(mapLegacyStatus("done"), "finished");
    assert.equal(mapLegacyStatus("na"), "na");
    const legacy = { ...makeEvent("h::auth.log", "finished", "AA", "a"), status: "done" as never };
    assert.equal(foldEvents([legacy])["h::auth.log"].status, "finished");
  });

  it("scheduled task render points at cgl.ps1 -RegisterTask, not bare schtasks (.1 C4)", () => {
    const cmd = millTaskCommand(trimPaths({ sourceRoot: "E:\\data_ingest", unzipRoot: "E:\\e", outputRoot: "E:\\o", dbPath: "E:\\d.db", analyst: "AA" }));
    assert.match(cmd, /cgl\.ps1 -RegisterTask/);
    assert.doesNotMatch(cmd, /schtasks \/Create/);
  });

  it("assigns collections by initials and last write wins", () => {
    const a = makeAssign("app-01", "app-01", "AA", "AA", "a");
    const b = { ...makeAssign("app-01", "app-01", "AL", "AA", "a"), at: "2099-01-01T00:00:00Z" };
    const folded = foldAssignments([a, b]);
    assert.equal(folded["app-01"].assignee, "AL");
  });

  it("roster holds a dozen analysts", () => {
    const events = ["AA", "AL", "MK", "TS", "RB", "DN", "KP", "VH", "CJ", "EW", "NL", "SG"].map((n) =>
      makeRoster(n, "add", "AA", "a"),
    );
    assert.equal(foldRoster(events).length, 12);
    const drop = { ...makeRoster("SG", "drop", "AA", "a"), at: "2099-01-01T00:00:00Z" };
    const dropped = foldRoster([...events, drop]);
    assert.equal(dropped.length, 11);
    const map = foldAssignments([makeAssign("nas-02", "fileserver-02", "ZZ", "AA", "a")]);
    const team = teamList(dropped, map, "jw");
    assert.ok(team.includes("AA"));
    assert.ok(team.includes("ZZ"));
  });

  it("initials are 2 or 3 letters so duplicate pairs can split", () => {
    assert.equal(normalizeInitials("aa"), "AA");
    assert.equal(normalizeInitials("aam"), "AAM");
    assert.equal(normalizeInitials("aamx"), "AAM");
    assert.equal(isSeatInitials("a"), false);
    assert.equal(isSeatInitials("aa"), true);
    assert.equal(isSeatInitials("aam"), true);
    const events = [makeRoster("AA", "add", "AA", "a"), makeRoster("AAM", "add", "AA", "a")];
    const roster = foldRoster(events);
    assert.ok(roster.includes("AA"));
    assert.ok(roster.includes("AAM"));
  });

  it("case lead locks after claim; only current lead can pass", () => {
    const claim = makeLead("claim", "AA", "AA", "a");
    assert.equal(foldLead([claim]), "AA");
    const steal = { ...makeLead("claim", "AL", "AL", "b"), at: "2099-01-01T00:00:00Z" };
    assert.equal(foldLead([claim, steal]), "AA");
    const pass = { ...makeLead("handoff", "MK", "AA", "a"), at: "2099-01-02T00:00:00Z" };
    assert.equal(foldLead([claim, steal, pass]), "MK");
    const lateSteal = { ...makeLead("handoff", "AL", "AL", "b"), at: "2099-01-03T00:00:00Z" };
    assert.equal(foldLead([claim, steal, pass, lateSteal]), "MK");
    const noReason = { ...makeLead("takeover", "AL", "AL", "b"), at: "2099-01-04T00:00:00Z" };
    assert.equal(foldLead([claim, steal, pass, lateSteal, noReason]), "MK");
    const cover = {
      ...makeLead("takeover", "AL", "AL", "b", { reason: "pto", witness: "DN" }),
      at: "2099-01-05T00:00:00Z",
    };
    assert.equal(foldLead([claim, steal, pass, lateSteal, noReason, cover]), "AL");
  });
});

describe("disk-backed review sidecar (.1 Slice 2)", () => {
  const dir = mkdtempSync(join(tmpdir(), "cgl-review-"));
  const env = { CGL_CASE_DB: join(dir, "ftp50.case.db"), CGL_CSV_OUTPUT: join(dir, "CSVOutput") };

  it("sidecar path sits next to the case DB", () => {
    assert.equal(reviewSidecarPath("E:\\Results\\ftp50.case.db"), "E:\\Results\\ftp50.case.review.json");
    assert.equal(millDiskPaths(env).caseDb, env.CGL_CASE_DB);
  });

  it("NA without a reason is rejected; a valid NA is stamped with the OS user", () => {
    assert.throws(() => appendReviewEvent({ artifactId: "c::shell_history.csv", status: "na", by: "AA" }, env), /reason/);
    assert.throws(
      () => appendReviewEvent({ artifactId: "c::shell_history.csv", status: "na", by: "AA", reason: "  x  " }, env),
      /reason/,
    );
    const stored = appendReviewEvent(
      { artifactId: "c::shell_history.csv", status: "na", by: "aa", reason: "host outside scope" },
      { ...env, USERNAME: "jdoe", USERDNSDOMAIN: "CORP.LOCAL" },
    );
    assert.equal(stored.by, "AA");
    assert.equal(stored.osUser, "jdoe@CORP.LOCAL");
    assert.equal(stored.reason, "host outside scope");
  });

  it("events round-trip through the sidecar and dedupe by eventId (server copy wins)", () => {
    const ok = appendReviewEvent({ eventId: "fixed-1", artifactId: "c::users.csv", status: "finished", by: "AL" }, env);
    assert.equal(ok.eventId, "fixed-1");
    const log = loadReviewLog(env);
    const ids = log.events.map((e) => e.eventId);
    assert.ok(ids.includes("fixed-1"));
    // server re-stamps the same eventId: no duplicate row
    appendReviewEvent({ eventId: "fixed-1", artifactId: "c::users.csv", status: "in_progress", by: "AL" }, env);
    assert.equal(loadReviewLog(env).events.filter((e) => e.eventId === "fixed-1").length, 1);
    const folded = foldEvents(loadReviewLog(env).events);
    assert.equal(folded["c::users.csv"].status, "in_progress");
  });

  it("missing sidecar reads as an empty log, not an error", () => {
    const log = loadReviewLog({ CGL_CASE_DB: join(dir, "absent.db") });
    assert.equal(log.events.length, 0);
  });
});

describe("mill disk status (.1 Slice 3)", () => {
  const dir = mkdtempSync(join(tmpdir(), "cgl-mill-"));
  const outRoot = join(dir, "CSVOutput");
  const env = { CGL_CASE_DB: join(dir, "ftp50.case.db"), CGL_CSV_OUTPUT: outRoot };

  it("reads real collections rows (incl. failures) and the mill log tail from disk", () => {
    const db = new DatabaseSync(env.CGL_CASE_DB);
    db.exec(`CREATE TABLE collections (
      id TEXT PRIMARY KEY, host TEXT NOT NULL, kind TEXT NOT NULL, archive TEXT,
      report_json TEXT NOT NULL, updated_at TEXT NOT NULL
    )`);
    db.prepare("INSERT INTO collections VALUES(?,?,?,?,?,?)").run(
      "uac-demo", "app-01", "uac_linux", "uac-demo.zip",
      JSON.stringify({ collection: "uac-demo", status: "extract_failed", completed_at: "2026-12-03T00:00:00Z" }),
      "2026-12-03T00:00:01Z",
    );
    db.prepare("INSERT INTO collections VALUES(?,?,?,?,?,?)").run(
      "nas-demo", "fileserver-02", "uac_synology", "nas-demo.zip",
      JSON.stringify({ collection: "nas-demo", completed_at: "2026-12-03T00:00:02Z" }),
      "2026-12-03T00:00:03Z",
    );
    db.close();
    mkdirSync(join(outRoot, "logs"), { recursive: true });
    writeFileSync(join(outRoot, "logs", "mill.log"), "line1\n2026 | ERROR | collection uac-demo failed: boom\n");

    const status = readMillStatus(env);
    assert.equal(status.dbAvailable, true);
    assert.equal(status.collections.length, 2);
    const failed = status.collections.find((c) => c.id === "uac-demo")!;
    assert.equal(failed.status, "extract_failed"); // surfaced, not hidden
    assert.equal(failed.host, "app-01");
    const ok = status.collections.find((c) => c.id === "nas-demo")!;
    assert.equal(ok.status, "ok"); // no status field on the marker = success
    assert.equal(status.log.available, true);
    assert.ok(status.log.tail.some((l) => l.includes("uac-demo failed")));
  });

  it("missing DB degrades to a labeled unavailable state, never demo data", () => {
    const status = readMillStatus({ CGL_CASE_DB: join(dir, "missing.db"), CGL_CSV_OUTPUT: join(dir, "nope") });
    assert.equal(status.dbAvailable, false);
    assert.equal(status.collections.length, 0);
    assert.match(status.dbError ?? "", /not found/);
  });
});
