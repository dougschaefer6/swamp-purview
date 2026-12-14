import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.13";
import { stub } from "jsr:@std/testing@1.0.16/mock";
import { PurviewPwshError } from "./_pwsh.ts";
import { model } from "./audit.ts";

const BEGIN = "<<<SWAMP_JSON_BEGIN>>>";
const END = "<<<SWAMP_JSON_END>>>";
const CONNECTED = "<<<SWAMP_PV_CONNECTED>>>";

const DELEGATED = {
  organization: "contoso.onmicrosoft.com",
  userPrincipalName: "admin@example.com",
};
const APP_ONLY = {
  organization: "contoso.onmicrosoft.com",
  appId: "test-app",
  certificateThumbprint: "test-thumb",
};

/** What one stubbed pwsh run saw: the script, its params file and env. */
interface PwshRun {
  command: string;
  args: string[];
  env: Record<string, string>;
  script: string;
  params: Record<string, unknown>;
}

/**
 * Replace Deno.Command for the duration of `fn`. Each spawn is recorded with
 * the generated script and params file (read while they still exist, before
 * pwshJson deletes its temp dir) and answered with `stdout` / `stderr` /
 * `code`. Nothing is executed.
 */
async function withStubbedPwsh(
  reply: { stdout: string; stderr?: string; code?: number },
  fn: (runs: PwshRun[]) => Promise<void>,
): Promise<void> {
  const runs: PwshRun[] = [];
  class FakeCommand {
    constructor(
      readonly command: string,
      readonly options: { args?: string[]; env?: Record<string, string> },
    ) {}
    async output() {
      const args = this.options.args ?? [];
      const env = this.options.env ?? {};
      const scriptPath = args[args.length - 1];
      runs.push({
        command: this.command,
        args,
        env,
        script: await Deno.readTextFile(scriptPath),
        params: JSON.parse(await Deno.readTextFile(env.SWAMP_PV_PARAMS)),
      });
      const enc = new TextEncoder();
      return {
        code: reply.code ?? 0,
        success: (reply.code ?? 0) === 0,
        stdout: enc.encode(reply.stdout),
        stderr: enc.encode(reply.stderr ?? ""),
      };
    }
  }
  // `new Deno.Command(...)` calls the stub as a constructor; a plain function
  // that returns the fake instance satisfies that.
  const fake = function (
    command: string,
    options: { args?: string[]; env?: Record<string, string> },
  ) {
    return new FakeCommand(command, options);
  };
  // deno-lint-ignore no-explicit-any
  const command = stub(Deno, "Command", fake as any);
  try {
    await fn(runs);
  } finally {
    command.restore();
  }
}

/** Stdout of a run that connected and emitted `value` between the markers. */
function payload(value: unknown): string {
  return `WARNING: module banner\n${CONNECTED}\n${BEGIN}\n${
    JSON.stringify(value)
  }\n${END}\n`;
}

function makeContext(globalArgs: Record<string, unknown>) {
  const logs: string[] = [];
  const written: Array<
    { spec: string; name: string; data: Record<string, unknown> }
  > = [];
  return {
    logs,
    written,
    context: {
      globalArgs,
      logger: {
        info: (m: string, p?: Record<string, unknown>) => {
          logs.push(`${m} ${JSON.stringify(p ?? {})}`);
        },
      },
      writeResource: (
        spec: string,
        name: string,
        data: Record<string, unknown>,
      ) => {
        written.push({ spec, name, data });
        return Promise.resolve({ spec, name });
      },
    },
  };
}

// deno-lint-ignore no-explicit-any
type AnyExecute = (args: any, context: any) => Promise<unknown>;
const sweepActivity = model.methods.sweepActivity.execute as AnyExecute;
const previewSearch = model.methods.previewSearch.execute as AnyExecute;

const SWEEP_ARGS = {
  principals: ["alice@example.com", "bob@example.com"],
  startDate: "2026-01-01",
  endDate: "2026-01-10",
  chunkDays: 5,
  recordTypes: ["ExchangeItem", "MicrosoftTeams"],
};

function auditRecord(
  t: string,
  actor: string,
  op: string,
  data: Record<string, unknown>,
) {
  return { t, actor, op, rt: "x", data: JSON.stringify(data) };
}

// ---------------------------------------------------------------------------
// sweepActivity
// ---------------------------------------------------------------------------

Deno.test("sweepActivity: builds deletion profiles and Teams threads from audit records", async () => {
  const records = [
    auditRecord("2026-01-02T10:00:00Z", "alice@example.com", "SoftDelete", {
      Folder: { Path: "\\Inbox" },
      ClientInfoString: "Client=OWA",
      ClientIP: "192.0.2.10",
      AffectedItems: [
        {
          Subject: "Quarterly plan",
          InternetMessageId: "<m1@example.com>",
          ParentFolder: { Path: "\\Inbox" },
        },
        {
          Subject: "Re: Quarterly plan",
          InternetMessageId: "<m2@example.com>",
          ParentFolder: { Path: "\\Inbox" },
        },
      ],
    }),
    auditRecord("2026-01-03T10:00:00Z", "alice@example.com", "HardDelete", {
      AffectedItems: [{ Subject: "Old", ParentFolder: {} }],
    }),
    // Deletion by someone outside the sweep is not attributed to anyone.
    auditRecord("2026-01-03T11:00:00Z", "outsider@example.com", "SoftDelete", {
      AffectedItems: [{ Subject: "x" }],
    }),
    auditRecord("2026-01-04T09:00:00Z", "alice@example.com", "MessageSent", {
      ChatThreadId: "19:thread-1",
      CommunicationType: "OneOnOne",
    }),
    auditRecord("2026-01-05T09:00:00Z", "bob@example.com", "MessageUpdated", {
      ChatThreadId: "19:thread-1",
      ChatName: "Acme planning",
    }),
    // Unparseable AuditData is skipped rather than failing the sweep.
    { t: "2026-01-06T00:00:00Z", actor: "bob@example.com", op: "SoftDelete", rt: "x", data: "{not json" },
  ];
  await withStubbedPwsh(
    { stdout: payload([{ truncated: false, records }]) },
    async (runs) => {
      const { context, written } = makeContext(DELEGATED);
      const r = await sweepActivity(SWEEP_ARGS, context) as {
        dataHandles: unknown[];
      };

      // One session, Exchange Online endpoint (no compliance ConnectionUri),
      // parameters via the params file rather than the script text.
      assertEquals(runs.length, 1);
      assertEquals(runs[0].command, "pwsh");
      assertEquals(runs[0].args.slice(0, 2), ["-NoProfile", "-File"]);
      assertEquals(runs[0].env.SWAMP_PV_ORG, "contoso.onmicrosoft.com");
      assertEquals(runs[0].env.SWAMP_PV_UPN, "admin@example.com");
      assert(!runs[0].script.includes("ps.compliance.protection.outlook.com"));
      assertStringIncludes(runs[0].script, "Connect-ExchangeOnline");
      assert(!runs[0].script.includes("alice@example.com"));
      assertEquals(runs[0].params, {
        principals: SWEEP_ARGS.principals,
        startDate: "2026-01-01",
        endDate: "2026-01-10",
        chunkDays: 5,
        recordTypes: ["ExchangeItem", "MicrosoftTeams"],
      });

      const profiles = written.filter((w) => w.spec === "deletionProfile");
      const threads = written.filter((w) => w.spec === "chatThread");
      assertEquals(profiles.map((p) => p.name), [
        "alice-example.com",
        "bob-example.com",
      ]);
      const alice = profiles[0].data;
      assertEquals(alice.eventCount, 2);
      assertEquals(alice.itemCount, 3);
      assertEquals(alice.byOperation, { SoftDelete: 1, HardDelete: 1 });
      assertEquals(alice.byFolder, { "\\Inbox": 2, "(unknown)": 1 });
      const ev = (alice.events as Array<Record<string, unknown>>)[0];
      assertEquals(ev.folder, "\\Inbox");
      assertEquals(ev.client, "Client=OWA");
      assertEquals(ev.clientIp, "192.0.2.10");
      assertEquals(alice.truncated, false);
      assertEquals(profiles[1].data.eventCount, 0);

      assertEquals(threads.length, 1);
      const t = threads[0].data;
      assertEquals(threads[0].name, "19-thread-1");
      assertEquals(t.actors, ["alice@example.com", "bob@example.com"]);
      assertEquals(t.sharedBySweptPrincipals, true);
      assertEquals(t.chatName, "Acme planning");
      assertEquals(t.firstSeen, "2026-01-04T09:00:00Z");
      assertEquals(t.lastSeen, "2026-01-05T09:00:00Z");
      assertEquals(t.ambiguousUpdateCount, 1);
      assertEquals(r.dataHandles.length, 3);

      // Closed schemas: every written key is declared.
      for (const p of profiles) {
        model.resources.deletionProfile.schema.strict().parse(p.data);
      }
      model.resources.chatThread.schema.strict().parse(t);
    },
  );
});

Deno.test("sweepActivity: an audit search error rejects instead of reading as no activity", async () => {
  await withStubbedPwsh(
    {
      stdout: `${CONNECTED}\n`,
      stderr:
        "Search-UnifiedAuditLog: The operation could not be performed because the server is busy.\n",
      code: 1,
    },
    async (runs) => {
      const { context, written } = makeContext(DELEGATED);
      await assertRejects(
        () => sweepActivity(SWEEP_ARGS, context),
        PurviewPwshError,
        "after connect",
      );
      assertEquals(written.length, 0);
      const script = runs[0].script;
      assertStringIncludes(script, "-ResultSize 5000 -ErrorAction Stop");
      const search = script.slice(
        script.indexOf("Search-UnifiedAuditLog"),
        script.indexOf("if ($sw)"),
      );
      assert(!search.includes("-ErrorAction SilentlyContinue"));
      // "Search duration too long" arrives as a warning with zero rows; the
      // sweep must capture warnings and throw on them.
      assertStringIncludes(script, "-WarningVariable sw");
      assertStringIncludes(script, "if ($sw) {");
    },
  );
});

Deno.test("sweepActivity: a missing JSON payload rejects", async () => {
  await withStubbedPwsh({ stdout: `${CONNECTED}\n` }, async () => {
    const { context, written } = makeContext(DELEGATED);
    await assertRejects(
      () => sweepActivity(SWEEP_ARGS, context),
      PurviewPwshError,
      "no JSON payload",
    );
    assertEquals(written.length, 0);
  });
});

Deno.test("sweepActivity: truncated flag propagates to every profile and is logged", async () => {
  await withStubbedPwsh(
    { stdout: payload([{ truncated: true, records: [] }]) },
    async () => {
      const { context, written, logs } = makeContext(DELEGATED);
      await sweepActivity(SWEEP_ARGS, context);
      assertEquals(written.length, 2);
      for (const w of written) {
        assertEquals(w.data.truncated, true);
        assertEquals(w.data.eventCount, 0);
      }
      assert(logs.some((l) => l.includes("50,000-result")));
    },
  );
});

Deno.test("sweepActivity: logs an entry line naming principals, window and session mode first", async () => {
  await withStubbedPwsh(
    { stdout: payload([{ truncated: false, records: [] }]) },
    async () => {
      const { context, logs } = makeContext(DELEGATED);
      await sweepActivity(SWEEP_ARGS, context);
      assert(logs[0].startsWith("Sweeping the unified audit log"));
      assert(logs[0].includes("alice@example.com, bob@example.com"));
      assert(logs[0].includes('"start":"2026-01-01"'));
      assert(logs[0].includes('"mode":"delegated"'));
    },
  );
});

Deno.test("sweepActivity: a reversed window is refused before any search", async () => {
  await withStubbedPwsh({ stdout: payload([]) }, async (runs) => {
    const { context } = makeContext(DELEGATED);
    await assertRejects(
      () =>
        sweepActivity({
          ...SWEEP_ARGS,
          startDate: "2026-02-01",
          endDate: "2026-01-01",
        }, context),
      Error,
      "must be after startDate",
    );
    assertEquals(runs.length, 0);
  });
});

Deno.test("sweepActivity: a non-ISO date is refused before any search", async () => {
  await withStubbedPwsh({ stdout: payload([]) }, async (runs) => {
    const { context } = makeContext(DELEGATED);
    await assertRejects(
      () => sweepActivity({ ...SWEEP_ARGS, startDate: "last week" }, context),
      Error,
      "must be ISO dates",
    );
    assertEquals(runs.length, 0);
  });
});

// ---------------------------------------------------------------------------
// previewSearch
// ---------------------------------------------------------------------------

const PREVIEW_RESULTS = [
  "Location: alice@example.com; Sender: Bob Example; Subject: Plan; Received Time: 1/2/2026 10:00:00 AM; Folder: Inbox",
  "Location: alice@example.com; Sender: Bob Example; Subject: Gone; Received Time: 1/3/2026 10:00:00 AM; Folder: Recoverable Items/Deletions",
  "header line without a location is ignored",
].join("\n");

Deno.test("previewSearch: parses items and flags Recoverable Items", async () => {
  await withStubbedPwsh(
    {
      stdout: payload([{
        Status: "Completed",
        Results: PREVIEW_RESULTS,
        Errors: "",
        Recreated: true,
      }]),
    },
    async (runs) => {
      const { context, written } = makeContext(DELEGATED);
      const r = await previewSearch(
        { searchName: "acme search", timeoutMinutes: 5, reuseExisting: true },
        context,
      ) as { dataHandles: unknown[] };

      // Ordinary compliance session, NOT search-only.
      assertStringIncludes(
        runs[0].script,
        "ps.compliance.protection.outlook.com",
      );
      assert(!runs[0].script.includes("-EnableSearchOnlySession"));
      assertStringIncludes(
        runs[0].script,
        "New-ComplianceSearchAction -SearchName $P.searchName -Preview",
      );
      assertEquals(runs[0].params, {
        searchName: "acme search",
        timeoutMinutes: 5,
        reuseExisting: true,
      });

      assertEquals(written.length, 1);
      assertEquals(written[0].spec, "previewResult");
      assertEquals(written[0].name, "acme-search");
      const rec = written[0].data;
      assertEquals(rec.itemCount, 2);
      assertEquals(rec.recoverableItemCount, 1);
      assertEquals(rec.truncated, false);
      assertEquals(rec.recreated, true);
      const items = rec.items as Array<Record<string, unknown>>;
      assertEquals(items[0].subject, "Plan");
      assertEquals(items[0].sender, "Bob Example");
      assertEquals(items[0].location, "alice@example.com");
      assertEquals(items[0].fromRecoverableItems, false);
      assertEquals(items[1].folder, "Recoverable Items/Deletions");
      assertEquals(items[1].fromRecoverableItems, true);
      assertEquals(r.dataHandles.length, 1);
      model.resources.previewResult.schema.strict().parse(rec);
    },
  );
});

Deno.test("previewSearch: app-only run logs the best-effort notice", async () => {
  await withStubbedPwsh(
    { stdout: payload([{ Status: "Completed", Results: "", Errors: "" }]) },
    async (runs) => {
      const { context, logs } = makeContext(APP_ONLY);
      await previewSearch({ searchName: "s1", timeoutMinutes: 1 }, context);
      assert(logs.some((l) => l.includes("best-effort")));
      // The entry line precedes the notice and names the search and mode.
      assert(logs[0].startsWith("Previewing compliance search"));
      assert(logs[0].includes('"mode":"app-only certificate"'));
      assertEquals(runs[0].env.SWAMP_PV_APPID, "test-app");
      assertEquals(runs[0].env.SWAMP_PV_THUMB, "test-thumb");
    },
  );
});

Deno.test("previewSearch: an incomplete preview throws and writes nothing", async () => {
  await withStubbedPwsh(
    { stdout: payload([{ Status: "InProgress", Results: "" }]) },
    async (runs) => {
      const { context, written } = makeContext(DELEGATED);
      await assertRejects(
        () => previewSearch({ searchName: "s1", timeoutMinutes: 1 }, context),
        Error,
        "did not complete",
      );
      assertEquals(written.length, 0);
      assertStringIncludes(runs[0].script, "-Details -ErrorAction Stop");
    },
  );
});

Deno.test("previewSearch: a stale preview is removed and recreated", async () => {
  await withStubbedPwsh(
    {
      stdout: payload([{
        Status: "Completed",
        Results: "",
        Errors: "",
        Recreated: true,
      }]),
    },
    async (runs) => {
      const { context, written } = makeContext(DELEGATED);
      await previewSearch({ searchName: "s1", timeoutMinutes: 1 }, context);
      assertEquals(written[0].data.recreated, true);
      const script = runs[0].script;
      assertStringIncludes(
        script,
        "Remove-ComplianceSearchAction -Identity $name -Confirm:$false -ErrorAction Stop",
      );
      assertStringIncludes(script, "-not $P.reuseExisting");
      assertStringIncludes(script, "NotFound");
      assertStringIncludes(script, "$a.Status -ne 'Failed'");
      assertEquals(runs[0].params.reuseExisting, false);
    },
  );
});

Deno.test("previewSearch: Failed status throws and writes nothing", async () => {
  await withStubbedPwsh(
    {
      stdout: payload([{ Status: "Failed", Results: "", Errors: "Preview failed" }]),
    },
    async () => {
      const { context, written } = makeContext(DELEGATED);
      await assertRejects(
        () => previewSearch({ searchName: "s1", timeoutMinutes: 1 }, context),
        Error,
        "ended with status Failed",
      );
      assertEquals(written.length, 0);
    },
  );
});

Deno.test("previewSearch: reported Errors throw even on Completed", async () => {
  await withStubbedPwsh(
    {
      stdout: payload([{
        Status: "Completed",
        Results: "",
        Errors: "Location alice@example.com: mailbox not found",
      }]),
    },
    async () => {
      const { context, written } = makeContext(DELEGATED);
      await assertRejects(
        () => previewSearch({ searchName: "s1", timeoutMinutes: 1 }, context),
        Error,
        "mailbox not found",
      );
      assertEquals(written.length, 0);
    },
  );
});
