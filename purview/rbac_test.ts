import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.13";
import {
  ediscoveryAuthSupport,
  explainEdiscoveryFailure,
  graphRetryPolicy,
  HOLD_LOCATION_PS,
  isAppOnly,
  PurviewPwshError,
  resolvePrincipal,
  transitiveGroups,
} from "./_pwsh.ts";
import { model } from "./rbac.ts";
import { model as auditModel } from "./audit.ts";

// No test reaches the network: unless a test installs its own stub, every
// Graph call is answered 403, which the hold-alias resolver treats as
// "unresolved".
globalThis.fetch = (() =>
  Promise.resolve(
    new Response(JSON.stringify({ error: { message: "no network in tests" } }), {
      status: 403,
    }),
  )) as typeof fetch;

// Graph retries are exercised below with recorded delays; never really sleep.
const graphSleeps: number[] = [];
graphRetryPolicy.sleep = (ms: number) => {
  graphSleeps.push(ms);
  return Promise.resolve();
};

const BEGIN = "<<<SWAMP_JSON_BEGIN>>>";
const END = "<<<SWAMP_JSON_END>>>";
const CONNECTED = "<<<SWAMP_PV_CONNECTED>>>";

const APP_ONLY = {
  organization: "contoso.onmicrosoft.com",
  appId: "test-app",
  certificateThumbprint: "test-thumb",
};
const DELEGATED = {
  organization: "contoso.onmicrosoft.com",
  userPrincipalName: "admin@example.com",
};

/**
 * Put fake `pwsh` and `az` executables first on PATH. pwsh prints whatever is
 * in $FAKE_PWSH_OUT to stdout and $FAKE_PWSH_ERR to stderr, exits with
 * $FAKE_PWSH_CODE, and copies the generated script to $FAKE_PWSH_SCRIPT so a
 * test can assert on it; az returns a canned Graph token. No real PowerShell
 * session or tenant is ever touched. `opts.outputs` supplies stdout for the
 * second, third... runs within one test; each run's params file is also kept
 * as `<script>.params.<n>.json`.
 */
async function withFakeShell(
  pwshStdout: string,
  fn: (scriptPath: string) => Promise<void>,
  opts: { stderr?: string; exitCode?: number; outputs?: string[] } = {},
): Promise<void> {
  const dir = await Deno.makeTempDir({ prefix: "purview-test-" });
  const outPath = `${dir}/out.txt`;
  const errPath = `${dir}/err.txt`;
  const scriptPath = `${dir}/script.ps1`;
  await Deno.writeTextFile(outPath, pwshStdout);
  for (const [i, out] of (opts.outputs ?? []).entries()) {
    await Deno.writeTextFile(`${outPath}.${i + 2}`, out);
  }
  await Deno.writeTextFile(errPath, opts.stderr ?? "");
  await Deno.writeTextFile(
    `${dir}/pwsh`,
    `#!/bin/sh\nfor a in "$@"; do last="$a"; done\nn=$(cat "$FAKE_PWSH_OUT.count" 2>/dev/null || echo 0)\nn=$((n+1))\necho "$n" > "$FAKE_PWSH_OUT.count"\ncp "$last" "$FAKE_PWSH_SCRIPT"\nif [ -n "$SWAMP_PV_PARAMS" ]; then cp "$SWAMP_PV_PARAMS" "$FAKE_PWSH_SCRIPT.params.json"; cp "$SWAMP_PV_PARAMS" "$FAKE_PWSH_SCRIPT.params.$n.json"; fi\nif [ -f "$FAKE_PWSH_OUT.$n" ]; then cat "$FAKE_PWSH_OUT.$n"; else cat "$FAKE_PWSH_OUT"; fi\ncat "$FAKE_PWSH_ERR" >&2\nexit ${
      opts.exitCode ?? 0
    }\n`,
  );
  await Deno.writeTextFile(
    `${dir}/az`,
    `#!/bin/sh\necho '{"accessToken":"test-tok"}'\n`,
  );
  await Deno.chmod(`${dir}/pwsh`, 0o755);
  await Deno.chmod(`${dir}/az`, 0o755);

  const oldPath = Deno.env.get("PATH") ?? "";
  Deno.env.set("PATH", `${dir}:${oldPath}`);
  Deno.env.set("FAKE_PWSH_OUT", outPath);
  Deno.env.set("FAKE_PWSH_ERR", errPath);
  Deno.env.set("FAKE_PWSH_SCRIPT", scriptPath);
  try {
    await fn(scriptPath);
  } finally {
    Deno.env.set("PATH", oldPath);
    Deno.env.delete("FAKE_PWSH_OUT");
    Deno.env.delete("FAKE_PWSH_ERR");
    Deno.env.delete("FAKE_PWSH_SCRIPT");
    await Deno.remove(dir, { recursive: true });
  }
}

/** Stdout of a run that connected and emitted `value` between the markers. */
function payload(value: unknown): string {
  return `WARNING: module banner\n${CONNECTED}\n${BEGIN}\n${
    JSON.stringify(value)
  }\n${END}\n`;
}

/**
 * `notices` collects the info-level lines that flag a problem (app-only
 * best-effort, failed lookups). They are logged at info because swamp hides
 * warn-level output without -v; the context deliberately has no `warn`, so
 * any code path that still calls it throws here.
 */
function makeContext(globalArgs: Record<string, unknown>) {
  const notices: string[] = [];
  const written: Array<{ spec: string; name: string; data: unknown }> = [];
  const flags = /unsupported|could not be read|lookup failed/;
  return {
    warnings: notices,
    written,
    context: {
      globalArgs,
      logger: {
        info: (m: string, p?: Record<string, unknown>) => {
          if (flags.test(m)) notices.push(`${m} ${JSON.stringify(p ?? {})}`);
        },
      },
      writeResource: (spec: string, name: string, data: unknown) => {
        written.push({ spec, name, data });
        return Promise.resolve({ spec, name });
      },
    },
  };
}

// deno-lint-ignore no-explicit-any
type AnyExecute = (args: any, context: any) => Promise<unknown>;
const listCaseAdmins = model.methods.listCaseAdmins.execute as AnyExecute;
const auditPrincipals = model.methods.auditPrincipals.execute as AnyExecute;
const listCases = model.methods.listCases.execute as AnyExecute;
const syncRoleGroups = model.methods.syncRoleGroups.execute as AnyExecute;

/**
 * Stub Graph with routing: the user lookup returns `user`, and
 * transitiveMemberOf returns `groups` (or `groupsStatus` when set).
 */
async function withGraphRoutes(
  user: { displayName: string; userPrincipalName: string },
  groups: string[],
  fn: () => Promise<void>,
  groupsStatus = 200,
): Promise<void> {
  const realFetch = globalThis.fetch;
  globalThis.fetch = ((input: string | URL | Request) => {
    const url = typeof input === "string" ? input : input.toString();
    if (url.includes("/transitiveMemberOf")) {
      return Promise.resolve(
        groupsStatus === 200
          ? new Response(
            JSON.stringify({
              value: groups.map((displayName) => ({ displayName })),
            }),
            { status: 200 },
          )
          : new Response("throttled", { status: groupsStatus }),
      );
    }
    return Promise.resolve(
      new Response(
        JSON.stringify({ id: "00000000-0000-0000-0000-000000000003", ...user }),
        { status: 200 },
      ),
    );
  }) as typeof fetch;
  try {
    await fn();
  } finally {
    globalThis.fetch = realFetch;
  }
}

/** Stub Graph so resolvePrincipal returns one fixed example user. */
async function withGraphUser(
  user: { displayName: string; userPrincipalName: string },
  fn: () => Promise<void>,
): Promise<void> {
  const realFetch = globalThis.fetch;
  globalThis.fetch = () =>
    Promise.resolve(
      new Response(
        JSON.stringify({ id: "00000000-0000-0000-0000-000000000003", ...user }),
        { status: 200 },
      ),
    );
  try {
    await fn();
  } finally {
    globalThis.fetch = realFetch;
  }
}

Deno.test("auth mode: app-only needs both appId and thumbprint", () => {
  assert(isAppOnly(APP_ONLY));
  assert(!isAppOnly(DELEGATED));
  assert(
    !isAppOnly({ organization: "contoso.onmicrosoft.com", appId: "test-app" }),
  );
  assertEquals(ediscoveryAuthSupport(APP_ONLY), "best-effort");
  assertEquals(ediscoveryAuthSupport(DELEGATED), "supported");
});

Deno.test("explainEdiscoveryFailure only rewrites app-only post-connect failures", () => {
  const afterConnect = new PurviewPwshError("remote 403", true, 1);
  assertEquals(
    explainEdiscoveryFailure(
      DELEGATED,
      "Get-eDiscoveryCaseAdmin",
      afterConnect,
    ),
    afterConnect,
  );
  const explained = explainEdiscoveryFailure(
    APP_ONLY,
    "Get-eDiscoveryCaseAdmin",
    afterConnect,
  );
  assertStringIncludes(explained.message, "unsupported");
  assertStringIncludes(explained.message, "userPrincipalName");
  assertStringIncludes(explained.message, "New-ServicePrincipal");
  assertStringIncludes(explained.message, "eDiscoveryManager");
  assertStringIncludes(explained.message, "-EnableSearchOnlySession");
  assertStringIncludes(explained.message, "3.10.1");
  assertStringIncludes(explained.message, "remote 403");
  assertEquals(explained.cause, afterConnect);

  // Failures before or outside a connected session keep their own message:
  // pwsh missing, Import-Module, certificate not found, Connect 401.
  const beforeConnect = new PurviewPwshError("Connect 401", false, 1);
  assertEquals(
    explainEdiscoveryFailure(APP_ONLY, "Get-ComplianceCase", beforeConnect),
    beforeConnect,
  );
  const pwshMissing = new Deno.errors.NotFound("pwsh not found");
  assertEquals(
    explainEdiscoveryFailure(APP_ONLY, "Get-ComplianceCase", pwshMissing),
    pwshMissing,
  );
});

Deno.test("listCaseAdmins delegated: supported, no warning", async () => {
  await withFakeShell(payload([{ Name: "Alice Example" }]), async () => {
    const { context, warnings, written } = makeContext(DELEGATED);
    await listCaseAdmins({}, context);
    assertEquals(warnings.length, 0);
    assertEquals(written.length, 1);
    assertEquals(written[0].data, {
      name: "Alice Example",
      authSupport: "supported",
    });
  });
});

Deno.test("listCaseAdmins app-only: warns and tags best-effort", async () => {
  await withFakeShell(payload([{ Name: "Alice Example" }]), async () => {
    const { context, warnings, written } = makeContext(APP_ONLY);
    await listCaseAdmins({}, context);
    assertEquals(warnings.length, 1);
    assertStringIncludes(warnings[0], "unsupported");
    assertEquals(
      (written[0].data as { authSupport: string }).authSupport,
      "best-effort",
    );
  });
});

Deno.test("listCaseAdmins app-only failure after connect explains the cause", async () => {
  // Connected, then no JSON markers: the remote cmdlet threw.
  await withFakeShell(
    `${CONNECTED}\nGet-eDiscoveryCaseAdmin: access denied\n`,
    async () => {
      const { context } = makeContext(APP_ONLY);
      const err = await assertRejects(() => listCaseAdmins({}, context));
      assertStringIncludes((err as Error).message, "app-only (certificate)");
      assertStringIncludes((err as Error).message, "no JSON payload");
    },
  );
});

Deno.test("listCaseAdmins app-only failure before connect is not rewritten", async () => {
  await withFakeShell(
    "",
    async () => {
      const { context } = makeContext(APP_ONLY);
      const err = await assertRejects(() => listCaseAdmins({}, context));
      assert(!(err as Error).message.includes("app-only (certificate)"));
      assertStringIncludes((err as Error).message, "before connect completed");
      assertStringIncludes((err as Error).message, "certificate not found");
    },
    {
      stderr:
        "Connect-ExchangeOnline: certificate not found in the user store\n",
      exitCode: 1,
    },
  );
});

Deno.test("B1: empty payload plus a stderr error record rejects", async () => {
  await withFakeShell(
    payload([]),
    async (scriptPath) => {
      const { context, written } = makeContext(DELEGATED);
      const err = await assertRejects(() => listCaseAdmins({}, context));
      assertStringIncludes((err as Error).message, "error records on stderr");
      assertStringIncludes((err as Error).message, "remote server error");
      assertEquals(written.length, 0);
      const script = await Deno.readTextFile(scriptPath);
      assertStringIncludes(script, "Get-eDiscoveryCaseAdmin -ErrorAction Stop");
    },
    { stderr: "Get-eDiscoveryCaseAdmin: remote server error\n" },
  );
});

Deno.test("B1: empty payload with a non-zero exit rejects", async () => {
  await withFakeShell(
    payload([]),
    async () => {
      const { context, written } = makeContext(APP_ONLY);
      const err = await assertRejects(() => listCaseAdmins({}, context));
      assertStringIncludes((err as Error).message, "exit 1");
      // Connected, so the app-only hint applies.
      assertStringIncludes((err as Error).message, "app-only (certificate)");
      assertEquals(written.length, 0);
    },
    { exitCode: 1 },
  );
});

Deno.test("B1: listCases uses -ErrorAction Stop and rejects on stderr errors", async () => {
  await withFakeShell(
    payload([]),
    async (scriptPath) => {
      const { context } = makeContext(DELEGATED);
      await assertRejects(() => listCases({}, context));
      const script = await Deno.readTextFile(scriptPath);
      assertStringIncludes(script, "Get-ComplianceCase -ErrorAction Stop");
    },
    { stderr: "Get-ComplianceCase: remote server error\n" },
  );
});

Deno.test("stderr WARNING lines alone do not fail a run", async () => {
  await withFakeShell(
    payload([{ Name: "Alice Example" }]),
    async () => {
      const { context, written } = makeContext(DELEGATED);
      await listCaseAdmins({}, context);
      assertEquals(written.length, 1);
    },
    { stderr: "WARNING: a newer module version is available\n" },
  );
});

Deno.test("listCaseAdmins delegated failure passes through unchanged", async () => {
  await withFakeShell("boom\n", async () => {
    const { context } = makeContext(DELEGATED);
    const err = await assertRejects(() => listCaseAdmins({}, context));
    assert(!(err as Error).message.includes("app-only"));
  });
});

Deno.test("auditPrincipals: failed case-admin lookup yields null, not false", async () => {
  const realFetch = globalThis.fetch;
  globalThis.fetch = () =>
    Promise.resolve(
      new Response(
        JSON.stringify({
          id: "00000000-0000-0000-0000-000000000001",
          displayName: "Alice Example",
          userPrincipalName: "alice@example.com",
        }),
        { status: 200 },
      ),
    );
  try {
    await withFakeShell(
      payload([{
        groups: [{
          name: "eDiscoveryManager",
          roles: ["Compliance Search", "Export"],
          members: ["Alice Example"],
        }],
        caseAdmins: [],
        caseAdminError: "The term 'Get-eDiscoveryCaseAdmin' is not recognized",
      }]),
      async (scriptPath) => {
        const { context, warnings, written } = makeContext(APP_ONLY);
        await auditPrincipals({ principals: ["alice@example.com"] }, context);
        const rec = written[0].data as Record<string, unknown>;
        assertEquals(rec.isCaseAdmin, null);
        assertEquals(rec.canExport, true);
        assertEquals(rec.caseAdminAuthSupport, "best-effort");
        assert(warnings.some((w) => w.includes("rather than false")));
        assert(warnings.some((w) => w.includes("unsupported")));
        // The script must surface, not swallow, the case-admin error.
        const script = await Deno.readTextFile(scriptPath);
        assertStringIncludes(script, "$adminError = [string]$_");
        // Role-group reads are untouched by the auth-mode handling.
        assertStringIncludes(script, "Get-RoleGroupMember");
      },
    );
  } finally {
    globalThis.fetch = realFetch;
  }
});

Deno.test("auditPrincipals delegated: case admin resolved as boolean", async () => {
  const realFetch = globalThis.fetch;
  globalThis.fetch = () =>
    Promise.resolve(
      new Response(
        JSON.stringify({
          id: "00000000-0000-0000-0000-000000000002",
          displayName: "Bob Example",
          userPrincipalName: "bob@example.com",
        }),
        { status: 200 },
      ),
    );
  try {
    await withFakeShell(
      payload([{
        groups: [],
        caseAdmins: ["Bob Example (Shared)"],
        caseAdminError: null,
      }]),
      async () => {
        const { context, warnings, written } = makeContext(DELEGATED);
        await auditPrincipals({ principals: ["bob@example.com"] }, context);
        const rec = written[0].data as Record<string, unknown>;
        assertEquals(rec.isCaseAdmin, true);
        assertEquals(rec.caseAdminAuthSupport, "supported");
        assertEquals(warnings.length, 0);
      },
    );
  } finally {
    globalThis.fetch = realFetch;
  }
});

Deno.test("syncRoleGroups app-only: no eDiscovery notice", async () => {
  await withFakeShell(
    payload([{ name: "eDiscoveryManager", roles: ["Export"], members: [] }]),
    async () => {
      const { context, warnings, written } = makeContext(APP_ONLY);
      await syncRoleGroups({}, context);
      assertEquals(warnings.length, 0);
      assertEquals(written.length, 1);
    },
  );
});

Deno.test("A6 syncRoleGroups: unreadable membership is null with the error", async () => {
  await withFakeShell(
    payload([
      {
        name: "eDiscoveryManager",
        roles: ["Export"],
        members: [],
        membersError: "Get-RoleGroupMember: remote timeout",
      },
      {
        name: "Reviewer",
        roles: ["Review"],
        members: ["Bob Example"],
        membersError: null,
      },
    ]),
    async (scriptPath) => {
      const { context, warnings, written } = makeContext(DELEGATED);
      await syncRoleGroups({}, context);
      const byName = Object.fromEntries(
        written.map((w) => [w.name, w.data as Record<string, unknown>]),
      );
      assertEquals(byName.eDiscoveryManager.members, null);
      assertStringIncludes(
        String(byName.eDiscoveryManager.membersError),
        "remote timeout",
      );
      assertEquals(byName.Reviewer.members, ["Bob Example"]);
      assertEquals(byName.Reviewer.membersError, null);
      assert(warnings.some((w) => w.includes("could not be read")));
      const script = await Deno.readTextFile(scriptPath);
      assertStringIncludes(script, "catch { $mErr = [string]$_ }");
    },
  );
});

Deno.test("A6 auditPrincipals: unreadable egress group makes canExport null", async () => {
  await withGraphUser(
    { displayName: "Alice Example", userPrincipalName: "alice@example.com" },
    () =>
      withFakeShell(
        payload([{
          groups: [
            {
              name: "OrganizationManagement",
              roles: ["Case Management", "Compliance Search"],
              members: ["Alice Example"],
              membersError: null,
            },
            {
              name: "eDiscoveryManager",
              roles: ["Compliance Search", "Export"],
              members: [],
              membersError: "Get-RoleGroupMember: remote timeout",
            },
          ],
          caseAdmins: [],
          caseAdminError: null,
        }]),
        async () => {
          const { context, warnings, written } = makeContext(DELEGATED);
          await auditPrincipals({ principals: ["alice@example.com"] }, context);
          const rec = written[0].data as Record<string, unknown>;
          // Search is known from a readable group; export is unknown.
          assertEquals(rec.canSearch, true);
          assertEquals(rec.canExport, null);
          assertEquals(rec.membershipErrors, [{
            roleGroup: "eDiscoveryManager",
            error: "Get-RoleGroupMember: remote timeout",
          }]);
          assertEquals(rec.isCaseAdmin, false);
          assert(warnings.some((w) => w.includes("could not be read")));
        },
      ),
  );
});

Deno.test("A6 auditPrincipals: a readable grant stays true despite other errors", async () => {
  await withGraphUser(
    { displayName: "Bob Example", userPrincipalName: "bob@example.com" },
    () =>
      withFakeShell(
        payload([{
          groups: [
            {
              name: "eDiscoveryManager",
              roles: ["Compliance Search", "Export"],
              members: ["Bob Example"],
              membersError: null,
            },
            {
              name: "Reviewer",
              roles: ["Review"],
              members: [],
              membersError: "Get-RoleGroupMember: remote timeout",
            },
          ],
          caseAdmins: [],
          caseAdminError: null,
        }]),
        async () => {
          const { context, written } = makeContext(DELEGATED);
          await auditPrincipals({ principals: ["bob@example.com"] }, context);
          const rec = written[0].data as Record<string, unknown>;
          assertEquals(rec.canSearch, true);
          assertEquals(rec.canExport, true);
        },
      ),
  );
});

Deno.test("models carry 2026.12.14.1 with an identity upgrade", () => {
  for (const m of [model, auditModel]) {
    assertEquals(m.version, "2026.12.14.1");
    const last = m.upgrades[m.upgrades.length - 1];
    assertEquals(last.toVersion, "2026.12.14.1");
    const old = { organization: "contoso.onmicrosoft.com" };
    assertEquals(last.upgradeAttributes(old), old);
  }
});

const NESTED_PAYLOAD = payload([{
  groups: [
    {
      name: "eDiscoveryManager",
      roles: ["Compliance Search", "Export"],
      members: ["Legal Reviewers"],
      groupMembers: ["Legal Reviewers"],
      membersError: null,
    },
  ],
  caseAdmins: [],
  caseAdminError: null,
}]);

Deno.test("auditPrincipals: export granted through a nested group is true", async () => {
  await withGraphRoutes(
    { displayName: "Alice Example", userPrincipalName: "alice@example.com" },
    ["Legal Reviewers", "All Staff"],
    () =>
      withFakeShell(NESTED_PAYLOAD, async (scriptPath) => {
        const { context, written } = makeContext(DELEGATED);
        await auditPrincipals({ principals: ["alice@example.com"] }, context);
        const rec = written[0].data as Record<string, unknown>;
        assertEquals(rec.canExport, true);
        assertEquals(rec.roleGroups, ["eDiscoveryManager"]);
        const script = await Deno.readTextFile(scriptPath);
        assertStringIncludes(script, "-ResultSize Unlimited");
      }),
  );
});

Deno.test("auditPrincipals: a failed nested-group lookup is null, not false", async () => {
  await withGraphRoutes(
    { displayName: "Alice Example", userPrincipalName: "alice@example.com" },
    [],
    () =>
      withFakeShell(NESTED_PAYLOAD, async () => {
        const { context, written } = makeContext(DELEGATED);
        await auditPrincipals({ principals: ["alice@example.com"] }, context);
        const rec = written[0].data as Record<string, unknown>;
        assertEquals(rec.canExport, null);
        const errs = rec.membershipErrors as Array<{ roleGroup: string }>;
        assertEquals(errs.map((e) => e.roleGroup), ["eDiscoveryManager"]);
      }),
    429,
  );
});

Deno.test("auditPrincipals: not in the nested group stays false", async () => {
  await withGraphRoutes(
    { displayName: "Bob Example", userPrincipalName: "bob@example.com" },
    ["All Staff"],
    () =>
      withFakeShell(NESTED_PAYLOAD, async () => {
        const { context, written } = makeContext(DELEGATED);
        await auditPrincipals({ principals: ["bob@example.com"] }, context);
        const rec = written[0].data as Record<string, unknown>;
        assertEquals(rec.canExport, false);
      }),
  );
});

// ---------------------------------------------------------------------------
// #515 auditPrincipals identity matching
// ---------------------------------------------------------------------------

const PRINCIPAL_ID = "00000000-0000-0000-0000-0000000000aa";

/**
 * Stub Graph: the user lookup returns `user` (with PRINCIPAL_ID), and
 * transitiveMemberOf returns `groups` with ids and names.
 */
async function withGraphIdentity(
  user: {
    displayName: string;
    userPrincipalName: string;
    mailNickname?: string;
  },
  groups: Array<{ id: string; displayName: string }>,
  fn: () => Promise<void>,
): Promise<void> {
  const realFetch = globalThis.fetch;
  globalThis.fetch = ((input: string | URL | Request) => {
    const url = typeof input === "string" ? input : input.toString();
    if (url.includes("/transitiveMemberOf")) {
      return Promise.resolve(
        new Response(JSON.stringify({ value: groups }), { status: 200 }),
      );
    }
    return Promise.resolve(
      new Response(JSON.stringify({ id: PRINCIPAL_ID, ...user }), {
        status: 200,
      }),
    );
  }) as typeof fetch;
  try {
    await fn();
  } finally {
    globalThis.fetch = realFetch;
  }
}

/** A one-group payload granting Export, with the given structured members. */
function egressGroup(memberDetails: unknown[]): string {
  return payload([{
    groups: [{
      name: "eDiscoveryManager",
      roles: ["Compliance Search", "Export"],
      memberDetails,
      membersError: null,
    }],
    caseAdmins: [],
    caseAdminError: null,
  }]);
}

Deno.test("#515 renamed user: name differs but object id matches -> true", async () => {
  await withGraphIdentity(
    { displayName: "Alice Newname", userPrincipalName: "alice@example.com" },
    [],
    () =>
      withFakeShell(
        egressGroup([{
          name: "Alice Oldname",
          objectId: PRINCIPAL_ID.toUpperCase(),
          upn: "",
          smtp: "",
          isGroup: false,
        }]),
        async (scriptPath) => {
          const { context, written } = makeContext(DELEGATED);
          await auditPrincipals({ principals: ["alice@example.com"] }, context);
          const rec = written[0].data as Record<string, unknown>;
          assertEquals(rec.canExport, true);
          assertEquals(rec.matchBasis, { eDiscoveryManager: "objectId" });
          assertEquals(rec.nameOnlyNegatives, []);
          const script = await Deno.readTextFile(scriptPath);
          assertStringIncludes(script, "ExternalDirectoryObjectId");
        },
      ),
  );
});

Deno.test("#515 member matched by UPN when no object id is present", async () => {
  await withGraphIdentity(
    { displayName: "Alice Newname", userPrincipalName: "alice@example.com" },
    [],
    () =>
      withFakeShell(
        egressGroup([{
          name: "Alice Oldname",
          objectId: "",
          upn: "ALICE@example.com",
          smtp: "",
          isGroup: false,
        }]),
        async () => {
          const { context, written } = makeContext(DELEGATED);
          await auditPrincipals({ principals: ["alice@example.com"] }, context);
          const rec = written[0].data as Record<string, unknown>;
          assertEquals(rec.canExport, true);
          assertEquals(rec.matchBasis, { eDiscoveryManager: "upn" });
        },
      ),
  );
});

Deno.test("#515 nested group matched by group object id, not name", async () => {
  await withGraphIdentity(
    { displayName: "Alice Example", userPrincipalName: "alice@example.com" },
    [{
      id: "11111111-2222-3333-4444-555555555555",
      displayName: "Renamed Group",
    }],
    () =>
      withFakeShell(
        egressGroup([{
          name: "Legal Reviewers",
          objectId: "11111111-2222-3333-4444-555555555555",
          upn: "",
          smtp: "",
          isGroup: true,
        }]),
        async () => {
          const { context, written } = makeContext(DELEGATED);
          await auditPrincipals({ principals: ["alice@example.com"] }, context);
          const rec = written[0].data as Record<string, unknown>;
          assertEquals(rec.canExport, true);
          assertEquals(rec.roleGroups, ["eDiscoveryManager"]);
          assertEquals(rec.matchBasis, { eDiscoveryManager: "objectId" });
        },
      ),
  );
});

Deno.test("#515 an identified non-member is false even in strict mode", async () => {
  await withGraphIdentity(
    { displayName: "Bob Example", userPrincipalName: "bob@example.com" },
    [],
    () =>
      withFakeShell(
        egressGroup([{
          name: "Bob Example",
          objectId: "99999999-0000-0000-0000-000000000000",
          upn: "",
          smtp: "",
          isGroup: false,
        }]),
        async () => {
          const { context, written } = makeContext(DELEGATED);
          await auditPrincipals(
            { principals: ["bob@example.com"], strictIdentity: true },
            context,
          );
          const rec = written[0].data as Record<string, unknown>;
          // Same display name, different object: not a member.
          assertEquals(rec.canExport, false);
          assertEquals(rec.nameOnlyNegatives, []);
        },
      ),
  );
});

Deno.test("#515 id-less member: strict mode yields null with a note", async () => {
  await withGraphIdentity(
    { displayName: "Bob Newname", userPrincipalName: "bob@example.com" },
    [],
    () =>
      withFakeShell(
        egressGroup([{
          name: "Bob Oldname",
          objectId: "",
          upn: "",
          smtp: "",
          isGroup: false,
        }]),
        async () => {
          const { context, written } = makeContext(DELEGATED);
          await auditPrincipals(
            { principals: ["bob@example.com"], strictIdentity: true },
            context,
          );
          const rec = written[0].data as Record<string, unknown>;
          assertEquals(rec.canExport, null);
          assertEquals(rec.nameOnlyNegatives, ["eDiscoveryManager"]);
          const errs = rec.membershipErrors as Array<
            { roleGroup: string; error: string }
          >;
          assertEquals(errs.map((e) => e.roleGroup), ["eDiscoveryManager"]);
          assertStringIncludes(errs[0].error, "renamed");
        },
      ),
  );
});

Deno.test("#515 id-less member: default mode stays false but flags the name-only negative", async () => {
  await withGraphIdentity(
    { displayName: "Bob Newname", userPrincipalName: "bob@example.com" },
    [],
    () =>
      withFakeShell(
        egressGroup([{ name: "Bob Oldname", isGroup: false }]),
        async () => {
          const { context, written } = makeContext(DELEGATED);
          await auditPrincipals({ principals: ["bob@example.com"] }, context);
          const rec = written[0].data as Record<string, unknown>;
          assertEquals(rec.canExport, false);
          assertEquals(rec.nameOnlyNegatives, ["eDiscoveryManager"]);
          assertEquals(rec.membershipErrors, undefined);
        },
      ),
  );
});

Deno.test("#515 id-less member matched by Exchange alias", async () => {
  await withGraphIdentity(
    {
      displayName: "Bob Newname",
      userPrincipalName: "bob@example.com",
      mailNickname: "bobx",
    },
    [],
    () =>
      withFakeShell(
        egressGroup([{ name: "bobx", isGroup: false }]),
        async () => {
          const { context, written } = makeContext(DELEGATED);
          await auditPrincipals({ principals: ["bob@example.com"] }, context);
          const rec = written[0].data as Record<string, unknown>;
          assertEquals(rec.canExport, true);
          assertEquals(rec.matchBasis, { eDiscoveryManager: "name" });
        },
      ),
  );
});

// ---------------------------------------------------------------------------
// #516 runComplianceSearch / previewSearch never reuse stale state
// ---------------------------------------------------------------------------

const runComplianceSearch = model.methods.runComplianceSearch
  .execute as AnyExecute;

const SEARCH_ARGS = {
  caseName: "Case A",
  searchName: "s1",
  mailboxes: ["alice@example.com"],
  contentQuery: "subject:test",
};

Deno.test("#516 runComplianceSearch: completed search writes searchResult", async () => {
  await withFakeShell(
    payload([{
      Action: "created",
      Name: "s1",
      Status: "Completed",
      Items: 12,
      Size: 3456,
      ContentMatchQuery: "subject:test",
      ExchangeLocation: ["alice@example.com"],
      Errors: "",
    }]),
    async (scriptPath) => {
      const { context, written } = makeContext(DELEGATED);
      await runComplianceSearch(SEARCH_ARGS, context);
      assertEquals(written.length, 1);
      assertEquals(written[0].spec, "searchResult");
      const rec = written[0].data as Record<string, unknown>;
      assertEquals(rec.items, 12);
      assertEquals(rec.size, 3456);
      assertEquals(rec.action, "created");
      const script = await Deno.readTextFile(scriptPath);
      // No bare catch around the lookup: only not-found means "absent".
      assert(
        !script.includes(
          "Get-ComplianceSearch -Identity $P.searchName -ErrorAction Stop } catch {}",
        ),
      );
      assertStringIncludes(script, "NotFound");
      // Reuse is checked against case, query and locations.
      assertStringIncludes(script, "Get-ComplianceSearch -Case $P.caseName");
      assertStringIncludes(script, "ContentMatchQuery -ceq");
      assertStringIncludes(script, "elseif ($P.updateExisting)");
      assertStringIncludes(
        script,
        "$s = Get-ComplianceSearch -Identity $P.searchName -ErrorAction Stop",
      );
      assertStringIncludes(script, "$s.Status -ne 'Failed'");
    },
  );
});

Deno.test("#516 runComplianceSearch: Failed status throws and writes nothing", async () => {
  await withFakeShell(
    payload([{ Action: "reused", Status: "Failed", Errors: "" }]),
    async () => {
      const { context, written } = makeContext(DELEGATED);
      await assertRejects(
        () => runComplianceSearch(SEARCH_ARGS, context),
        Error,
        "ended with status Failed",
      );
      assertEquals(written.length, 0);
    },
  );
});

Deno.test("#516 runComplianceSearch: non-empty Errors throws", async () => {
  await withFakeShell(
    payload([{
      Action: "created",
      Status: "Completed",
      Items: 3,
      Errors: "Location alice@example.com: mailbox not found",
    }]),
    async () => {
      const { context, written } = makeContext(DELEGATED);
      await assertRejects(
        () => runComplianceSearch(SEARCH_ARGS, context),
        Error,
        "mailbox not found",
      );
      assertEquals(written.length, 0);
    },
  );
});

Deno.test("#516 runComplianceSearch: timeout throws instead of logging", async () => {
  await withFakeShell(
    payload([{ Action: "created", Status: "Starting", Errors: "" }]),
    async () => {
      const { context, written } = makeContext(DELEGATED);
      await assertRejects(
        () =>
          runComplianceSearch({ ...SEARCH_ARGS, timeoutMinutes: 1 }, context),
        Error,
        "did not complete",
      );
      assertEquals(written.length, 0);
    },
  );
});

Deno.test("#516 runComplianceSearch: mismatched existing search fails the run", async () => {
  await withFakeShell(
    `${CONNECTED}\n`,
    async () => {
      const { context, written } = makeContext(DELEGATED);
      await assertRejects(
        () => runComplianceSearch(SEARCH_ARGS, context),
        PurviewPwshError,
      );
      assertEquals(written.length, 0);
    },
    {
      stderr:
        "Exception: Compliance search 's1' exists with a different query or mailboxes\n",
      exitCode: 1,
    },
  );
});


// ---------------------------------------------------------------------------
// Closed records, stale-record pruning, and the records listCases and
// placeCustodianHold now write
// ---------------------------------------------------------------------------

const placeCustodianHold = model.methods.placeCustodianHold.execute as AnyExecute;

/**
 * A context that also carries the data APIs pruneStale uses: `existing` is
 * what readModelData returns, and deleteResource calls are recorded.
 */
function makeDataContext(
  globalArgs: Record<string, unknown>,
  existing: Array<{ name: string; specName: string }>,
) {
  const base = makeContext(globalArgs);
  const deleted: string[] = [];
  const reads: Array<{ model: string; spec?: string }> = [];
  return {
    ...base,
    deleted,
    reads,
    context: {
      ...base.context,
      definition: { name: "purview-rbac-test" },
      readModelData: (modelName: string, spec?: string) => {
        reads.push({ model: modelName, spec });
        return Promise.resolve(
          existing.filter((r) => !spec || r.specName === spec),
        );
      },
      deleteResource: (name: string) => {
        deleted.push(name);
        return Promise.resolve();
      },
    },
  };
}

Deno.test("syncRoleGroups: writes closed records and prunes role groups that no longer exist", async () => {
  await withFakeShell(
    payload([{
      name: "eDiscoveryManager",
      roles: ["Export", "Compliance Search"],
      members: ["Alice Example"],
      groupMembers: [],
      membersError: null,
    }]),
    async () => {
      const { context, written, deleted, reads } = makeDataContext(DELEGATED, [
        { name: "eDiscoveryManager", specName: "roleGroup" },
        { name: "Deleted-Group", specName: "roleGroup" },
        { name: "alice-example.com", specName: "principalAccess" },
      ]);
      await syncRoleGroups({}, context);
      assertEquals(written.length, 1);
      const rec = written[0].data as Record<string, unknown>;
      assertEquals(rec.roles, ["Export", "Compliance Search"]);
      assertEquals(rec.grantsEgress, true);
      model.resources.roleGroup.schema.strict().parse(rec);
      assertEquals(reads, [{ model: "purview-rbac-test", spec: "roleGroup" }]);
      assertEquals(deleted, ["Deleted-Group"]);
    },
  );
});

Deno.test("syncRoleGroups: an empty sweep prunes nothing", async () => {
  await withFakeShell(payload([]), async () => {
    const { context, deleted } = makeDataContext(DELEGATED, [
      { name: "eDiscoveryManager", specName: "roleGroup" },
    ]);
    await syncRoleGroups({}, context);
    assertEquals(deleted, []);
  });
});

Deno.test("listCaseAdmins: an admin no longer listed loses their record", async () => {
  await withFakeShell(payload([{ Name: "Alice Example" }]), async () => {
    const { context, written, deleted } = makeDataContext(DELEGATED, [
      { name: "Alice-Example", specName: "caseAdmin" },
      { name: "Bob-Example", specName: "caseAdmin" },
    ]);
    await listCaseAdmins({}, context);
    assertEquals(written.map((w) => w.name), ["Alice-Example"]);
    model.resources.caseAdmin.schema.strict().parse(written[0].data);
    assertEquals(deleted, ["Bob-Example"]);
  });
});

Deno.test("listCaseAdmins: a failed read prunes nothing", async () => {
  await withFakeShell(
    payload([]),
    async () => {
      const { context, deleted } = makeDataContext(DELEGATED, [
        { name: "Alice-Example", specName: "caseAdmin" },
      ]);
      await assertRejects(() => listCaseAdmins({}, context));
      assertEquals(deleted, []);
    },
    { stderr: "Get-eDiscoveryCaseAdmin: remote server error\n" },
  );
});

Deno.test("listCases: writes one complianceCase per case and prunes deleted cases", async () => {
  await withFakeShell(
    payload([
      { Name: "Acme Matter 1", Status: "Active", Identity: "case-guid-1" },
      { Name: "", Status: "Active", Identity: "nameless" },
    ]),
    async (scriptPath) => {
      const { context, written, deleted } = makeDataContext(DELEGATED, [
        { name: "Acme-Matter-1", specName: "complianceCase" },
        { name: "Acme-Matter-0", specName: "complianceCase" },
      ]);
      const r = await listCases({}, context) as { dataHandles: unknown[] };
      assertEquals(r.dataHandles.length, 1);
      assertEquals(written[0].spec, "complianceCase");
      assertEquals(written[0].name, "Acme-Matter-1");
      const rec = written[0].data as Record<string, unknown>;
      assertEquals(rec.name, "Acme Matter 1");
      assertEquals(rec.status, "Active");
      assertEquals(rec.identity, "case-guid-1");
      assertEquals(rec.authSupport, "supported");
      model.resources.complianceCase.schema.strict().parse(rec);
      assertEquals(deleted, ["Acme-Matter-0"]);
      const script = await Deno.readTextFile(scriptPath);
      assertStringIncludes(script, "Get-ComplianceCase -ErrorAction Stop");
    },
  );
});

Deno.test("listCases app-only: records are tagged best-effort", async () => {
  await withFakeShell(
    payload([{ Name: "Acme Matter 1", Status: "Active", Identity: "x" }]),
    async () => {
      const { context, written } = makeContext(APP_ONLY);
      await listCases({}, context);
      assertEquals(
        (written[0].data as Record<string, unknown>).authSupport,
        "best-effort",
      );
    },
  );
});

const HOLD_ARGS = {
  caseName: "Acme Matter 1",
  holdName: "acme-hold",
  mailboxes: ["alice@example.com", "bob@example.com"],
};

Deno.test("placeCustodianHold: full-mailbox hold writes custodianHold from Get-CaseHoldPolicy", async () => {
  await withFakeShell(
    payload([{
      Name: "acme-hold",
      Enabled: true,
      ExchangeLocation: ["alice@example.com", "bob@example.com"],
      DistributionStatus: "Pending",
    }]),
    async (scriptPath) => {
      const { context, written } = makeContext(DELEGATED);
      const r = await placeCustodianHold(HOLD_ARGS, context) as {
        dataHandles: unknown[];
      };
      assertEquals(r.dataHandles.length, 1);
      assertEquals(written[0].spec, "custodianHold");
      assertEquals(written[0].name, "acme-hold");
      const rec = written[0].data as Record<string, unknown>;
      assertEquals(rec.caseName, "Acme Matter 1");
      assertEquals(rec.ruleName, "acme-hold-rule");
      assertEquals(rec.contentQuery, null);
      assertEquals(rec.enabled, true);
      assertEquals(rec.exchangeLocation, HOLD_ARGS.mailboxes);
      assertEquals(rec.distributionStatus, "Pending");
      model.resources.custodianHold.schema.strict().parse(rec);
      const script = await Deno.readTextFile(scriptPath);
      assertStringIncludes(script, "New-CaseHoldPolicy -Name $P.holdName");
      assertStringIncludes(
        script,
        "Get-CaseHoldPolicy -Identity $policyName -Case $P.caseName -ErrorAction Stop",
      );
      assertEquals(rec.action, "created");
      // Mailboxes travel in the params file, never in the script text.
      assert(!script.includes("alice@example.com"));
    },
  );
});

Deno.test("placeCustodianHold: a query-scoped hold records its query; missing state stays null", async () => {
  await withFakeShell(
    payload([{ Name: "acme-hold" }]),
    async () => {
      const { context, written } = makeContext(DELEGATED);
      await placeCustodianHold(
        { ...HOLD_ARGS, contentQuery: "subject:plan" },
        context,
      );
      const rec = written[0].data as Record<string, unknown>;
      assertEquals(rec.contentQuery, "subject:plan");
      assertEquals(rec.enabled, null);
      assertEquals(rec.exchangeLocation, []);
      assertEquals(rec.distributionStatus, null);
      model.resources.custodianHold.schema.strict().parse(rec);
    },
  );
});

Deno.test("placeCustodianHold: a failed New-CaseHoldPolicy writes nothing", async () => {
  await withFakeShell(
    `${CONNECTED}\n`,
    async () => {
      const { context, written } = makeContext(DELEGATED);
      await assertRejects(
        () => placeCustodianHold(HOLD_ARGS, context),
        PurviewPwshError,
      );
      assertEquals(written.length, 0);
    },
    { stderr: "New-CaseHoldPolicy: case not found\n", exitCode: 1 },
  );
});

// ---------------------------------------------------------------------------
// api-contracts: identifier fields populated or empty, member by member
// ---------------------------------------------------------------------------

/**
 * Stub Graph with a full user (mail and proxyAddresses included) and record
 * the requested URLs, so a test can assert the $select.
 */
async function withGraphFullUser(
  user: Record<string, unknown>,
  fn: (urls: string[]) => Promise<void>,
): Promise<void> {
  const realFetch = globalThis.fetch;
  const urls: string[] = [];
  globalThis.fetch = ((input: string | URL | Request) => {
    const url = typeof input === "string" ? input : input.toString();
    urls.push(url);
    return Promise.resolve(
      new Response(JSON.stringify({ id: PRINCIPAL_ID, ...user }), {
        status: 200,
      }),
    );
  }) as typeof fetch;
  try {
    await fn(urls);
  } finally {
    globalThis.fetch = realFetch;
  }
}

Deno.test("api-contracts: a PrimarySmtpAddress that differs from the UPN matches via proxyAddresses", async () => {
  await withGraphFullUser(
    {
      displayName: "Alice Newname",
      userPrincipalName: "alice@contoso.onmicrosoft.com",
      mail: "alice@example.com",
      proxyAddresses: ["SMTP:alice@example.com", "smtp:a.example@example.com"],
    },
    (urls) =>
      withFakeShell(
        egressGroup([{
          name: "Alice Oldname",
          objectId: "",
          upn: "",
          smtp: "A.Example@example.com",
          isGroup: false,
        }]),
        async () => {
          const { context, written } = makeContext(DELEGATED);
          await auditPrincipals({ principals: ["alice@example.com"] }, context);
          const rec = written[0].data as Record<string, unknown>;
          assertEquals(rec.canExport, true);
          assertEquals(rec.matchBasis, { eDiscoveryManager: "upn" });
          model.resources.principalAccess.schema.strict().parse(rec);
          assert(urls[0].includes("mail,proxyAddresses"));
        },
      ),
  );
});

Deno.test("api-contracts: a populated object id for another account is not overridden by a same display name", async () => {
  await withGraphFullUser(
    { displayName: "Alice Example", userPrincipalName: "alice@example.com" },
    () =>
      withFakeShell(
        egressGroup([{
          name: "Alice Example",
          objectId: "99999999-0000-0000-0000-000000000000",
          upn: "",
          smtp: "",
          isGroup: false,
        }]),
        async () => {
          const { context, written } = makeContext(DELEGATED);
          await auditPrincipals(
            { principals: ["alice@example.com"], strictIdentity: true },
            context,
          );
          const rec = written[0].data as Record<string, unknown>;
          // Identified non-member: false, and not a name-only negative.
          assertEquals(rec.canExport, false);
          assertEquals(rec.nameOnlyNegatives, []);
        },
      ),
  );
});

Deno.test("api-contracts: null and whitespace identifier fields fall back to the name", async () => {
  await withGraphFullUser(
    { displayName: "Alice Example", userPrincipalName: "alice@example.com" },
    () =>
      withFakeShell(
        egressGroup([{
          name: "Alice Example",
          objectId: null,
          upn: "  ",
          smtp: null,
          isGroup: false,
        }]),
        async () => {
          const { context, written } = makeContext(DELEGATED);
          await auditPrincipals({ principals: ["alice@example.com"] }, context);
          const rec = written[0].data as Record<string, unknown>;
          assertEquals(rec.canExport, true);
          assertEquals(rec.matchBasis, { eDiscoveryManager: "name" });
        },
      ),
  );
});

Deno.test("auditPrincipals pruneOthers: deletes principalAccess records outside the audited set", async () => {
  await withGraphFullUser(
    { displayName: "Alice Example", userPrincipalName: "alice@example.com" },
    () =>
      withFakeShell(
        egressGroup([{ name: "Alice Example", isGroup: false }]),
        async () => {
          const existing = [
            { name: "alice-example.com", specName: "principalAccess" },
            { name: "bob-example.com", specName: "principalAccess" },
          ];
          const off = makeDataContext(DELEGATED, existing);
          await auditPrincipals({ principals: ["alice@example.com"] }, off.context);
          assertEquals(off.deleted, []);

          const on = makeDataContext(DELEGATED, existing);
          await auditPrincipals(
            { principals: ["alice@example.com"], pruneOthers: true },
            on.context,
          );
          assertEquals(on.written[0].name, "alice-example.com");
          assertEquals(on.deleted, ["bob-example.com"]);
        },
      ),
  );
});

// ---------------------------------------------------------------------------
// Gate-fix: idempotent membership changes, idempotent and atomic holds,
// resolvePrincipal failure handling, Graph link host checks and retries
// ---------------------------------------------------------------------------

const addRoleGroupMember = model.methods.addRoleGroupMember
  .execute as AnyExecute;
const removeRoleGroupMember = model.methods.removeRoleGroupMember
  .execute as AnyExecute;
const MEMBER_ARGS = {
  roleGroup: "eDiscoveryManager",
  member: "alice@example.com",
};

/** A context that records every info line verbatim, with its properties. */
function makeLoggingContext(globalArgs: Record<string, unknown>) {
  const infos: Array<{ msg: string; props: Record<string, unknown> }> = [];
  const written: Array<{ spec: string; name: string; data: unknown }> = [];
  return {
    infos,
    written,
    context: {
      globalArgs,
      logger: {
        info: (msg: string, props?: Record<string, unknown>) => {
          infos.push({ msg, props: props ?? {} });
        },
      },
      writeResource: (spec: string, name: string, data: unknown) => {
        written.push({ spec, name, data });
        return Promise.resolve({ spec, name });
      },
    },
  };
}

Deno.test("addRoleGroupMember: a new member is added and recorded", async () => {
  await withFakeShell(
    payload([{ Changed: true, MemberCount: 4 }]),
    async (scriptPath) => {
      const { context, written, infos } = makeLoggingContext(DELEGATED);
      const r = await addRoleGroupMember(MEMBER_ARGS, context) as {
        dataHandles: unknown[];
      };
      assertEquals(r.dataHandles.length, 1);
      assertEquals(written[0].spec, "membershipChange");
      assertEquals(written[0].name, "eDiscoveryManager-alice-example.com");
      const rec = model.resources.membershipChange.schema.strict().parse(
        written[0].data,
      );
      assertEquals(rec.operation, "add");
      assertEquals(rec.outcome, "added");
      assertEquals(rec.changed, true);
      assertEquals(rec.memberCount, 4);
      assertEquals(rec.authMode, "delegated");
      // Entry log names the member, the group and the session mode.
      assertEquals(infos[0].props.member, "alice@example.com");
      assertEquals(infos[0].props.group, "eDiscoveryManager");
      assertEquals(infos[0].props.mode, "delegated");
      const script = await Deno.readTextFile(scriptPath);
      assertStringIncludes(
        script,
        "Add-RoleGroupMember -Identity $P.roleGroup -Member $P.member -Confirm:$false -ErrorAction Stop",
      );
      // A pre-check skips the cmdlet for a member already identified, and the
      // cmdlet's own "already a member" error is treated as success.
      assertStringIncludes(script, "if (-not $isMember)");
      assertStringIncludes(script, '-notmatch "already a member"');
      assert(!script.includes("alice@example.com"));
    },
  );
});

Deno.test("addRoleGroupMember: an existing member is a successful no-op", async () => {
  await withFakeShell(
    payload([{ Changed: false, MemberCount: 3 }]),
    async () => {
      const { context, written, infos } = makeLoggingContext(DELEGATED);
      await addRoleGroupMember(MEMBER_ARGS, context);
      const rec = written[0].data as Record<string, unknown>;
      assertEquals(rec.outcome, "alreadyMember");
      assertEquals(rec.changed, false);
      assert(infos.some((i) => i.msg.startsWith("No change:")));
    },
  );
});

Deno.test("removeRoleGroupMember: a non-member is a successful no-op; removal is recorded", async () => {
  await withFakeShell(
    payload([{ Changed: false, MemberCount: null }]),
    async (scriptPath) => {
      const { context, written } = makeLoggingContext(APP_ONLY);
      await removeRoleGroupMember(MEMBER_ARGS, context);
      const rec = model.resources.membershipChange.schema.strict().parse(
        written[0].data,
      );
      assertEquals(rec.operation, "remove");
      assertEquals(rec.outcome, "notMember");
      assertEquals(rec.memberCount, null);
      assertEquals(rec.authMode, "app-only certificate");
      const script = await Deno.readTextFile(scriptPath);
      assertStringIncludes(script, "Remove-RoleGroupMember");
      assertStringIncludes(script, "(isn't|is not|not) a member");
    },
  );
  await withFakeShell(
    payload([{ Changed: true, MemberCount: 2 }]),
    async () => {
      const { context, written } = makeLoggingContext(DELEGATED);
      await removeRoleGroupMember(MEMBER_ARGS, context);
      const rec = written[0].data as Record<string, unknown>;
      assertEquals(rec.outcome, "removed");
      // add and remove for the same pair share one instance name.
      assertEquals(written[0].name, "eDiscoveryManager-alice-example.com");
    },
  );
});

Deno.test("addRoleGroupMember: any other cmdlet failure rejects and writes nothing", async () => {
  await withFakeShell(
    `${CONNECTED}\n`,
    async () => {
      const { context, written } = makeLoggingContext(DELEGATED);
      await assertRejects(
        () => addRoleGroupMember(MEMBER_ARGS, context),
        PurviewPwshError,
      );
      assertEquals(written.length, 0);
    },
    {
      stderr: "Add-RoleGroupMember: The operation couldn't be performed\n",
      exitCode: 1,
    },
  );
});

Deno.test("placeCustodianHold: an identical existing hold is reused, not a failure", async () => {
  await withFakeShell(
    payload([{
      Action: "reused",
      Name: "acme-hold",
      Enabled: true,
      ExchangeLocation: HOLD_ARGS.mailboxes,
      DistributionStatus: "Success",
    }]),
    async (scriptPath) => {
      const { context, written, infos } = makeLoggingContext(DELEGATED);
      await placeCustodianHold(HOLD_ARGS, context);
      const rec = model.resources.custodianHold.schema.strict().parse(
        written[0].data,
      );
      assertEquals(rec.action, "reused");
      assert(infos.some((i) => i.props.action === "already in place"));
      // Entry log names the case, hold, scope and session mode.
      assertEquals(infos[0].props.case, "Acme Matter 1");
      assertEquals(infos[0].props.scope, "full mailbox");
      const script = await Deno.readTextFile(scriptPath);
      assertStringIncludes(
        script,
        "Get-CaseHoldPolicy -Identity $P.holdName -Case $P.caseName -ErrorAction Stop",
      );
      assertStringIncludes(script, "Get-CaseHoldRule -Identity $ruleName");
      assertStringIncludes(script, "with different mailboxes");
      assertStringIncludes(script, "with a different content query");
    },
  );
});

Deno.test("placeCustodianHold: a policy left without its rule is completed", async () => {
  await withFakeShell(
    payload([{ Action: "ruleAdded", Name: "acme-hold" }]),
    async () => {
      const { context, written } = makeLoggingContext(DELEGATED);
      await placeCustodianHold(HOLD_ARGS, context);
      assertEquals(
        (written[0].data as Record<string, unknown>).action,
        "ruleAdded",
      );
    },
  );
});

Deno.test("placeCustodianHold: a failed rule step rolls back the policy and writes nothing", async () => {
  await withFakeShell(
    `${CONNECTED}\n`,
    async (scriptPath) => {
      const { context, written } = makeLoggingContext(DELEGATED);
      await assertRejects(
        () => placeCustodianHold(HOLD_ARGS, context),
        PurviewPwshError,
      );
      assertEquals(written.length, 0);
      const script = await Deno.readTextFile(scriptPath);
      // The rule step is wrapped so a failure removes the just-created policy,
      // and an undeletable leftover is reported as preserving nothing.
      assertStringIncludes(
        script,
        "Remove-CaseHoldPolicy -Identity $policyName -Confirm:$false -ErrorAction Stop",
      );
      assertStringIncludes(script, "PRESERVES NOTHING");
    },
    {
      stderr:
        "New-CaseHoldRule failed: rule error. The hold policy 'acme-hold' created by this run was removed\n",
      exitCode: 1,
    },
  );
});

/**
 * Stub Graph with a route table keyed by URL substring; unmatched URLs get a
 * 599. Records every URL requested.
 */
async function withGraphTable(
  route: (url: string) => Response,
  fn: (urls: string[]) => Promise<void>,
): Promise<void> {
  const realFetch = globalThis.fetch;
  const urls: string[] = [];
  globalThis.fetch = ((input: string | URL | Request) => {
    const url = typeof input === "string" ? input : input.toString();
    urls.push(url);
    return Promise.resolve(route(url));
  }) as typeof fetch;
  try {
    await withFakeShell("", () => fn(urls));
  } finally {
    globalThis.fetch = realFetch;
  }
}

const json = (body: unknown, status = 200, headers?: HeadersInit) =>
  new Response(JSON.stringify(body), { status, headers });

Deno.test("resolvePrincipal: a 403 on the direct lookup throws with its status, no name search", async () => {
  await withGraphTable(
    () => json({ error: { message: "Insufficient privileges" } }, 403),
    async (urls) => {
      await assertRejects(
        () => resolvePrincipal("alice@example.com"),
        Error,
        "HTTP 403",
      );
      assertEquals(urls.length, 1);
    },
  );
});

Deno.test("resolvePrincipal: a 404 falls back to one display-name match", async () => {
  await withGraphTable(
    (url) =>
      url.includes("$filter=")
        ? json({
          value: [{
            id: "00000000-0000-0000-0000-0000000000bb",
            displayName: "Bob Example",
            userPrincipalName: "bob@example.com",
          }],
        })
        : json({ error: { message: "Resource not found" } }, 404),
    async (urls) => {
      const p = await resolvePrincipal("Bob Example");
      assertEquals(p.userPrincipalName, "bob@example.com");
      assertEquals(urls.length, 2);
      assertStringIncludes(urls[1], "$top=2");
    },
  );
});

Deno.test("resolvePrincipal: a display name shared by two users is refused", async () => {
  await withGraphTable(
    (url) =>
      url.includes("$filter=")
        ? json({
          value: [
            { id: "00000000-0000-0000-0000-0000000000b1", displayName: "Bob" },
            { id: "00000000-0000-0000-0000-0000000000b2", displayName: "Bob" },
          ],
        })
        : json({}, 404),
    async () => {
      await assertRejects(
        () => resolvePrincipal("Bob"),
        Error,
        "matches more than one user",
      );
    },
  );
});

Deno.test("resolvePrincipal: a 429 is retried honouring Retry-After", async () => {
  let n = 0;
  graphSleeps.length = 0;
  await withGraphTable(
    () =>
      n++ === 0
        ? json({}, 429, { "Retry-After": "3" })
        : json({
          id: "00000000-0000-0000-0000-0000000000aa",
          displayName: "Alice Example",
          userPrincipalName: "alice@example.com",
        }),
    async (urls) => {
      const p = await resolvePrincipal("alice@example.com");
      assertEquals(p.displayName, "Alice Example");
      assertEquals(urls.length, 2);
      assertEquals(graphSleeps, [3000]);
    },
  );
});

Deno.test("transitiveGroups: a nextLink off graph.microsoft.com is refused before the token is sent", async () => {
  await withGraphTable(
    (url) =>
      url.includes("graph.microsoft.com")
        ? json({
          value: [{ id: "G1", displayName: "Acme Legal" }],
          "@odata.nextLink": "https://attacker.example.com/next",
        })
        : json({ value: [] }),
    async (urls) => {
      await assertRejects(
        () => transitiveGroups("00000000-0000-0000-0000-0000000000aa"),
        Error,
        "Refusing to send the Graph token",
      );
      assertEquals(urls.length, 1);
    },
  );
});

Deno.test("checks: pwsh-available gates every session-opening method on both models", () => {
  const rbacCheck = model.checks["pwsh-available"];
  assertEquals(rbacCheck.labels, ["live"]);
  for (
    const m of [
      "listCases",
      "placeCustodianHold",
      "runComplianceSearch",
      "addRoleGroupMember",
      "removeRoleGroupMember",
    ]
  ) {
    assert(rbacCheck.appliesTo.includes(m), m);
  }
  const auditCheck = auditModel.checks["pwsh-available"];
  assertEquals(auditCheck.labels, ["live"]);
  assertEquals(auditCheck.appliesTo, ["sweepActivity", "previewSearch"]);
});

Deno.test("checks: pwsh-available fails clearly when the module is missing", async () => {
  await withFakeShell("", async () => {
    const r = await auditModel.checks["pwsh-available"].execute({});
    assertEquals(r.pass, false);
    assertStringIncludes(r.errors?.[0] ?? "", "ExchangeOnlineManagement");
  }, { exitCode: 1 });
  await withFakeShell("ok\n", async () => {
    const r = await auditModel.checks["pwsh-available"].execute({});
    assertEquals(r.pass, true);
  });
});

Deno.test("placeCustodianHold: reuse with unverifiable locations proceeds with a WARNING", async () => {
  await withFakeShell(
    payload([{
      Action: "reused",
      LocationsVerified: false,
      UnverifiedReason: "no-locations",
      Name: "acme-hold",
      Enabled: true,
      ExchangeLocation: [],
      DistributionStatus: "Pending",
    }]),
    async (scriptPath) => {
      const { context, written, infos } = makeLoggingContext(DELEGATED);
      await placeCustodianHold(HOLD_ARGS, context);
      const rec = model.resources.custodianHold.schema.strict().parse(
        written[0].data,
      );
      assertEquals(rec.action, "reused");
      assertEquals(rec.locationsVerified, false);
      const warn = infos.find((i) =>
        i.msg.startsWith("WARNING: reused hold {hold}")
      );
      assert(warn);
      assertStringIncludes(
        String(warn.props.reason),
        "reported no locations for the hold yet",
      );
      // The payload did not report a -DistributionDetail read, so the
      // warning does not claim one.
      assert(!String(warn.props.reason).includes("even with"));
      const script = await Deno.readTextFile(scriptPath);
      // Empty locations are re-read with -DistributionDetail, compared as
      // normalised identities, and only a provable SMTP mismatch throws.
      assertStringIncludes(script, "function Compare-HoldLocations");
      assertStringIncludes(script, "-DistributionDetail -ErrorAction Stop");
      assertStringIncludes(script, "if ($cmp -eq 'different')");
      assertStringIncludes(script, "is pending deletion");
    },
  );
});

/**
 * Stub Graph so each mailbox resolves with a UPN that differs from its primary
 * SMTP address (alice@example.com has UPN alice.upn@example.com).
 */
async function withResolvingGraph(fn: () => Promise<void>): Promise<void> {
  const prev = globalThis.fetch;
  globalThis.fetch = ((input: string | URL | Request) => {
    const url = typeof input === "string" ? input : input.toString();
    const who = decodeURIComponent(url.split("/users/")[1]?.split("?")[0] ?? "");
    const local = who.split("@")[0];
    return Promise.resolve(
      new Response(
        JSON.stringify({
          id: "00000000-0000-0000-0000-0000000000cc",
          displayName: local,
          userPrincipalName: `${local}.upn@example.com`,
          mail: who,
          proxyAddresses: [`SMTP:${who}`, `smtp:${local}@contoso.com`],
        }),
        { status: 200 },
      ),
    );
  }) as typeof fetch;
  try {
    await fn();
  } finally {
    globalThis.fetch = prev;
  }
}

/** Stub Graph and count every request, answering 403. */
async function withCountingGraph(
  fn: (calls: string[]) => Promise<void>,
): Promise<void> {
  const prev = globalThis.fetch;
  const calls: string[] = [];
  globalThis.fetch = ((input: string | URL | Request) => {
    calls.push(typeof input === "string" ? input : input.toString());
    return Promise.resolve(new Response("{}", { status: 403 }));
  }) as typeof fetch;
  try {
    await fn(calls);
  } finally {
    globalThis.fetch = prev;
  }
}

Deno.test("placeCustodianHold: blank mailboxes are refused by the schema and before any session", async () => {
  const schema = model.methods.placeCustodianHold.arguments;
  assertEquals(
    schema.safeParse({ ...HOLD_ARGS, mailboxes: ["  "] }).success,
    false,
  );
  assertEquals(schema.safeParse({ ...HOLD_ARGS, mailboxes: [] }).success, false);
  assertEquals(
    schema.parse({ ...HOLD_ARGS, mailboxes: [" alice@example.com "] })
      .mailboxes,
    ["alice@example.com"],
  );
  await withFakeShell(payload([]), async (scriptPath) => {
    const { context, written } = makeLoggingContext(DELEGATED);
    await assertRejects(
      () => placeCustodianHold({ ...HOLD_ARGS, mailboxes: [" ", ""] }, context),
      Error,
      "at least one non-blank mailbox",
    );
    assertEquals(written.length, 0);
    // No PowerShell session was opened.
    await assertRejects(() => Deno.stat(scriptPath));
  });
});

Deno.test("placeCustodianHold: a fresh hold makes no Graph call and de-duplicates mailboxes", async () => {
  await withCountingGraph((calls) =>
    withFakeShell(
      payload([{ Action: "created", LocationsVerified: true, Name: "acme-hold" }]),
      async (scriptPath) => {
        const { context, infos } = makeLoggingContext(DELEGATED);
        await placeCustodianHold({
          ...HOLD_ARGS,
          mailboxes: ["alice@example.com", " Alice@Example.com", "bob@example.com"],
        }, context);
        assertEquals(calls, []);
        const p = JSON.parse(
          await Deno.readTextFile(`${scriptPath}.params.1.json`),
        );
        // Case-insensitive de-duplication: first spelling wins.
        assertEquals(p.mailboxes, ["alice@example.com", "bob@example.com"]);
        assertEquals(p.wantSets, [["alice@example.com"], ["bob@example.com"]]);
        assertEquals(p.aliasesResolved, false);
        assertEquals(p.aliasPass, false);
        assertEquals(infos[0].props.count, 2);
        assert(!infos.some((i) => i.msg.startsWith("WARNING:")));
      },
    )
  );
});

Deno.test("placeCustodianHold: an existing hold needing aliases resolves them once and re-runs", async () => {
  await withResolvingGraph(() =>
    withFakeShell(
      payload([{ NeedAliases: true }]),
      async (scriptPath) => {
        const { context, written, infos } = makeLoggingContext(DELEGATED);
        await placeCustodianHold(HOLD_ARGS, context);
        const p1 = JSON.parse(
          await Deno.readTextFile(`${scriptPath}.params.1.json`),
        );
        const p2 = JSON.parse(
          await Deno.readTextFile(`${scriptPath}.params.2.json`),
        );
        assertEquals(p1.aliasPass, false);
        assertEquals(p2.aliasPass, true);
        assertEquals(p2.aliasesResolved, true);
        assertEquals(p2.wantSets[0], [
          "alice@example.com",
          "alice.upn@example.com",
          "alice@contoso.com",
        ]);
        assert(infos.some((i) => i.msg.includes("resolving mailbox aliases")));
        assert(!infos.some((i) => i.msg.startsWith("WARNING:")));
        const rec = written[0].data as Record<string, unknown>;
        assertEquals(rec.action, "reused");
        assertEquals(rec.locationsVerified, true);
        const script = await Deno.readTextFile(scriptPath);
        assertStringIncludes(
          script,
          "Compare-HoldLocations $P.wantSets $compared $resolved",
        );
        assertStringIncludes(script, "$needAliases = $true");
      },
      {
        outputs: [
          payload([{
            Action: "reused",
            LocationsVerified: true,
            Name: "acme-hold",
            ExchangeLocation: HOLD_ARGS.mailboxes,
          }]),
        ],
      },
    )
  );
});

Deno.test("placeCustodianHold: unresolvable aliases are reported with their reason in both WARNINGs", async () => {
  await withFakeShell(
    payload([{ NeedAliases: true }]),
    async (scriptPath) => {
      const { context, written, infos } = makeLoggingContext(DELEGATED);
      await placeCustodianHold(HOLD_ARGS, context);
      const p2 = JSON.parse(
        await Deno.readTextFile(`${scriptPath}.params.2.json`),
      );
      assertEquals(p2.aliasesResolved, false);
      assertEquals(p2.wantSets, [["alice@example.com"], ["bob@example.com"]]);
      const resolveWarn = infos.find((i) =>
        i.msg.startsWith("WARNING: could not resolve {count} mailbox(es)")
      );
      assert(resolveWarn);
      assertStringIncludes(String(resolveWarn.props.failures), "HTTP 403");
      const reuseWarn = infos.find((i) =>
        i.msg.startsWith("WARNING: reused hold {hold}")
      );
      assert(reuseWarn);
      assertStringIncludes(
        String(reuseWarn.props.reason),
        "could not all be resolved to their aliases through Graph",
      );
      assertStringIncludes(String(reuseWarn.props.reason), "HTTP 403");
      assertEquals(
        (written[0].data as Record<string, unknown>).locationsVerified,
        false,
      );
    },
    {
      outputs: [
        payload([{
          Action: "reused",
          LocationsVerified: false,
          UnverifiedReason: "aliases-unresolved",
          Name: "acme-hold",
        }]),
      ],
    },
  );
});

Deno.test("placeCustodianHold: a verified reuse logs no warning and records locationsVerified", async () => {
  await withResolvingGraph(() => withFakeShell(
    payload([{
      Action: "reused",
      LocationsVerified: true,
      Name: "acme-hold",
      ExchangeLocation: HOLD_ARGS.mailboxes,
    }]),
    async () => {
      const { context, written, infos } = makeLoggingContext(DELEGATED);
      await placeCustodianHold(HOLD_ARGS, context);
      assertEquals(
        (written[0].data as Record<string, unknown>).locationsVerified,
        true,
      );
      assert(!infos.some((i) => i.msg.startsWith("WARNING:")));
    },
  ));
});

Deno.test("placeCustodianHold: a policy pending deletion fails with a clear message", async () => {
  await withFakeShell(
    `${CONNECTED}\n`,
    async () => {
      const { context, written } = makeLoggingContext(DELEGATED);
      const err = await assertRejects(
        () => placeCustodianHold(HOLD_ARGS, context),
        PurviewPwshError,
      );
      assertStringIncludes(String(err), "pending deletion");
      assertEquals(written.length, 0);
    },
    {
      stderr:
        "Hold policy 'acme-hold' in case 'Acme Matter 1' is pending deletion (an earlier run may have rolled it back).\n",
      exitCode: 1,
    },
  );
});

/**
 * Executes Compare-HoldLocations in a real PowerShell. Opt-in only
 * (PURVIEW_PWSH_TESTS=1 with a working pwsh on PATH), because the suite
 * otherwise never runs a real CLI.
 */
Deno.test({
  name: "Compare-HoldLocations (real pwsh, opt-in): normalised match, unverifiable cases, resolved aliases and provable mismatches",
  ignore: Deno.env.get("PURVIEW_PWSH_TESTS") !== "1",
  fn: async () => {
    const script = `${HOLD_LOCATION_PS}
  # One alias set per requested mailbox, as $P.wantSets arrives from JSON.
  $alice = ,@('alice@example.com')
  $aliceBob = @(@('Alice@Example.com'), @('bob@example.com'))
  $carol = ,@('carol@example.com')
  $upnOnly = ,@('alice.upn@example.com')
  $upnResolved = ,@('alice.upn@example.com', 'alice@example.com')
  $aliceTwice = @(@('alice@example.com'), @('Alice@Example.com'))
  $upnAndSmtp = @(@('alice.upn@example.com', 'alice@example.com'), @('alice@example.com'))
  $none = @()
  $cases = @(
    # 1 normalised match (smtp: prefix, case, whitespace): same
    (Compare-HoldLocations $aliceBob @('SMTP:alice@example.com', 'BOB@example.com ') $false),
    # 2 no locations yet: unverified
    (Compare-HoldLocations $alice @() $true),
    # 3 display-name string location: unverified
    (Compare-HoldLocations $alice @('Alice Example') $true),
    # 4 object carrying the SMTP address: same
    (Compare-HoldLocations $alice @([PSCustomObject]@{ Name = 'Alice Example'; PrimarySmtpAddress = 'alice@example.com' }) $true),
    # 5 resolved, all addresses, different mailbox: different
    (Compare-HoldLocations $alice @('carol@example.com') $true),
    # 6 object with no SMTP address vs another mailbox: unverified
    (Compare-HoldLocations $carol @([PSCustomObject]@{ Name = 'Alice Example' }) $true),
    # 7 UPN differs from the primary SMTP and aliases unresolved: unverified
    (Compare-HoldLocations $upnOnly @('alice@example.com') $false),
    # 8 the same UPN resolved to its SMTP aliases: same
    (Compare-HoldLocations $upnResolved @('alice@example.com') $true),
    # 9 location count differs: different
    (Compare-HoldLocations $alice @('alice@example.com', 'bob@example.com') $false),
    # 10 one custodian requested twice in different case vs one location: same
    (Compare-HoldLocations $aliceTwice @('alice@example.com') $false),
    # 11 one custodian by resolved UPN and by SMTP vs one location: same
    (Compare-HoldLocations $upnAndSmtp @('alice@example.com') $true),
    # 12 nothing requested: unverified
    (Compare-HoldLocations $none @('alice@example.com') $true),
    # 13 one custodian by UPN and by SMTP, Graph unavailable, 1-location hold: unverified
    (Compare-HoldLocations @(@('alice.upn@example.com'), @('alice@example.com')) @('alice@example.com') $false)
  )
  $cases -join ','`;
    // swamp-quality-ignore deno-command: opt-in test that executes the PowerShell this extension ships
    const out = await new Deno.Command("pwsh", {
      args: ["-NoProfile", "-NonInteractive", "-Command", script],
      stdout: "piped",
      stderr: "piped",
    }).output();
    assertEquals(out.code, 0, new TextDecoder().decode(out.stderr));
    assertEquals(
      new TextDecoder().decode(out.stdout).trim(),
      "same,unverified,unverified,same,different,unverified,unverified,same,different,same,same,unverified,unverified",
    );
  },
});
