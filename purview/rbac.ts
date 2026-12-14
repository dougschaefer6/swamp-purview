import { z } from "npm:zod@4.3.6";
import {
  authMode,
  EDISCOVERY_ROLES,
  EGRESS_ROLES,
  emitJson,
  explainEdiscoveryFailure,
  graphToken,
  HOLD_LOCATION_PS,
  matchGroupMember,
  matchUserMember,
  normName,
  pruneStale,
  PurviewGlobalArgsSchema,
  PurviewMethodContext,
  pwshAvailableCheck,
  pwshJson,
  resolvePrincipal,
  type RoleGroupMember,
  sanitizeInstanceName,
  type TransitiveGroups,
  transitiveGroups,
  warnIfAppOnlyEdiscovery,
} from "./_pwsh.ts";

const AuthSupportSchema = z.enum(["supported", "best-effort"]);

const RoleGroupSchema = z
  .object({
    name: z.string(),
    roles: z.array(z.string()),
    // null when Get-RoleGroupMember could not be read for this group, so a
    // failed read is never recorded as an empty group. membersError says why.
    members: z.array(z.string()).nullable(),
    membersError: z.string().nullish(),
    // Members that are themselves groups (e.g. a mail-enabled security
    // group). Their users hold this group's roles without appearing in
    // members, so auditPrincipals expands them through Graph.
    groupMembers: z.array(z.string()).nullish(),
    grantsEdiscovery: z.boolean(),
    grantsEgress: z.boolean(),
  });

const PrincipalAccessSchema = z
  .object({
    principal: z.string(),
    displayName: z.string().nullish(),
    userPrincipalName: z.string().nullish(),
    roleGroups: z.array(z.string()),
    effectiveRoles: z.array(z.string()),
    ediscoveryRoles: z.array(z.string()),
    // canSearch / canExport are null when the answer depends on a role group
    // whose membership could not be read (see membershipErrors), so a failed
    // Get-RoleGroupMember is never recorded as "cannot export".
    canSearch: z.boolean().nullable(),
    canExport: z.boolean().nullable(),
    membershipErrors: z
      .array(z.object({ roleGroup: z.string(), error: z.string() }))
      .optional(),
    // null when Get-eDiscoveryCaseAdmin could not be read, so a failed lookup
    // is never recorded as "not a case admin".
    isCaseAdmin: z.boolean().nullable(),
    caseAdminAuthSupport: AuthSupportSchema.optional(),
    // How each role-group membership was established: objectId, upn, or
    // name (display name / alias, the weakest — a rename breaks it).
    matchBasis: z.record(z.string(), z.enum(["objectId", "upn", "name"]))
      .optional(),
    // Role groups the principal was NOT found in where that conclusion rests
    // on display names alone, because the members carried no object id or
    // address. A renamed account could be a member and not match.
    nameOnlyNegatives: z.array(z.string()).optional(),
  });

const SearchResultSchema = z
  .object({
    caseName: z.string(),
    searchName: z.string(),
    action: z.enum(["created", "reused", "updated"]),
    status: z.string(),
    items: z.number().nullable(),
    size: z.number().nullable(),
    contentMatchQuery: z.string().nullable(),
    exchangeLocation: z.array(z.string()),
    completedAt: z.string(),
  });

const CaseAdminSchema = z.object({
  name: z.string(),
  authSupport: AuthSupportSchema.optional(),
});

const ComplianceCaseSchema = z.object({
  name: z.string(),
  status: z.string().nullable(),
  identity: z.string().nullable(),
  authSupport: AuthSupportSchema,
  capturedAt: z.string(),
});

const MembershipChangeSchema = z.object({
  roleGroup: z.string(),
  member: z.string(),
  operation: z.enum(["add", "remove"]),
  // added / removed: this run changed membership. alreadyMember / notMember:
  // the group was already in the requested state, so nothing changed.
  outcome: z.enum(["added", "removed", "alreadyMember", "notMember"]),
  changed: z.boolean(),
  // Member count read back after the change; null when the read-back failed.
  memberCount: z.number().nullable(),
  authMode: z.string(),
  changedAt: z.string(),
});

const CustodianHoldSchema = z.object({
  caseName: z.string(),
  holdName: z.string(),
  ruleName: z.string(),
  // created: policy and rule made by this run. reused: an identical policy and
  // rule already existed. ruleAdded: the policy existed without its rule (an
  // earlier run failed between the two steps) and this run added the rule.
  action: z.enum(["created", "reused", "ruleAdded"]).optional(),
  // false when an existing hold was reused without verifying its mailboxes:
  // Purview reported no locations yet, or reported some by name rather than
  // address, or the requested mailboxes could not be resolved to their
  // aliases through Graph (az signed out, not found, 403, ambiguous name).
  // The run's WARNING line names which.
  locationsVerified: z.boolean().optional(),
  // null for a full-mailbox hold, the defensible default.
  contentQuery: z.string().nullable(),
  enabled: z.boolean().nullable(),
  exchangeLocation: z.array(z.string()),
  distributionStatus: z.string().nullable(),
  authSupport: AuthSupportSchema,
  placedAt: z.string(),
});

/**
 * Case-insensitive de-duplication of requested mailboxes (trimmed; the first
 * spelling wins), so `alice@example.com` and `Alice@Example.com` count as one
 * custodian both when the policy is created and when an existing hold's
 * location count is compared.
 */
function dedupeMailboxes(mailboxes: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of mailboxes) {
    const mb = raw.trim();
    const key = mb.toLowerCase();
    if (!mb || seen.has(key)) continue;
    seen.add(key);
    out.push(mb);
  }
  return out;
}

/** Shorten an error to a one-line reason for a log message. */
function reasonOf(err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err);
  return msg.replace(/\s+/g, " ").trim().slice(0, 160);
}

/**
 * Plain-language reason an existing hold's mailboxes could not be verified,
 * from the script's UnverifiedReason code and any alias-resolution failures.
 */
function unverifiedReasonText(
  code: string | null | undefined,
  failures: Array<{ mailbox: string; reason: string }>,
  detailRead: boolean,
): string {
  switch (code) {
    case "no-locations":
      return detailRead
        ? "Purview reported no locations for the hold yet, even with -DistributionDetail"
        : "Purview reported no locations for the hold yet (the -DistributionDetail re-read found no policy to read)";
    case "not-addresses":
      return "Purview reported some of the hold's locations by name rather than by address";
    case "aliases-unresolved":
      return `the requested mailboxes could not all be resolved to their aliases through Graph (${
        failures.map((f) => `${f.mailbox}: ${f.reason}`).join("; ") ||
        "no reason recorded"
      })`;
    case "no-request":
      return "no mailboxes were requested";
    default:
      return "the comparison was inconclusive";
  }
}

/**
 * Alias sets for the requested hold mailboxes: each address plus, through the
 * Graph resolver, its UPN, `mail` and every proxy SMTP address, so a hold whose
 * locations Purview reports by primary SMTP still matches a caller who passed
 * the UPN. One Graph token is acquired for the whole run. A mailbox that cannot
 * be resolved keeps only its own address and clears `resolved`, which makes a
 * location mismatch "unverified" rather than "different"; `failures` records
 * why (az signed out, not found, HTTP 403, ambiguous name).
 */
async function mailboxAliasSets(mailboxes: string[]): Promise<{
  wantSets: string[][];
  resolved: boolean;
  failures: Array<{ mailbox: string; reason: string }>;
}> {
  const bare = mailboxes.map((mb) => [mb.trim().toLowerCase()]);
  let token: string;
  try {
    token = await graphToken();
  } catch (err) {
    return {
      wantSets: bare,
      resolved: false,
      failures: mailboxes.map((mailbox) => ({
        mailbox,
        reason: `no Graph token from the az session: ${reasonOf(err)}`,
      })),
    };
  }
  const wantSets: string[][] = [];
  const failures: Array<{ mailbox: string; reason: string }> = [];
  for (const mb of mailboxes) {
    try {
      const p = await resolvePrincipal(mb, token);
      wantSets.push(
        [
          ...new Set(
            [mb, p.userPrincipalName, p.mail ?? "", ...(p.smtpAddresses ?? [])]
              .map((a) => a.trim().toLowerCase())
              .filter(Boolean),
          ),
        ],
      );
    } catch (err) {
      failures.push({ mailbox: mb, reason: reasonOf(err) });
      wantSets.push([mb.trim().toLowerCase()]);
    }
  }
  return { wantSets, resolved: failures.length === 0, failures };
}

/**
 * PowerShell that adds or removes one role-group member idempotently. It first
 * checks current membership by every identifier Get-RoleGroupMember may carry;
 * a session that returns names only falls through to the cmdlet, whose
 * "already a member" / "isn't a member" error is then treated as the no-op it
 * is. Any other error is rethrown.
 */
function membershipScript(op: "add" | "remove"): string {
  const cmdlet = op === "add"
    ? "Add-RoleGroupMember"
    : "Remove-RoleGroupMember";
  const noop = op === "add"
    ? "already a member"
    : "(isn't|is not|not) a member";
  return `$id = ([string]$P.member).Trim().ToLowerInvariant()
  function Test-IsMember($list) {
    foreach ($m in $list) {
      foreach ($v in @($m.WindowsLiveID, $m.PrimarySmtpAddress, $m.ExternalDirectoryObjectId, $m.Alias)) {
        if ($v -and ([string]$v).Trim().ToLowerInvariant() -eq $id) { return $true }
      }
    }
    return $false
  }
  $before = @(Get-RoleGroupMember -Identity $P.roleGroup -ResultSize Unlimited -ErrorAction Stop)
  $isMember = Test-IsMember $before
  $changed = $false
  # add skips the cmdlet when an identifier already matches. remove always
  # attempts it: a names-only session cannot prove absence, and the cmdlet's
  # own "not a member" error is the authoritative no-op signal.
  if (${op === "add" ? "-not $isMember" : "$true"}) {
    try {
      ${cmdlet} -Identity $P.roleGroup -Member $P.member -Confirm:$false -ErrorAction Stop | Out-Null
      $changed = $true
    } catch {
      if ([string]$_.Exception.Message -notmatch "${noop}") { throw }
    }
  }
  $count = $null
  try {
    $count = @(Get-RoleGroupMember -Identity $P.roleGroup -ResultSize Unlimited -ErrorAction Stop).Count
  } catch { $count = $null }
  [PSCustomObject]@{ Changed = $changed; MemberCount = $count }`;
}

/**
 * Run an idempotent role-group membership change and write its
 * membershipChange record, named by role group and member so the latest add or
 * remove for that pair replaces the previous one.
 */
async function changeMembership(
  op: "add" | "remove",
  args: { roleGroup: string; member: string },
  context: PurviewMethodContext,
) {
  context.logger.info(
    "{op} {member} {dir} role group {group} ({mode} session)",
    {
      op: op === "add" ? "Adding" : "Removing",
      member: args.member,
      dir: op === "add" ? "to" : "from",
      group: args.roleGroup,
      mode: authMode(context.globalArgs),
    },
  );
  const raw = await pwshJson(
    context.globalArgs,
    emitJson(membershipScript(op)),
    { roleGroup: args.roleGroup, member: args.member },
  );
  const r = (Array.isArray(raw) ? raw[0] : raw) as {
    Changed?: boolean;
    MemberCount?: number | null;
  } | null;
  const changed = r?.Changed === true;
  const outcome = op === "add"
    ? (changed ? "added" : "alreadyMember")
    : (changed ? "removed" : "notMember");
  context.logger.info(
    changed
      ? "{outcome} {member} {dir} {group}"
      : "No change: {member} was {outcome} of {group}",
    {
      outcome: changed
        ? (op === "add" ? "Added" : "Removed")
        : (op === "add" ? "already a member" : "not a member"),
      member: args.member,
      dir: op === "add" ? "to" : "from",
      group: args.roleGroup,
    },
  );
  return await context.writeResource(
    "membershipChange",
    sanitizeInstanceName(`${args.roleGroup}-${args.member}`),
    {
      roleGroup: args.roleGroup,
      member: args.member,
      operation: op,
      outcome,
      changed,
      memberCount: typeof r?.MemberCount === "number" ? r.MemberCount : null,
      authMode: authMode(context.globalArgs),
      changedAt: new Date().toISOString(),
    },
  );
}

/**
 * `@dougschaefer/purview-rbac` — Microsoft Purview compliance-portal RBAC:
 * role groups, their constituent management roles, their membership, and the
 * eDiscovery Administrator list.
 *
 * This exists because the eDiscovery permission that matters is invisible from
 * Entra. Global Administrator maps to the OrganizationManagement role group,
 * which carries Case Management, Compliance Search, Hold and Search And Purge
 * but NOT Export, Preview, Review, RMS Decrypt or Custodian; Compliance
 * Administrator is missing the same four. Only the eDiscoveryManager role group
 * holds them. So a tenant admin can open a case and run a search yet be unable
 * to preview or export a single item, and an Entra-only audit will report them
 * as fully capable. auditPrincipals is the method that resolves that
 * distinction, separating canSearch from canExport.
 *
 * Authentication does not use the az session — see _pwsh.ts for why. Supply
 * appId + certificateThumbprint for unattended runs. That is supported for the
 * role-group methods (syncRoleGroups, add/removeRoleGroupMember) but only
 * best-effort for anything that calls an eDiscovery cmdlet (listCaseAdmins, the
 * case-admin half of auditPrincipals, listCases, placeCustodianHold,
 * runComplianceSearch); those log a notice, tag their output, and explain
 * failures that happen after a successful connect.
 */
export const model = {
  type: "@dougschaefer/purview-rbac",
  version: "2026.12.14.1",
  globalArguments: PurviewGlobalArgsSchema,
  upgrades: [
    {
      toVersion: "2026.10.07.1",
      description:
        "Flag app-only auth as best-effort for eDiscovery cmdlets (authSupport on caseAdmin, nullable isCaseAdmin on a failed lookup); globalArguments unchanged",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.10.08.1",
      description:
        "Role-group membership read with -ResultSize Unlimited; access granted through nested groups expanded via Graph (unknown, not false, when that fails); globalArguments unchanged",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.12.14.1",
      description:
        "auditPrincipals matches role-group members by object id, then UPN/SMTP address, then name, and reports matchBasis and nameOnlyNegatives; runComplianceSearch refuses to reuse a mismatched search and writes searchResult; " +
        "listCases and placeCustodianHold write complianceCase and custodianHold; full sweeps prune records that no longer exist; schemas are closed; " +
        "add/removeRoleGroupMember are idempotent and write membershipChange; placeCustodianHold reuses an identical hold and removes a policy it created when the rule step fails (custodianHold gains action and locationsVerified; a same-named hold is refused only on a provable mailbox mismatch, otherwise reused with a WARNING naming the reason; requested mailboxes are de-duplicated and Graph aliases are resolved only for an existing hold; a hold pending deletion is refused); " +
        "resolvePrincipal falls back to a display-name search only on 404 and refuses an ambiguous name; globalArguments unchanged",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
  ],
  resources: {
    roleGroup: {
      description: "Purview role group with its roles and membership",
      schema: RoleGroupSchema,
      lifetime: "infinite",
      garbageCollection: 10,
    },
    principalAccess: {
      description: "Effective Purview eDiscovery capability for one principal",
      schema: PrincipalAccessSchema,
      lifetime: "infinite",
      garbageCollection: 10,
    },
    caseAdmin: {
      description: "eDiscovery Administrator (sees every case in the tenant)",
      schema: CaseAdminSchema,
      lifetime: "infinite",
      garbageCollection: 10,
    },
    searchResult: {
      description:
        "A completed compliance search: its query, locations, status and hit counts",
      schema: SearchResultSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
    complianceCase: {
      description:
        "An eDiscovery (compliance) case with its status, from Get-ComplianceCase; cases no longer returned are removed on the next listCases",
      schema: ComplianceCaseSchema,
      lifetime: "infinite",
      garbageCollection: 10,
    },
    membershipChange: {
      description:
        "The outcome of the latest addRoleGroupMember or removeRoleGroupMember for one role group and member: whether membership changed or was already in the requested state.",
      schema: MembershipChangeSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
    custodianHold: {
      description:
        "A custodian preservation hold placed by placeCustodianHold, as Get-CaseHoldPolicy reports it right after creation",
      schema: CustodianHoldSchema,
      lifetime: "infinite",
      garbageCollection: 10,
    },
  },
  methods: {
    syncRoleGroups: {
      description:
        "Sweep every Purview role group with its management roles and membership in one session, flagging which grant eDiscovery capability and which grant evidence egress (Export / RMS Decrypt / Preview). Fan-out by design: one PowerShell connection produces the whole RBAC picture rather than one call per group. Records for role groups that no longer exist are removed after a non-empty sweep.",
      arguments: z.object({}),
      execute: async (_args: unknown, context: PurviewMethodContext) => {
        context.logger.info(
          "Sweeping every Purview role group with roles and membership ({mode} session)",
          { mode: authMode(context.globalArgs) },
        );
        const raw = (await pwshJson(
          context.globalArgs,
          emitJson(
            `Get-RoleGroup -ErrorAction Stop | ForEach-Object {
    $rg = $_
    $m = @()
    $mErr = $null
    # A failed membership read is reported, not swallowed: an empty list would
    # otherwise read as "this group has no members".
    # -ResultSize Unlimited: the default stops at 1000 members, silently.
    $g = @()
    try {
      $raw = @(Get-RoleGroupMember -Identity $rg.Name -ResultSize Unlimited -ErrorAction Stop)
      $m = @($raw | Select-Object -ExpandProperty Name)
      $g = @($raw | Where-Object { [string]$_.RecipientType -like '*Group*' } | Select-Object -ExpandProperty Name)
    } catch { $mErr = [string]$_ }
    [PSCustomObject]@{
      name         = $rg.Name
      roles        = @($rg.Roles | ForEach-Object { ($_ -split '/')[-1] })
      members      = @($m)
      groupMembers = @($g)
      membersError = $mErr
    }
  }`,
          ),
        )) as Array<{
          name: string;
          roles?: string[];
          members?: string[];
          groupMembers?: string[];
          membersError?: string | null;
        }>;

        const handles = [];
        const unreadable: string[] = [];
        const written: string[] = [];
        for (const rg of raw ?? []) {
          const roles = rg.roles ?? [];
          const membersError = rg.membersError || null;
          if (membersError) unreadable.push(rg.name);
          const record = {
            name: rg.name,
            roles,
            members: membersError ? null : rg.members ?? [],
            membersError,
            groupMembers: membersError ? null : rg.groupMembers ?? [],
            grantsEdiscovery: roles.some((r) =>
              (EDISCOVERY_ROLES as readonly string[]).includes(r)
            ),
            grantsEgress: roles.some((r) =>
              (EGRESS_ROLES as readonly string[]).includes(r)
            ),
          };
          const instance = sanitizeInstanceName(rg.name);
          written.push(instance);
          handles.push(
            await context.writeResource("roleGroup", instance, record),
          );
        }
        // Built-in role groups always exist, so an empty sweep is a failed
        // read, never "every group was deleted": prune only after a non-empty
        // sweep. Otherwise a deleted role group's record would keep reporting
        // the members and egress roles it once had.
        if (written.length > 0) {
          await pruneStale(context, "roleGroup", written);
        }

        context.logger.info(
          "Synced {count} Purview role groups, {egress} of which grant evidence egress",
          {
            count: handles.length,
            egress:
              (raw ?? []).filter((rg) =>
                (rg.roles ?? []).some((r) =>
                  (EGRESS_ROLES as readonly string[]).includes(r)
                )
              ).length,
          },
        );
        if (unreadable.length > 0) {
          context.logger.info(
            "Membership of {count} role group(s) could not be read and is recorded as null with membersError: {groups}",
            { count: unreadable.length, groups: unreadable.join(", ") },
          );
        }
        return { dataHandles: handles };
      },
    },

    listCaseAdmins: {
      description:
        "List the eDiscovery Administrators — the tier that can open every case in the tenant, including cases they were never assigned to. Records for admins no longer listed are removed.",
      arguments: z.object({}),
      execute: async (_args: unknown, context: PurviewMethodContext) => {
        context.logger.info(
          "Listing eDiscovery Administrators ({mode} session)",
          { mode: authMode(context.globalArgs) },
        );
        const authSupport = warnIfAppOnlyEdiscovery(
          context.globalArgs,
          context.logger,
          "Get-eDiscoveryCaseAdmin",
        );
        let raw: Array<{ Name?: string }>;
        try {
          raw = (await pwshJson(
            context.globalArgs,
            emitJson(
              `Get-eDiscoveryCaseAdmin -ErrorAction Stop | Select-Object Name`,
            ),
          )) as Array<{ Name?: string }>;
        } catch (err) {
          throw explainEdiscoveryFailure(
            context.globalArgs,
            "Get-eDiscoveryCaseAdmin",
            err,
          );
        }

        const handles = [];
        const written: string[] = [];
        for (const a of raw ?? []) {
          if (!a.Name) continue;
          const instance = sanitizeInstanceName(a.Name);
          written.push(instance);
          handles.push(
            await context.writeResource("caseAdmin", instance, {
              name: a.Name,
              authSupport,
            }),
          );
        }
        // The read is complete (a failed or partial one throws above), so an
        // admin no longer listed has been removed; leaving the record would
        // keep reporting them as able to open every case.
        await pruneStale(context, "caseAdmin", written);
        context.logger.info(
          "Found {count} eDiscovery Administrators (auth support: {support})",
          { count: handles.length, support: authSupport },
        );
        return { dataHandles: handles };
      },
    },

    auditPrincipals: {
      description:
        "Resolve what each supplied principal can actually do in eDiscovery: which role groups contain them, the union of management roles that yields, and crucially whether that adds up to search-only or search-plus-export. Distinguishes canSearch (Compliance Search / Case Management) from canExport (Export / RMS Decrypt / Preview), because Global Administrator grants the former and not the latter.",
      arguments: z.object({
        principals: z
          .array(z.string())
          .min(1)
          .describe(
            "UPNs, object ids or display names to evaluate. Each is resolved through Graph, then matched to role-group members by object id, then UPN/SMTP, then display name or alias.",
          ),
        strictIdentity: z
          .boolean()
          .default(false)
          .describe(
            "When true, a role group whose members carry no object id or address and do not match by name makes the capability it grants unknown (null) instead of false, because a renamed account would not match by name. Off by default because a Security & Compliance session has been seen to return names only, which would make every negative unknown.",
          ),
        pruneOthers: z
          .boolean()
          .default(false)
          .describe(
            "When true, treat principals as the complete audit population and delete principalAccess records for anyone not in it (e.g. a departed user), so a stale record cannot keep reporting their access. Leave false when auditing a subset.",
          ),
      }),
      execute: async (
        args: {
          principals: string[];
          strictIdentity?: boolean;
          pruneOthers?: boolean;
        },
        context: PurviewMethodContext,
      ) => {
        context.logger.info(
          "Auditing eDiscovery access for {count} principal(s): {principals} (strictIdentity={strict}; {mode} session)",
          {
            count: args.principals.length,
            principals: args.principals.join(", "),
            strict: args.strictIdentity ?? false,
            mode: authMode(context.globalArgs),
          },
        );
        const caseAdminAuthSupport = warnIfAppOnlyEdiscovery(
          context.globalArgs,
          context.logger,
          "Get-eDiscoveryCaseAdmin",
        );
        const raw = (await pwshJson(
          context.globalArgs,
          emitJson(
            `$groups = Get-RoleGroup -ErrorAction Stop | ForEach-Object {
    $rg = $_
    $d = @()
    $mErr = $null
    # Reported, not swallowed: a failed read must not look like "not a member".
    # -ResultSize Unlimited: the default stops at 1000 members, silently.
    try {
      $raw = @(Get-RoleGroupMember -Identity $rg.Name -ResultSize Unlimited -ErrorAction Stop)
      # Identifier fields are read defensively: a Security & Compliance session
      # may return them empty, and a missing property reads as an empty string.
      $d = @($raw | ForEach-Object {
        [PSCustomObject]@{
          name     = [string]$_.Name
          objectId = [string]$_.ExternalDirectoryObjectId
          upn      = [string]$_.WindowsLiveID
          smtp     = [string]$_.PrimarySmtpAddress
          isGroup  = ([string]$_.RecipientType -like '*Group*')
        }
      })
    } catch { $mErr = [string]$_ }
    [PSCustomObject]@{
      name          = $rg.Name
      roles         = @($rg.Roles | ForEach-Object { ($_ -split '/')[-1] })
      memberDetails = @($d)
      membersError  = $mErr
    }
  }
  # Get-eDiscoveryCaseAdmin is an eDiscovery cmdlet, unsupported app-only, so
  # its failure is reported rather than swallowed: an empty list would
  # otherwise read as "nobody is a case admin".
  $admins = @()
  $adminError = $null
  try { $admins = Get-eDiscoveryCaseAdmin -ErrorAction Stop | Select-Object -ExpandProperty Name } catch { $adminError = [string]$_ }
  [PSCustomObject]@{ groups = $groups; caseAdmins = @($admins); caseAdminError = $adminError }`,
          ),
        )) as Array<{
          groups?: Array<{
            name: string;
            roles?: string[];
            memberDetails?: RoleGroupMember[];
            // Legacy shape (names only), still accepted.
            members?: string[];
            groupMembers?: string[];
            membersError?: string | null;
          }>;
          caseAdmins?: string[];
          caseAdminError?: string | null;
        }>;

        // -AsArray wraps the single object; unwrap it.
        const payload = Array.isArray(raw) ? raw[0] : raw;
        const allGroups = payload?.groups ?? [];
        const groups = allGroups.filter((g) => !g.membersError);
        const unreadableGroups = allGroups.filter((g) => g.membersError);
        if (unreadableGroups.length > 0) {
          context.logger.info(
            "Membership of {count} role group(s) could not be read; canSearch/canExport are recorded as null where they depend on one: {groups}",
            {
              count: unreadableGroups.length,
              groups: unreadableGroups.map((g) => g.name).join(", "),
            },
          );
        }
        const caseAdmins = (payload?.caseAdmins ?? []).map((a) =>
          a.toLowerCase()
        );
        const caseAdminError = payload?.caseAdminError || null;
        if (caseAdminError) {
          context.logger.info(
            "Case-admin lookup failed; isCaseAdmin recorded as null rather than false. {error}",
            {
              error: explainEdiscoveryFailure(
                context.globalArgs,
                "Get-eDiscoveryCaseAdmin",
                caseAdminError,
              ).message,
            },
          );
        }

        const handles = [];
        const written: string[] = [];
        for (const principal of args.principals) {
          // Translate to the display name Purview actually reports. Matching
          // the caller's UPN against role-group membership directly would
          // never hit, because the compliance session populates only Name.
          const resolved = await resolvePrincipal(principal);
          const needle = normName(resolved.displayName);

          // Normalize both payload shapes into structured members.
          const detailsOf = (g: (typeof groups)[number]): RoleGroupMember[] =>
            g.memberDetails ?? [
              ...(g.members ?? [])
                .filter((n) => !(g.groupMembers ?? []).includes(n))
                .map((name) => ({ name, isGroup: false })),
              ...(g.groupMembers ?? []).map((name) => ({
                name,
                isGroup: true,
              })),
            ];

          const matchBasis: Record<string, "objectId" | "upn" | "name"> = {};
          const direct: typeof groups = [];
          const nameOnlyUserMiss = new Set<string>();
          for (const g of groups) {
            let hit: "objectId" | "upn" | "name" | null = null;
            let idless = false;
            for (const m of detailsOf(g).filter((m) => !m.isGroup)) {
              const r = matchUserMember(resolved, m);
              if (r.basis) {
                hit = r.basis;
                break;
              }
              if (!r.identified) idless = true;
            }
            if (hit) {
              direct.push(g);
              matchBasis[g.name] = hit;
            } else if (idless) {
              nameOnlyUserMiss.add(g.name);
            }
          }

          // Role groups that grant through a nested group the principal is
          // not already a direct member of. Expand them via Graph; if that
          // lookup fails, those groups become unknown for this principal
          // rather than "not a member".
          const viaGroups = groups.filter((g) =>
            !direct.includes(g) && detailsOf(g).some((m) => m.isGroup)
          );
          const nested: typeof groups = [];
          const nestedUnknown: typeof groups = [];
          const nameOnlyGroupMiss = new Set<string>();
          let nestedError: string | null = null;
          if (viaGroups.length > 0) {
            let mine: TransitiveGroups | null = null;
            try {
              mine = await transitiveGroups(resolved.id);
            } catch (err) {
              nestedError = err instanceof Error ? err.message : String(err);
              nestedUnknown.push(...viaGroups);
              context.logger.info(
                "Nested-group lookup failed for {principal}; role groups granted through a group are recorded as unknown: {error}",
                { principal, error: nestedError },
              );
            }
            if (mine) {
              for (const g of viaGroups) {
                let hit: "objectId" | "upn" | "name" | null = null;
                let idless = false;
                for (const m of detailsOf(g).filter((m) => m.isGroup)) {
                  const r = matchGroupMember(mine, m);
                  if (r.basis) {
                    hit = r.basis;
                    break;
                  }
                  if (!r.identified) idless = true;
                }
                if (hit) {
                  nested.push(g);
                  matchBasis[g.name] = hit;
                } else if (idless) {
                  nameOnlyGroupMiss.add(g.name);
                }
              }
            }
          }
          const memberOf = [...direct, ...nested];
          const nameOnlyNegatives = groups
            .filter((g) =>
              !memberOf.includes(g) && !nestedUnknown.includes(g) &&
              (nameOnlyUserMiss.has(g.name) || nameOnlyGroupMiss.has(g.name))
            );
          const unknownGroups = [
            ...unreadableGroups,
            ...nestedUnknown,
            ...(args.strictIdentity ? nameOnlyNegatives : []),
          ];

          const effectiveRoles = [
            ...new Set(memberOf.flatMap((g) => g.roles ?? [])),
          ].sort();
          const ediscoveryRoles = effectiveRoles.filter((r) =>
            (EDISCOVERY_ROLES as readonly string[]).includes(r)
          );
          const isEgress = (r: string) =>
            (EGRESS_ROLES as readonly string[]).includes(r);
          const isSearch = (r: string) =>
            r === "Compliance Search" || r === "Case Management";
          // A capability is known true from any readable group that grants it.
          // Otherwise it is unknown (null) if an unreadable group grants it,
          // because the principal may be a member we could not see.
          const capability = (grants: (r: string) => boolean) =>
            effectiveRoles.some(grants)
              ? true
              : unknownGroups.some((g) => (g.roles ?? []).some(grants))
              ? null
              : false;
          const canExport = capability(isEgress);
          const canSearch = capability(isSearch);
          const membershipErrors = [
            ...unreadableGroups.map((g) => ({
              roleGroup: g.name,
              error: String(g.membersError),
            })),
            ...nestedUnknown.map((g) => ({
              roleGroup: g.name,
              error: `nested group membership unresolved: ${nestedError}`,
            })),
            ...(args.strictIdentity ? nameOnlyNegatives : []).map((g) => ({
              roleGroup: g.name,
              error:
                "members carry no object id or address and none matched by name; a renamed account would not match",
            })),
          ];
          // Case-admin entries carry a "(Shared)" suffix for shared mailboxes.
          const isCaseAdmin = caseAdminError
            ? null
            : caseAdmins.some((a) => normName(a) === needle);

          context.logger.info(
            "{principal}: search={search} export={export} caseAdmin={admin} via {groups} role group(s)",
            {
              principal,
              search: canSearch,
              export: canExport,
              admin: isCaseAdmin,
              groups: memberOf.length,
            },
          );

          const instance = sanitizeInstanceName(
            resolved.userPrincipalName || principal,
          );
          written.push(instance);
          handles.push(
            await context.writeResource(
              "principalAccess",
              instance,
              {
                principal,
                displayName: resolved.displayName,
                userPrincipalName: resolved.userPrincipalName,
                roleGroups: memberOf.map((g) => g.name).sort(),
                effectiveRoles,
                ediscoveryRoles,
                canSearch,
                canExport,
                ...(membershipErrors.length ? { membershipErrors } : {}),
                isCaseAdmin,
                caseAdminAuthSupport,
                matchBasis,
                nameOnlyNegatives: nameOnlyNegatives.map((g) => g.name).sort(),
              },
            ),
          );
        }
        if (args.pruneOthers) {
          await pruneStale(context, "principalAccess", written);
        }
        return { dataHandles: handles };
      },
    },

    listCases: {
      description:
        "List eDiscovery (compliance) cases with their status, so a search or hold can be attached to the exact case name Purview holds rather than a paraphrase of it. Writes one complianceCase record per case and removes records for cases no longer returned.",
      arguments: z.object({}),
      execute: async (_args: unknown, context: PurviewMethodContext) => {
        context.logger.info("Listing eDiscovery cases ({mode} session)", {
          mode: authMode(context.globalArgs),
        });
        const authSupport = warnIfAppOnlyEdiscovery(
          context.globalArgs,
          context.logger,
          "Get-ComplianceCase",
        );
        type RawCase = { Name?: string; Status?: string; Identity?: string };
        let raw: RawCase[];
        try {
          raw = (await pwshJson(
            context.globalArgs,
            emitJson(
              `Get-ComplianceCase -ErrorAction Stop | ForEach-Object {
    [PSCustomObject]@{
      Name     = [string]$_.Name
      Status   = [string]$_.Status
      Identity = [string]$_.Identity
    }
  }`,
            ),
          )) as RawCase[];
        } catch (err) {
          throw explainEdiscoveryFailure(
            context.globalArgs,
            "Get-ComplianceCase",
            err,
          );
        }
        const handles = [];
        const written: string[] = [];
        const capturedAt = new Date().toISOString();
        for (const c of raw ?? []) {
          if (!c.Name) continue;
          context.logger.info("case: {name} [{status}]", {
            name: c.Name,
            status: c.Status,
          });
          const instance = sanitizeInstanceName(c.Name);
          written.push(instance);
          handles.push(
            await context.writeResource("complianceCase", instance, {
              name: c.Name,
              status: c.Status || null,
              identity: c.Identity || null,
              authSupport,
              capturedAt,
            }),
          );
        }
        // Complete list (failures throw above): a case no longer returned was
        // deleted, so its record goes too.
        await pruneStale(context, "complianceCase", written);
        return { dataHandles: handles };
      },
    },

    placeCustodianHold: {
      description:
        "Place a preservation hold on custodian mailboxes within an eDiscovery case (New-CaseHoldPolicy + New-CaseHoldRule). Deliberately preserves the FULL mailbox with no content query by default: a query-scoped hold only preserves what the query happened to match, so any later refinement of the search terms cannot recover what was deleted in the meantime. Holds are preservative and reversible; they never delete. In eDiscovery Standard placing a hold does NOT notify the custodian. Writes a custodianHold record with the policy's state as Get-CaseHoldPolicy reports it.",
      arguments: z.object({
        caseName: z
          .string()
          .describe("Exact eDiscovery case name as Purview stores it"),
        holdName: z.string().describe("Name for the hold policy"),
        mailboxes: z
          .array(z.string().trim().min(1))
          .min(1)
          .describe(
            "Custodian mailbox UPNs to preserve. Duplicates (ignoring letter case) are dropped.",
          ),
        contentQuery: z
          .string()
          .optional()
          .describe(
            "Optional KQL to scope the hold. Omit for a full-mailbox hold, which is the defensible default.",
          ),
      }),
      execute: async (
        args: {
          caseName: string;
          holdName: string;
          mailboxes: string[];
          contentQuery?: string;
        },
        context: PurviewMethodContext,
      ) => {
        const authSupport = warnIfAppOnlyEdiscovery(
          context.globalArgs,
          context.logger,
          "New-CaseHoldPolicy / New-CaseHoldRule",
        );
        // One custodian given twice in different letter case must count once,
        // both in the new policy and when an existing hold's locations are
        // counted.
        const mailboxes = dedupeMailboxes(args.mailboxes);
        if (mailboxes.length === 0) {
          throw new Error(
            "placeCustodianHold needs at least one non-blank mailbox; nothing was placed.",
          );
        }
        context.logger.info(
          "Placing hold {hold} on {count} mailbox(es) in case {case} ({scope}; {mode} session)",
          {
            hold: args.holdName,
            count: mailboxes.length,
            case: args.caseName,
            scope: args.contentQuery ? "query-scoped" : "full mailbox",
            mode: authMode(context.globalArgs),
          },
        );
        // First pass compares an existing hold against the requested addresses
        // alone. Only when a hold exists and that is not enough does the
        // script ask for Graph aliases (NeedAliases), and a second pass runs
        // with them, so a fresh hold never costs a Graph call.
        let aliasFailures: Array<{ mailbox: string; reason: string }> = [];
        const runHold = async (
          wantSets: string[][],
          aliasesResolved: boolean,
          aliasPass: boolean,
        ): Promise<unknown> => {
          try {
            return await pwshJson(
              context.globalArgs,
              emitJson(
                `$mb = @($P.mailboxes)
  $ruleName = $P.holdName + "-rule"
  ${HOLD_LOCATION_PS}
  function Test-NotFound($err) {
    $reason = [string]$err.CategoryInfo.Reason
    $msg = [string]$err.Exception.Message
    return ($reason -like '*NotFound*' -or $msg -match "couldn't be found|could not be found|not found")
  }
  function New-Rule($policyName) {
    if ($P.contentQuery) {
      New-CaseHoldRule -Name $ruleName -Policy $policyName -ContentMatchQuery $P.contentQuery -ErrorAction Stop | Out-Null
    } else {
      New-CaseHoldRule -Name $ruleName -Policy $policyName -ErrorAction Stop | Out-Null
    }
  }
  # Re-runs reuse an identical hold instead of failing on the existing name.
  $existing = $null
  try {
    $existing = Get-CaseHoldPolicy -Identity $P.holdName -Case $P.caseName -ErrorAction Stop
  } catch { if (-not (Test-NotFound $_)) { throw } }
  $action = 'created'
  $locationsVerified = $true
  $unverifiedReason = ''
  $detailRead = $false
  $needAliases = $false
  if ($existing) {
    # Remove-CaseHoldPolicy is asynchronous: a policy rolled back by an earlier
    # run can still be returned while it is being deleted.
    if ([string]$existing.Mode -eq 'PendingDeletion' -or [string]$existing.DistributionStatus -eq 'PendingDeletion') {
      throw "Hold policy '$($P.holdName)' in case '$($P.caseName)' is pending deletion (an earlier run may have rolled it back). Wait until Get-CaseHoldPolicy no longer returns it, then re-run, or use a new holdName."
    }
    $resolved = [bool]$P.aliasesResolved
    $compared = $existing.ExchangeLocation
    $cmp = Compare-HoldLocations $P.wantSets $compared $resolved
    if ($cmp -eq 'unverified') {
      # Any unverified result gets the detailed read: locations stay empty or
      # name-only until the policy distributes, and -DistributionDetail can
      # carry them sooner.
      try {
        $detail = Get-CaseHoldPolicy -Identity $existing.Name -Case $P.caseName -DistributionDetail -ErrorAction Stop
        $detailRead = $true
        $compared = $detail.ExchangeLocation
        $cmp = Compare-HoldLocations $P.wantSets $compared $resolved
      } catch { if (-not (Test-NotFound $_)) { throw } }
    }
    $unverifiedReason = [string]$script:HoldCompareReason
    if ($cmp -ne 'same' -and -not [bool]$P.aliasPass) {
      # Not decidable from the bare addresses: ask for Graph aliases and act
      # on the second pass.
      $needAliases = $true
    } else {
    if ($cmp -eq 'different') {
      # List the locations that were actually compared (the detailed read's,
      # when it was made).
      $have = @(@($compared) | ForEach-Object {
        if ($_ -is [string]) { $_ } elseif ($_.PrimarySmtpAddress) { [string]$_.PrimarySmtpAddress } else { [string]$_.Name }
      })
      throw "Hold policy '$($P.holdName)' already exists in case '$($P.caseName)' with different mailboxes ($($have -join ', ')). Use a new holdName or change the existing hold in the portal."
    }
    $locationsVerified = ($cmp -eq 'same')
    $rule = $null
    try {
      $rule = Get-CaseHoldRule -Identity $ruleName -ErrorAction Stop
    } catch { if (-not (Test-NotFound $_)) { throw } }
    if ($rule) {
      if ([string]$rule.ContentMatchQuery -cne [string]$P.contentQuery) {
        throw "Hold rule '$ruleName' already exists with a different content query ('$([string]$rule.ContentMatchQuery)'). Use a new holdName."
      }
      $action = 'reused'
    } else {
      # An earlier run created the policy but not its rule: finish the job.
      New-Rule $existing.Name
      $action = 'ruleAdded'
    }
    $policyName = $existing.Name
    }
  } else {
    $policy = New-CaseHoldPolicy -Name $P.holdName -Case $P.caseName -ExchangeLocation $mb -Force -ErrorAction Stop
    $policyName = $policy.Name
    try {
      New-Rule $policyName
    } catch {
      $ruleErr = [string]$_
      # Atomic: a policy without its rule preserves nothing but looks like a
      # hold, so remove the policy this run just created.
      $rolledBack = $false
      $rbErr = ''
      try {
        Remove-CaseHoldPolicy -Identity $policyName -Confirm:$false -ErrorAction Stop
        $rolledBack = $true
      } catch { $rbErr = [string]$_ }
      if ($rolledBack) {
        throw "New-CaseHoldRule failed: $ruleErr. The hold policy '$policyName' created by this run was removed, so no partial hold is left behind. Nothing is preserved. Deletion is asynchronous: until it finishes, a re-run with the same holdName is refused as pending deletion; fix the cause and re-run after that, or use a new holdName."
      }
      throw "New-CaseHoldRule failed: $ruleErr. Removing the just-created policy '$policyName' ALSO failed ($rbErr). That policy has no rule and PRESERVES NOTHING; delete it in the portal or re-run this method, which adds the missing rule."
    }
  }
  if ($needAliases) {
    $out = [PSCustomObject]@{ NeedAliases = $true }
  } else {
    $h = Get-CaseHoldPolicy -Identity $policyName -Case $P.caseName -ErrorAction Stop
    $out = [PSCustomObject]@{
      Action             = $action
      LocationsVerified  = $locationsVerified
      UnverifiedReason   = $(if ($locationsVerified) { $null } else { $unverifiedReason })
      DetailRead         = $detailRead
      Name               = [string]$h.Name
      Enabled            = $h.Enabled
      ExchangeLocation   = @($h.ExchangeLocation | ForEach-Object { [string]$_ })
      DistributionStatus = [string]$h.DistributionStatus
    }
  }
  $out`,
              ),
              {
                caseName: args.caseName,
                holdName: args.holdName,
                mailboxes,
                contentQuery: args.contentQuery ?? "",
                wantSets,
                aliasesResolved,
                aliasPass,
              },
            );
          } catch (err) {
            throw explainEdiscoveryFailure(
              context.globalArgs,
              "New-CaseHoldPolicy / New-CaseHoldRule",
              err,
            );
          }
        };
        const first = (r: unknown) => (Array.isArray(r) ? r[0] : r);
        let raw = first(
          await runHold(mailboxes.map((m) => [m.toLowerCase()]), false, false),
        ) as { NeedAliases?: boolean } | null;
        if (raw?.NeedAliases) {
          context.logger.info(
            "Hold {hold} exists and its locations do not match the requested addresses directly; resolving mailbox aliases through Graph",
            { hold: args.holdName },
          );
          const aliases = await mailboxAliasSets(mailboxes);
          aliasFailures = aliases.failures;
          if (!aliases.resolved) {
            context.logger.info(
              "WARNING: could not resolve {count} mailbox(es) through Graph: {failures}",
              {
                count: aliasFailures.length,
                failures: aliasFailures
                  .map((f) => `${f.mailbox} (${f.reason})`)
                  .join("; "),
              },
            );
          }
          raw = first(
            await runHold(aliases.wantSets, aliases.resolved, true),
          ) as { NeedAliases?: boolean } | null;
        }
        const h = raw as {
          Action?: "created" | "reused" | "ruleAdded";
          LocationsVerified?: boolean;
          UnverifiedReason?: string | null;
          DetailRead?: boolean;
          Name?: string;
          Enabled?: boolean | null;
          ExchangeLocation?: string[] | null;
          DistributionStatus?: string | null;
        } | null;
        if (h?.LocationsVerified === false && h?.Action !== "created") {
          context.logger.info(
            "WARNING: reused hold {hold} in case {case} without verifying its mailboxes against the {count} requested, because {reason}; check the hold's locations in the portal",
            {
              hold: args.holdName,
              case: args.caseName,
              count: mailboxes.length,
              reason: unverifiedReasonText(
                h.UnverifiedReason,
                aliasFailures,
                h.DetailRead === true,
              ),
            },
          );
        }
        context.logger.info(
          "Hold {hold} {action} on {count} mailbox(es) in case {case} (distribution: {status})",
          {
            hold: args.holdName,
            action: h?.Action === "reused"
              ? "already in place"
              : h?.Action === "ruleAdded"
              ? "completed (missing rule added)"
              : "placed",
            count: mailboxes.length,
            case: args.caseName,
            status: h?.DistributionStatus || "unknown",
          },
        );
        const handle = await context.writeResource(
          "custodianHold",
          sanitizeInstanceName(h?.Name || args.holdName),
          {
            caseName: args.caseName,
            holdName: h?.Name || args.holdName,
            ruleName: `${args.holdName}-rule`,
            action: h?.Action ?? "created",
            locationsVerified: h?.LocationsVerified !== false,
            contentQuery: args.contentQuery || null,
            enabled: typeof h?.Enabled === "boolean" ? h.Enabled : null,
            // As Purview reports it; empty until the policy lists locations.
            exchangeLocation: h?.ExchangeLocation ?? [],
            distributionStatus: h?.DistributionStatus || null,
            authSupport,
            placedAt: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    runComplianceSearch: {
      description:
        "Create a content search inside an eDiscovery case, start it, and poll until it completes, writing a searchResult with hit counts and size. Read-only against custodian data — it reports what matches and never previews, exports, or alters content. " +
        "A search of the same name is reused only when it belongs to the same case with the same query and mailboxes; otherwise the run fails, or with updateExisting the search is changed to the new query and mailboxes first. A timeout, a Failed status, or reported Errors fail the run. " +
        "Dates in KQL are evaluated in UTC, so pass boundaries already offset if the intended window is local.",
      arguments: z.object({
        caseName: z
          .string()
          .describe("Exact eDiscovery case name as Purview stores it"),
        searchName: z.string().describe("Name for this search"),
        mailboxes: z
          .array(z.string())
          .min(1)
          .describe("Mailbox UPNs to search"),
        contentQuery: z.string().describe("KQL content query"),
        updateExisting: z
          .boolean()
          .default(false)
          .describe(
            "When a search of this name exists in the case with a different query or mailboxes, update it (Set-ComplianceSearch) instead of failing",
          ),
        timeoutMinutes: z
          .number()
          .int()
          .min(1)
          .max(120)
          .default(25)
          .describe("How long to poll for the search to complete"),
      }),
      execute: async (
        args: {
          caseName: string;
          searchName: string;
          mailboxes: string[];
          contentQuery: string;
          updateExisting?: boolean;
          timeoutMinutes?: number;
        },
        context: PurviewMethodContext,
      ) => {
        context.logger.info(
          "Running compliance search {search} in case {case} over {count} mailbox(es) (timeout {timeout} min; searchOnly {mode} session)",
          {
            search: args.searchName,
            case: args.caseName,
            count: args.mailboxes.length,
            timeout: args.timeoutMinutes ?? 25,
            mode: authMode(context.globalArgs),
          },
        );
        warnIfAppOnlyEdiscovery(
          context.globalArgs,
          context.logger,
          "New-ComplianceSearch / Start-ComplianceSearch",
        );
        const raw = await pwshJson(
          context.globalArgs,
          emitJson(
            `$mb = @($P.mailboxes)
  # A prior attempt can leave the search created but unstarted, because
  # New-ComplianceSearch succeeds in an ordinary compliance session while
  # Start-ComplianceSearch requires -EnableSearchOnlySession. Reuse is allowed
  # only for the same case, query and mailboxes; only "not found" means absent.
  $existing = $null
  try {
    $existing = Get-ComplianceSearch -Identity $P.searchName -ErrorAction Stop
  } catch {
    $reason = [string]$_.CategoryInfo.Reason
    $msg = [string]$_.Exception.Message
    if ($reason -notlike '*NotFound*' -and $msg -notmatch "couldn't be found|could not be found|not found") { throw }
  }
  $action = 'created'
  if ($existing) {
    $inCase = @(Get-ComplianceSearch -Case $P.caseName -ErrorAction Stop | Where-Object { $_.Name -eq $P.searchName })
    if ($inCase.Count -eq 0) {
      throw "A compliance search named '$($P.searchName)' already exists outside case '$($P.caseName)'. Choose another searchName."
    }
    $want = @($mb | ForEach-Object { ([string]$_).ToLowerInvariant() } | Sort-Object -Unique)
    $have = @($existing.ExchangeLocation | ForEach-Object { ([string]$_).ToLowerInvariant() } | Sort-Object -Unique)
    $sameLoc = (($want -join '|') -eq ($have -join '|'))
    $sameQuery = ([string]$existing.ContentMatchQuery -ceq [string]$P.contentQuery)
    if ($sameLoc -and $sameQuery) {
      $action = 'reused'
    } elseif ($P.updateExisting) {
      Set-ComplianceSearch -Identity $P.searchName -ExchangeLocation $mb -ContentMatchQuery $P.contentQuery -Confirm:$false -ErrorAction Stop
      $action = 'updated'
    } else {
      throw "Compliance search '$($P.searchName)' exists with a different query or mailboxes (query: '$([string]$existing.ContentMatchQuery)'; mailboxes: $($have -join ', ')). Pass updateExisting=true to change it, or use a new searchName."
    }
  } else {
    New-ComplianceSearch -Name $P.searchName -Case $P.caseName -ExchangeLocation $mb -ContentMatchQuery $P.contentQuery -ErrorAction Stop | Out-Null
  }
  Start-ComplianceSearch -Identity $P.searchName -ErrorAction Stop | Out-Null
  $deadline = (Get-Date).AddMinutes([int]$P.timeoutMinutes)
  do {
    Start-Sleep -Seconds 15
    # -ErrorAction Stop: a failed poll must not leave $s null.
    $s = Get-ComplianceSearch -Identity $P.searchName -ErrorAction Stop
  } while ($s.Status -ne 'Completed' -and $s.Status -ne 'Failed' -and (Get-Date) -lt $deadline)
  [PSCustomObject]@{
    Action            = $action
    Name              = [string]$s.Name
    Status            = [string]$s.Status
    Items             = $s.Items
    Size              = $s.Size
    ContentMatchQuery = [string]$s.ContentMatchQuery
    ExchangeLocation  = @($s.ExchangeLocation | ForEach-Object { [string]$_ })
    Errors            = [string]$s.Errors
  }`,
          ),
          {
            caseName: args.caseName,
            searchName: args.searchName,
            mailboxes: args.mailboxes,
            contentQuery: args.contentQuery,
            updateExisting: args.updateExisting ?? false,
            timeoutMinutes: args.timeoutMinutes ?? 25,
          },
          "searchOnly",
        );
        const r = (Array.isArray(raw) ? raw[0] : raw) as {
          Action?: "created" | "reused" | "updated";
          Status?: string;
          Items?: number | null;
          Size?: number | null;
          ContentMatchQuery?: string | null;
          ExchangeLocation?: string[] | null;
          Errors?: string | null;
        } | null;
        const status = r?.Status || "unknown";
        if (status === "Failed" || (r?.Errors ?? "").trim() !== "") {
          throw new Error(
            `Compliance search '${args.searchName}' ended with status ${status}${
              r?.Errors ? `: ${r.Errors}` : ""
            }. Nothing was recorded.`,
          );
        }
        if (status !== "Completed") {
          throw new Error(
            `Compliance search '${args.searchName}' did not complete within ${
              args.timeoutMinutes ?? 25
            } minute(s) (status: ${status}). Nothing was recorded; re-run (the search is reused) with a longer timeoutMinutes.`,
          );
        }
        context.logger.info(
          "Search {name} ({action}): status={status} items={items} size={size}",
          {
            name: args.searchName,
            action: r?.Action,
            status,
            items: r?.Items,
            size: r?.Size,
          },
        );
        const handle = await context.writeResource(
          "searchResult",
          sanitizeInstanceName(args.searchName),
          {
            caseName: args.caseName,
            searchName: args.searchName,
            action: r?.Action ?? "created",
            status,
            items: typeof r?.Items === "number" ? r.Items : null,
            size: typeof r?.Size === "number" ? r.Size : null,
            contentMatchQuery: r?.ContentMatchQuery ?? null,
            exchangeLocation: r?.ExchangeLocation ?? [],
            completedAt: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    addRoleGroupMember: {
      description:
        "Add a principal to a Purview role group. Use eDiscoveryManager to grant the Export / Preview / Review / RMS Decrypt set that Global Administrator alone does not provide. Idempotent: a principal who is already a member is a successful no-op. Writes a membershipChange record either way.",
      arguments: z.object({
        roleGroup: z.string().describe(
          "Role group name, e.g. eDiscoveryManager",
        ),
        member: z.string().describe("UPN of the principal to add"),
      }),
      execute: async (
        args: { roleGroup: string; member: string },
        context: PurviewMethodContext,
      ) => {
        return { dataHandles: [await changeMembership("add", args, context)] };
      },
    },

    removeRoleGroupMember: {
      description:
        "Remove a principal from a Purview role group. Verify current membership with auditPrincipals before running this. Idempotent: a principal who is not a member is a successful no-op. Writes a membershipChange record either way.",
      arguments: z.object({
        roleGroup: z.string().describe(
          "Role group name, e.g. eDiscoveryManager",
        ),
        member: z.string().describe("UPN of the principal to remove"),
      }),
      execute: async (
        args: { roleGroup: string; member: string },
        context: PurviewMethodContext,
      ) => {
        return {
          dataHandles: [await changeMembership("remove", args, context)],
        };
      },
    },
  },

  checks: {
    "pwsh-available": pwshAvailableCheck([
      "syncRoleGroups",
      "auditPrincipals",
      "listCaseAdmins",
      "listCases",
      "placeCustodianHold",
      "runComplianceSearch",
      "addRoleGroupMember",
      "removeRoleGroupMember",
    ]),
  },
};
