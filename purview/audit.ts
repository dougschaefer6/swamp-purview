import { z } from "npm:zod@4.3.6";
import {
  authMode,
  emitJson,
  PurviewGlobalArgsSchema,
  PurviewMethodContext,
  pwshAvailableCheck,
  pwshJson,
  sanitizeInstanceName,
  warnIfAppOnlyEdiscovery,
} from "./_pwsh.ts";

const AffectedItemSchema = z
  .object({
    subject: z.string().nullish(),
    internetMessageId: z.string().nullish(),
    parentFolder: z.string().nullish(),
  });

const DeletionEventSchema = z
  .object({
    time: z.string(),
    actor: z.string(),
    operation: z.string(),
    folder: z.string().nullish(),
    client: z.string().nullish(),
    clientIp: z.string().nullish(),
    items: z.array(AffectedItemSchema),
  });

const DeletionProfileSchema = z
  .object({
    principal: z.string(),
    windowStart: z.string(),
    windowEnd: z.string(),
    eventCount: z.number(),
    itemCount: z.number(),
    byOperation: z.record(z.string(), z.number()),
    byFolder: z.record(z.string(), z.number()),
    events: z.array(DeletionEventSchema),
    // True when a search session hit the ReturnLargeSet ceiling, so events
    // beyond it were never returned. Narrow chunkDays and re-run.
    truncated: z.boolean().optional(),
  });

const ChatThreadSchema = z
  .object({
    threadId: z.string(),
    communicationType: z.string().nullish(),
    chatName: z.string().nullish(),
    actors: z.array(z.string()),
    sharedBySweptPrincipals: z.boolean(),
    firstSeen: z.string(),
    lastSeen: z.string(),
    eventCount: z.number(),
    byOperation: z.record(z.string(), z.number()),
    ambiguousUpdateCount: z.number(),
  });

const PreviewItemSchema = z
  .object({
    subject: z.string().nullish(),
    sender: z.string().nullish(),
    recipients: z.string().nullish(),
    receivedTime: z.string().nullish(),
    folder: z.string().nullish(),
    location: z.string().nullish(),
    fromRecoverableItems: z.boolean(),
  });

const PreviewResultSchema = z
  .object({
    searchName: z.string(),
    status: z.string().nullish(),
    itemCount: z.number(),
    recoverableItemCount: z.number(),
    // True at the service's ~1000-item preview cap: more items may exist.
    truncated: z.boolean().optional(),
    // True when this run created the preview action (replacing any earlier one).
    recreated: z.boolean().nullish(),
    items: z.array(PreviewItemSchema),
  });

/** Service cap on items returned by a compliance-search Preview action. */
const PREVIEW_ITEM_CAP = 1000;

/** Mailbox audit operations that destroy or displace a message. */
const DELETION_OPERATIONS = [
  "SoftDelete",
  "HardDelete",
  "MoveToDeletedItems",
] as const;

/**
 * Recoverable Items subfolders. An item surfacing from one of these was deleted
 * by the user and survives only because a hold or single-item recovery caught
 * it, so its presence is itself the evidence.
 */
const RECOVERABLE_FOLDERS = [
  "Deletions",
  "Purges",
  "SubstrateHolds",
  "DiscoveryHolds",
  "Versions",
];

interface RawRecord {
  t: string;
  actor: string;
  op: string;
  rt: string;
  data: string;
}

/**
 * `@dougschaefer/purview-audit` — unified audit log forensics for questions of
 * the form "did this person delete that message, and can we prove it".
 *
 * Separate from `@dougschaefer/purview-rbac` because it answers a different
 * question against a different endpoint. RBAC reads role groups over the
 * compliance session; this reads Search-UnifiedAuditLog, which exists only in a
 * real Exchange Online session — connecting with the compliance ConnectionUri
 * yields a session where the cmdlet is simply not a recognised command, which
 * is a confusing failure rather than an obvious one.
 *
 * Two constraints shape the whole design, and both are silent failures if
 * ignored:
 *
 * Search-UnifiedAuditLog rejects a long date range outright with "Search
 * duration too long" rather than truncating, and it caps a single response
 * regardless of ResultSize. So sweepActivity walks the window in chunks and
 * pages each chunk with ReturnLargeSet until the page comes back empty,
 * de-duplicating on Identity because ReturnLargeSet returns unsorted results
 * that repeat across pages. A caller who issues one wide query instead gets
 * zero rows and a warning on stderr, which reads exactly like "this person
 * deleted nothing".
 *
 * Teams logs a message edit and a message deletion under the same MessageUpdated
 * operation, so chat deletion cannot be established from audit metadata alone.
 * This model reports those as ambiguousUpdateCount and refuses to characterise
 * them as deletions; resolving one requires item-level content review via
 * previewSearch against a compliance search that includes Recoverable Items.
 */
export const model = {
  type: "@dougschaefer/purview-audit",
  version: "2026.12.14.1",
  globalArguments: PurviewGlobalArgsSchema,
  upgrades: [
    {
      toVersion: "2026.10.07.1",
      description:
        "previewSearch warns that app-only auth is best-effort for eDiscovery cmdlets; globalArguments unchanged",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.10.08.1",
      description:
        "Audit search and preview poll fail loudly instead of returning empty results; truncated flags; UTC date window; globalArguments unchanged",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.12.14.1",
      description:
        "previewSearch replaces a stale _Preview action and fails on a Failed status or Errors; globalArguments unchanged",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
  ],
  resources: {
    deletionProfile: {
      description:
        "Every mailbox deletion one principal performed in a window, with the subject and message id of each affected item",
      schema: DeletionProfileSchema,
      lifetime: "infinite",
      garbageCollection: 10,
    },
    chatThread: {
      description:
        "A Teams conversation the swept principals participated in, with its per-operation event counts",
      schema: ChatThreadSchema,
      lifetime: "infinite",
      garbageCollection: 10,
    },
    previewResult: {
      description:
        "Item-level metadata for a completed compliance search, flagging which items came from Recoverable Items",
      schema: PreviewResultSchema,
      lifetime: "infinite",
      garbageCollection: 10,
    },
  },
  methods: {
    sweepActivity: {
      description:
        "Sweep the unified audit log for a set of principals over a date range and produce, per principal, every mailbox deletion with the subject and message id of each affected item, plus the Teams threads they participated in. Fan-out by design: one session walks the whole window in chunks rather than one call per principal per slice. Chat message deletions are reported as ambiguous rather than asserted, because Teams logs edits and deletes identically.",
      arguments: z.object({
        principals: z
          .array(z.string())
          .min(1)
          .describe(
            "Mailbox UPNs to sweep. Verify spelling first — an address that does not resolve returns zero rows, which is indistinguishable from a principal who deleted nothing.",
          ),
        startDate: z
          .string()
          .describe(
            "Window start, ISO date. Audit retention is finite and shorter than most investigations assume; a start date beyond retention silently returns nothing for the uncovered portion.",
          ),
        endDate: z.string().describe("Window end, ISO date"),
        chunkDays: z
          .number()
          .int()
          .min(1)
          .max(90)
          .default(15)
          .describe(
            "Days per search slice. Raising this risks the 'Search duration too long' rejection, which the service returns as a warning with zero rows; the sweep treats any warning as a failure rather than an empty result.",
          ),
        recordTypes: z
          .array(z.string())
          .default(["ExchangeItem", "ExchangeItemGroup", "MicrosoftTeams"])
          .describe("Audit record types to sweep"),
      }),
      execute: async (
        args: {
          principals: string[];
          startDate: string;
          endDate: string;
          chunkDays: number;
          recordTypes: string[];
        },
        context: PurviewMethodContext,
      ) => {
        context.logger.info(
          "Sweeping the unified audit log for {count} principal(s): {principals}, {start} to {end} in {chunk}-day slices ({types}; exchange {mode} session)",
          {
            count: args.principals.length,
            principals: args.principals.join(", "),
            start: args.startDate,
            end: args.endDate,
            chunk: args.chunkDays,
            types: args.recordTypes.join(", "),
            mode: authMode(context.globalArgs),
          },
        );
        const start = Date.parse(args.startDate);
        const end = Date.parse(args.endDate);
        if (Number.isNaN(start) || Number.isNaN(end)) {
          throw new Error(
            `startDate and endDate must be ISO dates (got '${args.startDate}', '${args.endDate}')`,
          );
        }
        if (end <= start) {
          throw new Error(
            `endDate (${args.endDate}) must be after startDate (${args.startDate}); a reversed window returns nothing and would read as no activity`,
          );
        }
        const raw = (await pwshJson(
          context.globalArgs,
          emitJson(
            `# Dates without an offset are UTC, not host-local: AssumeUniversal plus
  # AdjustToUniversal yields Kind=Utc, so the window never shifts by the
  # host's offset.
  $utc   = [System.Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal'
  $start = [datetime]::Parse($P.startDate, [cultureinfo]::InvariantCulture, $utc)
  $end   = [datetime]::Parse($P.endDate, [cultureinfo]::InvariantCulture, $utc)
  $chunk = [int]$P.chunkDays
  $rows  = New-Object System.Collections.ArrayList
  $truncated = $false
  $cursor = $start
  while ($cursor -lt $end) {
    $slice = $cursor.AddDays($chunk)
    if ($slice -gt $end) { $slice = $end }
    foreach ($rt in @($P.recordTypes)) {
      # A fresh SessionId per slice per record type: ReturnLargeSet pages are
      # scoped to the session, and reusing one across slices silently drops
      # results from the later slice.
      $sid = [guid]::NewGuid().ToString()
      $seen = 0
      do {
        # -ErrorAction Stop: SilentlyContinue turned a throttle or a
        # permission error into an empty page, which ended the loop and read
        # as "this person deleted nothing". "Search duration too long" comes
        # back on the WARNING stream with zero rows, which -ErrorAction does
        # not see, so any warning fails the sweep too.
        $sw = $null
        $batch = @(Search-UnifiedAuditLog -StartDate $cursor -EndDate $slice \`
          -UserIds @($P.principals) -RecordType $rt -SessionId $sid \`
          -SessionCommand ReturnLargeSet -ResultSize 5000 -ErrorAction Stop \`
          -WarningVariable sw -WarningAction SilentlyContinue)
        if ($sw) {
          throw "Search-UnifiedAuditLog warned for $cursor..$slice ($rt): $($sw -join '; ')"
        }
        if ($batch.Count -gt 0) {
          [void]$rows.AddRange($batch)
          $seen += $batch.Count
          # ResultCount is the session total; ReturnLargeSet stops at 50000.
          if ([int]$batch[0].ResultCount -gt 50000 -or $seen -ge 50000) { $truncated = $true }
        }
      } while ($batch.Count -gt 0 -and $seen -lt 50000)
    }
    $cursor = $slice
  }
  $records = @($rows | Sort-Object Identity -Unique | ForEach-Object {
    [PSCustomObject]@{
      t     = $_.CreationDate.ToString('o')
      actor = [string]$_.UserIds
      op    = [string]$_.Operations
      rt    = [string]$_.RecordType
      data  = [string]$_.AuditData
    }
  })
  [PSCustomObject]@{ truncated = $truncated; records = $records }`,
          ),
          {
            principals: args.principals,
            startDate: args.startDate,
            endDate: args.endDate,
            chunkDays: args.chunkDays,
            recordTypes: args.recordTypes,
          },
          "exchange",
        )) as
          | Array<{ truncated?: boolean; records?: RawRecord[] }>
          | null;

        // -AsArray wraps the single object; unwrap it.
        const payload = Array.isArray(raw) ? raw[0] : raw;
        const records = payload?.records ?? [];
        const truncated = payload?.truncated === true;
        if (truncated) {
          context.logger.info(
            "Audit search hit the 50,000-result ReturnLargeSet ceiling in at least one slice; deletion profiles are marked truncated. Lower chunkDays and re-run.",
          );
        }
        const swept = new Set(
          args.principals.map((p) => p.toLowerCase()),
        );

        // --- mailbox deletions, per principal -----------------------------
        const profiles = new Map<
          string,
          z.infer<typeof DeletionProfileSchema>
        >();
        for (const p of args.principals) {
          profiles.set(p.toLowerCase(), {
            principal: p,
            windowStart: args.startDate,
            windowEnd: args.endDate,
            eventCount: 0,
            itemCount: 0,
            byOperation: {},
            byFolder: {},
            events: [],
            truncated,
          });
        }

        // --- Teams threads -------------------------------------------------
        const threads = new Map<string, z.infer<typeof ChatThreadSchema>>();

        for (const rec of records) {
          let data: Record<string, unknown>;
          try {
            data = JSON.parse(rec.data) as Record<string, unknown>;
          } catch {
            continue;
          }
          const actor = (rec.actor ?? "").toLowerCase();

          if ((DELETION_OPERATIONS as readonly string[]).includes(rec.op)) {
            const profile = profiles.get(actor);
            if (profile) {
              const affected = (data.AffectedItems ?? []) as Array<
                Record<string, unknown>
              >;
              const items = affected.map((it) => ({
                subject: (it.Subject as string) ?? null,
                internetMessageId: (it.InternetMessageId as string) ?? null,
                parentFolder: ((it.ParentFolder as Record<string, unknown>)
                  ?.Path as string) ??
                  null,
              }));
              profile.events.push({
                time: rec.t,
                actor: rec.actor,
                operation: rec.op,
                folder:
                  ((data.Folder as Record<string, unknown>)?.Path as string) ??
                    null,
                client: (data.ClientInfoString as string) ?? null,
                clientIp: (data.ClientIP as string) ?? null,
                items,
              });
              profile.eventCount += 1;
              profile.itemCount += items.length;
              profile.byOperation[rec.op] = (profile.byOperation[rec.op] ?? 0) +
                1;
              for (const it of items) {
                const f = it.parentFolder ?? "(unknown)";
                profile.byFolder[f] = (profile.byFolder[f] ?? 0) + 1;
              }
            }
          }

          const threadId = data.ChatThreadId as string | undefined;
          if (threadId) {
            let t = threads.get(threadId);
            if (!t) {
              t = {
                threadId,
                communicationType: (data.CommunicationType as string) ?? null,
                chatName: (data.ChatName as string) ?? null,
                actors: [],
                sharedBySweptPrincipals: false,
                firstSeen: rec.t,
                lastSeen: rec.t,
                eventCount: 0,
                byOperation: {},
                ambiguousUpdateCount: 0,
              };
              threads.set(threadId, t);
            }
            if (!t.actors.includes(rec.actor)) t.actors.push(rec.actor);
            if (!t.chatName && data.ChatName) {
              t.chatName = data.ChatName as string;
            }
            if (rec.t < t.firstSeen) t.firstSeen = rec.t;
            if (rec.t > t.lastSeen) t.lastSeen = rec.t;
            t.eventCount += 1;
            t.byOperation[rec.op] = (t.byOperation[rec.op] ?? 0) + 1;
            // MessageUpdated covers both an edit and a delete. Counted, never
            // characterised — see the model note.
            if (rec.op === "MessageUpdated") t.ambiguousUpdateCount += 1;
          }
        }

        for (const t of threads.values()) {
          t.sharedBySweptPrincipals = t.actors.filter((a) =>
            swept.has(a.toLowerCase())
          ).length > 1;
        }

        const handles = [];
        for (const profile of profiles.values()) {
          handles.push(
            await context.writeResource(
              "deletionProfile",
              sanitizeInstanceName(profile.principal),
              profile,
            ),
          );
        }
        for (const t of threads.values()) {
          handles.push(
            await context.writeResource(
              "chatThread",
              sanitizeInstanceName(t.threadId),
              t,
            ),
          );
        }

        const shared = [...threads.values()].filter((t) =>
          t.sharedBySweptPrincipals
        );
        context.logger.info(
          "Swept {records} audit records: {deletions} deletion events across {principals} principals, {threads} Teams threads ({shared} shared, {ambiguous} ambiguous chat updates)",
          {
            records: records.length,
            deletions: [...profiles.values()].reduce(
              (n, p) => n + p.eventCount,
              0,
            ),
            principals: profiles.size,
            threads: threads.size,
            shared: shared.length,
            ambiguous: shared.reduce((n, t) => n + t.ambiguousUpdateCount, 0),
          },
        );
        return { dataHandles: handles };
      },
    },

    previewSearch: {
      description:
        "Run a Preview action against an already-completed compliance search and return item-level metadata — sender, recipients, subject, date and source folder — flagging which items came from Recoverable Items and are therefore deleted content that a hold caught. This is the eDiscovery Standard path to item detail; review sets require Premium, and the export route needs the Windows-only ClickOnce export tool. Caps at the service limit of roughly 1000 items, so scope the underlying search narrowly.",
      arguments: z.object({
        searchName: z
          .string()
          .describe("Name of a completed compliance search to preview"),
        timeoutMinutes: z
          .number()
          .int()
          .min(1)
          .max(60)
          .default(20)
          .describe("How long to poll for the preview action to complete"),
        reuseExisting: z
          .boolean()
          .default(false)
          .describe(
            "Resume an existing <searchName>_Preview action (e.g. after a timeout) instead of replacing it. Leave false after re-running the search, or the earlier run's items come back.",
          ),
      }),
      execute: async (
        args: {
          searchName: string;
          timeoutMinutes: number;
          reuseExisting?: boolean;
        },
        context: PurviewMethodContext,
      ) => {
        context.logger.info(
          "Previewing compliance search {search} (reuseExisting={reuse}; timeout {timeout} min; {mode} session)",
          {
            search: args.searchName,
            reuse: args.reuseExisting ?? false,
            timeout: args.timeoutMinutes,
            mode: authMode(context.globalArgs),
          },
        );
        warnIfAppOnlyEdiscovery(
          context.globalArgs,
          context.logger,
          "New-ComplianceSearchAction -Preview",
        );
        const raw = await pwshJson(
          context.globalArgs,
          emitJson(
            `$name = $P.searchName + '_Preview'
  # A preview action is a snapshot of the search run it was created from. If
  # the search was re-run since, reusing it returns the earlier run's items,
  # so it is removed and recreated unless the caller is resuming on purpose.
  # Only "not found" counts as absent; any other lookup error stops the run.
  $existing = $null
  try {
    $existing = Get-ComplianceSearchAction -Identity $name -ErrorAction Stop
  } catch {
    $reason = [string]$_.CategoryInfo.Reason
    $msg = [string]$_.Exception.Message
    if ($reason -notlike '*NotFound*' -and $msg -notmatch "couldn't be found|could not be found|not found") { throw }
  }
  $recreated = $false
  if ($existing -and (-not $P.reuseExisting -or [string]$existing.Status -eq 'Failed')) {
    Remove-ComplianceSearchAction -Identity $name -Confirm:$false -ErrorAction Stop
    $existing = $null
  }
  if (-not $existing) {
    New-ComplianceSearchAction -SearchName $P.searchName -Preview -ErrorAction Stop | Out-Null
    $recreated = $true
  }
  $deadline = (Get-Date).AddMinutes([int]$P.timeoutMinutes)
  do {
    Start-Sleep -Seconds 15
    # -ErrorAction Stop: a failed poll must not leave $a null and fall through
    # to a zero-item result that reads as "nothing found".
    $a = Get-ComplianceSearchAction -Identity $name -Details -ErrorAction Stop
  } while ($a.Status -ne 'Completed' -and $a.Status -ne 'Failed' -and (Get-Date) -lt $deadline)
  [PSCustomObject]@{
    Status    = [string]$a.Status
    Results   = [string]$a.Results
    Errors    = [string]$a.Errors
    Recreated = $recreated
  }`,
          ),
          {
            searchName: args.searchName,
            timeoutMinutes: args.timeoutMinutes,
            reuseExisting: args.reuseExisting ?? false,
          },
          // Ordinary compliance session, NOT searchOnly. A search-only session
          // is scoped to running searches; New-ComplianceSearchAction -Preview
          // in one comes back as a bare remote 403, which reads like a missing
          // Preview role and sends you auditing RBAC that is already correct.
          "compliance",
        );

        const r = (Array.isArray(raw) ? raw[0] : raw) as {
          Status?: string;
          Results?: string;
          Errors?: string;
          Recreated?: boolean;
        } | null;
        if (r?.Status === "Failed" || (r?.Errors ?? "").trim() !== "") {
          throw new Error(
            `Preview action for '${args.searchName}' ended with status ${
              r?.Status || "unknown"
            }${r?.Errors ? `: ${r.Errors}` : ""}. Nothing was recorded.`,
          );
        }
        if (r?.Status !== "Completed") {
          throw new Error(
            `Preview action for '${args.searchName}' did not complete within ${args.timeoutMinutes} minute(s) (status: ${
              r?.Status || "unknown"
            }). Nothing was recorded; re-run with a longer timeoutMinutes.`,
          );
        }

        // Results is a semicolon-delimited key:value blob, one record per line,
        // not JSON — parsed defensively because the field set varies by item.
        const items: z.infer<typeof PreviewItemSchema>[] = [];
        for (const line of (r?.Results ?? "").split(/\r?\n/)) {
          if (!line.includes("Location:")) continue;
          const fields: Record<string, string> = {};
          for (const part of line.split(";")) {
            const idx = part.indexOf(":");
            if (idx === -1) continue;
            fields[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
          }
          const folder = fields["Folder"] ?? fields["Original path"] ?? "";
          items.push({
            subject: fields["Subject"] ?? null,
            sender: fields["Sender"] ?? fields["From"] ?? null,
            recipients: fields["Recipients"] ?? fields["To"] ?? null,
            receivedTime: fields["Received Time"] ?? fields["Sent Time"] ??
              null,
            folder: folder || null,
            location: fields["Location"] ?? null,
            fromRecoverableItems: RECOVERABLE_FOLDERS.some((f) =>
              folder.includes(f)
            ),
          });
        }

        const recoverable = items.filter((i) => i.fromRecoverableItems).length;
        const record = {
          searchName: args.searchName,
          status: r?.Status ?? null,
          itemCount: items.length,
          recoverableItemCount: recoverable,
          truncated: items.length >= PREVIEW_ITEM_CAP,
          recreated: r?.Recreated ?? null,
          items,
        };

        context.logger.info(
          "Preview of {name}: status={status} items={items}, {recoverable} from Recoverable Items (deleted content preserved by hold)",
          {
            name: args.searchName,
            status: record.status,
            items: record.itemCount,
            recoverable,
          },
        );
        return {
          dataHandles: [
            await context.writeResource(
              "previewResult",
              sanitizeInstanceName(args.searchName),
              record,
            ),
          ],
        };
      },
    },
  },

  checks: {
    "pwsh-available": pwshAvailableCheck(["sweepActivity", "previewSearch"]),
  },
};
