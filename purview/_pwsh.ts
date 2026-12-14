import { z } from "npm:zod@4.3.6";

/**
 * Global arguments for every Purview model. Authentication deliberately does
 * NOT reuse the active `az login` session: the Security & Compliance PowerShell
 * endpoint (ps.compliance.protection.outlook.com) rejects tokens minted by the
 * Azure CLI's first-party application regardless of which user holds them, so
 * an `az account get-access-token --resource ps.compliance...` bearer always
 * comes back UnAuthorized. Every other `@dougschaefer/azure-*` model can lean
 * on the az session; this one cannot, which is why it carries its own
 * credential surface.
 *
 * Supply appId + certificateThumbprint for unattended (app-only) runs. The
 * module documents -CertificateThumbprint as Windows-only (the certificate must
 * sit in the Windows user certificate store), so this mode works on a Windows
 * host only. A Linux or macOS host would need certificate-file based auth
 * (-CertificateFilePath / -Certificate), which this model does not implement.
 * Omit both to fall back to the ExchangeOnlineManagement module's own
 * interactive/cached sign-in, which is fine at a workstation but will block a
 * scheduled run waiting for a human. App-only is supported for role-group reads
 * and writes but NOT for the eDiscovery cmdlets; see EdiscoveryAuthSupport.
 */
export const PurviewGlobalArgsSchema = z.object({
  organization: z
    .string()
    .describe(
      "Tenant organization domain, e.g. contoso.onmicrosoft.com",
    ),
  appId: z
    .string()
    .optional()
    .describe(
      "Entra application (client) id for app-only auth. Requires the Exchange.ManageAsApp app role and a directory role such as Compliance Administrator.",
    ),
  certificateThumbprint: z
    .string()
    .optional()
    .describe(
      "Thumbprint of a certificate in the Windows user certificate store, paired with appId for unattended app-only auth. -CertificateThumbprint is Windows-only; this model has no certificate-file option for Linux or macOS hosts.",
    ),
  userPrincipalName: z
    .string()
    .optional()
    .describe(
      "UPN used for interactive sign-in when appId/certificateThumbprint are not supplied.",
    ),
});

export type PurviewGlobalArgs = z.infer<typeof PurviewGlobalArgsSchema>;

/** The slice of the swamp method context the Purview models use. */
export interface PurviewMethodContext {
  globalArgs: PurviewGlobalArgs;
  // Only `info` is declared on purpose: swamp does not render warning-level
  // output without -v, so a safety message logged at warn is invisible in a
  // normal run. Everything that must be seen goes through info.
  logger: {
    info: (msg: string, props?: Record<string, unknown>) => void;
  };
  writeResource: (
    spec: string,
    name: string,
    data: Record<string, unknown>,
  ) => Promise<unknown>;
  /** This model instance's definition; its name keys readModelData. */
  definition?: { name: string };
  /** Latest data of a model, used to find records a full sweep no longer sees. */
  readModelData?: (
    modelName: string,
    specName?: string,
  ) => Promise<Array<{ name: string; specName?: string }>>;
  /** Delete every version of one of this model's data instances. */
  deleteResource?: (instanceName: string) => Promise<void>;
}

/**
 * Delete this model's `spec` records whose instance name is not in `keep`.
 *
 * Called only after a read that enumerates the whole set authoritatively (every
 * role group, every case admin, every case), so a record left behind can only
 * describe something that no longer exists — a removed case admin left in place
 * would still read as one. Returns the names deleted. A context without the
 * data APIs (a bare test double) prunes nothing.
 *
 * @param context - the method context
 * @param spec - the resource spec to prune
 * @param keep - instance names written by this run
 */
export async function pruneStale(
  context: PurviewMethodContext,
  spec: string,
  keep: Iterable<string>,
): Promise<string[]> {
  if (
    !context.readModelData || !context.deleteResource || !context.definition
  ) {
    return [];
  }
  const keepSet = new Set(keep);
  const existing = await context.readModelData(context.definition.name, spec);
  const stale = [
    ...new Set(
      existing
        .filter((r) => (r.specName ?? spec) === spec && !keepSet.has(r.name))
        .map((r) => r.name),
    ),
  ];
  for (const name of stale) await context.deleteResource(name);
  if (stale.length > 0) {
    context.logger.info(
      "Removed {count} stale {spec} record(s) no longer present: {names}",
      { count: stale.length, spec, names: stale.join(", ") },
    );
  }
  return stale;
}

/** True when the session will connect app-only (certificate) rather than delegated. */
export function isAppOnly(g: PurviewGlobalArgs): boolean {
  return Boolean(g.appId && g.certificateThumbprint);
}

/**
 * Human-readable credential mode for entry logs: app-only (certificate) or
 * delegated (interactive operator sign-in).
 */
export function authMode(g: PurviewGlobalArgs): string {
  return isAppOnly(g) ? "app-only certificate" : "delegated";
}

/**
 * Build the `pwsh-available` pre-flight check: PowerShell and the
 * ExchangeOnlineManagement module must be installed before any method opens a
 * Purview session.
 *
 * @param appliesTo - the methods the check gates
 */
export function pwshAvailableCheck(appliesTo: string[]) {
  return {
    description:
      "Verify PowerShell and the ExchangeOnlineManagement module are present before attempting a Purview session.",
    labels: ["live"],
    appliesTo,
    execute: async (
      _context: unknown,
    ): Promise<{ pass: boolean; errors?: string[] }> => {
      try {
        // swamp-quality-ignore deno-command: probes the pwsh + ExchangeOnlineManagement install this extension exists to drive
        const cmd = new Deno.Command("pwsh", {
          args: [
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "if (Get-Module -ListAvailable ExchangeOnlineManagement) { 'ok' } else { throw 'missing' }",
          ],
          stdout: "piped",
          stderr: "piped",
        });
        const { code } = await cmd.output();
        if (code !== 0) {
          return {
            pass: false,
            errors: [
              "ExchangeOnlineManagement module not installed. Run: Install-Module ExchangeOnlineManagement -Scope CurrentUser",
            ],
          };
        }
        return { pass: true };
      } catch (err) {
        return {
          pass: false,
          errors: [`PowerShell (pwsh) not available: ${String(err)}`],
        };
      }
    },
  };
}

/**
 * Microsoft support status of the eDiscovery cmdlets for this credential mode.
 *
 * Role-group cmdlets (Get-RoleGroup, Get-RoleGroupMember, Add-/Remove-
 * RoleGroupMember) are ordinary RBAC cmdlets and remain supported app-only. The
 * eDiscovery cmdlets — Get-eDiscoveryCaseAdmin, Get-ComplianceCase, the
 * CaseHold* and ComplianceSearch* families — are not. Microsoft documents
 * app-only auth for eDiscovery cmdlets in Security & Compliance PowerShell as
 * unsupported, and its certificate setup steps as "best-effort guidance for
 * existing automations":
 * https://learn.microsoft.com/powershell/exchange/app-only-auth-powershell-v2
 * https://learn.microsoft.com/purview/edisc-permissions
 * They may keep working, or start failing with an opaque remote error, without
 * notice. Delegated sign-in is the supported path.
 */
export type EdiscoveryAuthSupport = "supported" | "best-effort";

export function ediscoveryAuthSupport(
  g: PurviewGlobalArgs,
): EdiscoveryAuthSupport {
  return isAppOnly(g) ? "best-effort" : "supported";
}

/**
 * Log a notice when an eDiscovery cmdlet is about to run app-only, and return
 * the support status so callers can record it alongside their output. Logged
 * at info, not warn: swamp hides warning-level output unless run with -v.
 */
export function warnIfAppOnlyEdiscovery(
  g: PurviewGlobalArgs,
  logger: { info: (msg: string, props?: Record<string, unknown>) => void },
  cmdlets: string,
): EdiscoveryAuthSupport {
  const support = ediscoveryAuthSupport(g);
  if (support === "best-effort") {
    logger.info(
      "{cmdlets} running with app-only (certificate) auth, which Microsoft documents as unsupported for eDiscovery cmdlets; results are best-effort. Use delegated sign-in (userPrincipalName) for a supported run.",
      { cmdlets },
    );
  }
  return support;
}

/**
 * A failed pwshJson run. `connected` records whether the script got past its
 * Connect-* line, which is what separates "the eDiscovery cmdlet failed" from
 * "pwsh, the module, the certificate or the sign-in failed".
 */
export class PurviewPwshError extends Error {
  constructor(
    message: string,
    readonly connected: boolean,
    readonly exitCode: number,
  ) {
    super(message);
    this.name = "PurviewPwshError";
  }
}

/**
 * Re-express a failure from an eDiscovery cmdlet run app-only so the likely
 * cause is visible, instead of surfacing only the module's raw remote error.
 *
 * The hint is added only when the session actually connected and the failure
 * came afterwards. A missing pwsh, an Import-Module failure, a certificate that
 * is not in the store or a 401 from Connect-* happen before any eDiscovery
 * cmdlet runs, so blaming the app-only support status for them would send the
 * reader the wrong way; those pass through unchanged, as do delegated failures.
 * A string error is treated as post-connect because the only strings passed
 * here are error records captured inside the connected script body.
 */
export function explainEdiscoveryFailure(
  g: PurviewGlobalArgs,
  cmdlets: string,
  err: unknown,
): Error {
  const original = err instanceof Error ? err : new Error(String(err));
  if (!isAppOnly(g)) return original;
  const afterConnect = typeof err === "string" ||
    (err instanceof PurviewPwshError && err.connected);
  if (!afterConnect) return original;
  return new Error(
    `${cmdlets} failed under app-only (certificate) auth after a successful ` +
      `connect. Microsoft documents app-only auth for eDiscovery cmdlets in ` +
      `Security & Compliance PowerShell as unsupported, so this may be the ` +
      `cause rather than a permission gap. Its best-effort setup for existing ` +
      `automations needs the app's service principal registered with ` +
      `New-ServicePrincipal, that service principal made a member of the ` +
      `eDiscoveryManager role group, ExchangeOnlineManagement 3.10.1 or later, ` +
      `and Connect-IPPSSession -EnableSearchOnlySession ` +
      `(https://learn.microsoft.com/purview/edisc-permissions). The supported ` +
      `path is to re-run with userPrincipalName (delegated sign-in) instead of ` +
      `appId + certificateThumbprint. Underlying error: ${original.message}`,
    { cause: original },
  );
}

const BEGIN = "<<<SWAMP_JSON_BEGIN>>>";
const END = "<<<SWAMP_JSON_END>>>";
const CONNECTED = "<<<SWAMP_PV_CONNECTED>>>";

/**
 * Lines on stderr that are error records. pwsh -File sends only the error
 * stream to stderr (warnings, verbose and host output go to stdout), so any
 * non-blank stderr line is an error record unless it carries one of the
 * stream prefixes some hosts redirect there anyway.
 */
function stderrErrorLines(stderr: string): string[] {
  return stderr
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !/^(WARNING|VERBOSE|DEBUG|INFO):/i.test(l));
}

/**
 * Which of the three mutually exclusive PowerShell endpoints a body needs.
 *
 * These are genuinely three separate services that happen to share a module,
 * and a cmdlet available in one is absent from the others:
 *
 * - `compliance` — role groups, cases, hold policies. Connect-ExchangeOnline
 *   pointed at ps.compliance.protection.outlook.com.
 * - `searchOnly` — a compliance session opened with Connect-IPPSSession
 *   -EnableSearchOnlySession. Start-ComplianceSearch (and the other search
 *   actions) require it; the ordinary search cmdlets (Get-, New- and
 *   Set-ComplianceSearch) run in it too, which is why runComplianceSearch
 *   sends its whole create-start-poll body through this one session.
 * - `exchange` — the real Exchange Online endpoint. Required for
 *   Search-UnifiedAuditLog, Get-Mailbox and Get-MailboxFolderStatistics, none
 *   of which exist in a compliance session. Omitting -ConnectionUri is what
 *   distinguishes it: passing the compliance URI silently yields a session in
 *   which Search-UnifiedAuditLog is simply not a recognised command.
 */
export type PurviewSession = "compliance" | "searchOnly" | "exchange";

/**
 * Build the Connect-* preamble. Certificate app-only auth is preferred; the
 * interactive branch exists so the same model works at a workstation before an
 * app registration is in place.
 */
function connectBlock(
  g: PurviewGlobalArgs,
  mode: PurviewSession = "compliance",
): string {
  // Compliance SEARCH execution requires a different session type than
  // everything else. Start-ComplianceSearch refuses to run in an ordinary
  // compliance session with "Please close the current PowerShell session and
  // open a new session using Connect-IPPSSession with the
  // -EnableSearchOnlySession flag" — that flag exists only on
  // Connect-IPPSSession, not Connect-ExchangeOnline. Role-group reads and hold
  // management, conversely, are NOT available in a search-only session, so the
  // two modes cannot be collapsed into one.
  if (mode === "searchOnly") {
    const upnS = g.userPrincipalName
      ? `-UserPrincipalName $env:SWAMP_PV_UPN `
      : "";
    if (g.appId && g.certificateThumbprint) {
      return `Connect-IPPSSession -AppId $env:SWAMP_PV_APPID ` +
        `-CertificateThumbprint $env:SWAMP_PV_THUMB ` +
        `-Organization $env:SWAMP_PV_ORG -EnableSearchOnlySession ` +
        `-ShowBanner:$false -ErrorAction Stop`;
    }
    return `Connect-IPPSSession ${upnS}-Organization $env:SWAMP_PV_ORG ` +
      `-EnableSearchOnlySession -ShowBanner:$false -ErrorAction Stop`;
  }

  // The exchange mode deliberately omits -ConnectionUri so the module resolves
  // its own Exchange Online endpoint.
  const common = mode === "exchange"
    ? `-ShowBanner:$false -ErrorAction Stop`
    : `-ConnectionUri "https://ps.compliance.protection.outlook.com/powershell-liveid/" ` +
      `-AzureADAuthorizationEndpointUri "https://login.microsoftonline.com/organizations" ` +
      `-ShowBanner:$false -ErrorAction Stop`;

  if (g.appId && g.certificateThumbprint) {
    return `Connect-ExchangeOnline -AppId $env:SWAMP_PV_APPID ` +
      `-CertificateThumbprint $env:SWAMP_PV_THUMB ` +
      `-Organization $env:SWAMP_PV_ORG ${common}`;
  }
  const upn = g.userPrincipalName
    ? `-UserPrincipalName $env:SWAMP_PV_UPN `
    : "";
  return `Connect-ExchangeOnline ${upn}-Organization $env:SWAMP_PV_ORG ${common}`;
}

/**
 * Run a PowerShell body against a connected Security & Compliance session and
 * return whatever it emitted between the JSON markers.
 *
 * The body is written to a temp file rather than passed via -Command so that
 * nothing about the query lands in process arguments, and all identity values
 * travel via environment variables for the same reason. Markers are used
 * because the module writes assorted warnings to stdout that would otherwise
 * corrupt the JSON.
 */
export async function pwshJson(
  g: PurviewGlobalArgs,
  body: string,
  params: Record<string, unknown> = {},
  mode: PurviewSession = "compliance",
): Promise<unknown> {
  const dir = await Deno.makeTempDir({ prefix: "swamp-purview-" });
  const scriptPath = `${dir}/run.ps1`;
  const paramsPath = `${dir}/params.json`;

  // Parameters travel as a JSON file, never interpolated into the script text,
  // so a principal name containing quotes cannot alter the command.
  await Deno.writeTextFile(paramsPath, JSON.stringify(params));

  const script = `
$ErrorActionPreference = 'Stop'
Import-Module ExchangeOnlineManagement -ErrorAction Stop
$P = Get-Content -Raw -Path $env:SWAMP_PV_PARAMS | ConvertFrom-Json
${connectBlock(g, mode)}
Write-Output "${CONNECTED}"
try {
${body}
} finally {
  try { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue } catch {}
}
`;
  await Deno.writeTextFile(scriptPath, script);

  const env: Record<string, string> = {
    SWAMP_PV_ORG: g.organization,
    SWAMP_PV_PARAMS: paramsPath,
  };
  if (g.appId) env.SWAMP_PV_APPID = g.appId;
  if (g.certificateThumbprint) env.SWAMP_PV_THUMB = g.certificateThumbprint;
  if (g.userPrincipalName) env.SWAMP_PV_UPN = g.userPrincipalName;

  try {
    // swamp-quality-ignore deno-command: runs the Security & Compliance / Exchange Online PowerShell session this extension exists to wrap
    const cmd = new Deno.Command("pwsh", {
      args: ["-NoProfile", "-File", scriptPath],
      env,
      stdout: "piped",
      stderr: "piped",
    });
    const { code, stdout, stderr } = await cmd.output();
    const out = new TextDecoder().decode(stdout);
    const err = new TextDecoder().decode(stderr);

    const connected = out.includes(CONNECTED);

    // A script-level $ErrorActionPreference='Stop' does not reach functions
    // inside the ExchangeOnlineManagement module, so a remote non-terminating
    // error can still let the script print an empty "[]" between the markers
    // and exit. Treat a non-zero exit or any error record on stderr as a
    // failure rather than trusting that payload: an empty list here reads as
    // "no admins" or "no cases", which is the wrong answer stated confidently.
    const errorLines = stderrErrorLines(err);
    if (code !== 0 || errorLines.length > 0) {
      throw new PurviewPwshError(
        `Purview PowerShell failed (exit ${code}${
          errorLines.length ? ", error records on stderr" : ""
        }${connected ? ", after connect" : ", before connect completed"}). ` +
          `stderr: ${err.slice(0, 600) || "(empty)"}`,
        connected,
        code,
      );
    }

    const start = out.indexOf(BEGIN);
    const stop = out.indexOf(END);
    if (start === -1 || stop === -1) {
      throw new PurviewPwshError(
        `Purview PowerShell returned no JSON payload (exit ${code}). ` +
          `stderr: ${err.slice(0, 600) || "(empty)"} stdout: ${
            out.slice(0, 600) || "(empty)"
          }`,
        connected,
        code,
      );
    }
    const payload = out.slice(start + BEGIN.length, stop).trim();
    return payload ? JSON.parse(payload) : null;
  } finally {
    await Deno.remove(dir, { recursive: true }).catch(() => {});
  }
}

/** Wrap a PowerShell expression so its output is emitted as marked JSON. */
export function emitJson(expr: string, depth = 6): string {
  return `  Write-Output "${BEGIN}"
  ${expr} | ConvertTo-Json -Depth ${depth} -AsArray
  Write-Output "${END}"`;
}

/**
 * The management roles that actually confer eDiscovery capability. Membership
 * in a role group is only meaningful in terms of which of these it carries —
 * notably Export and RMS Decrypt, which decide whether a principal can get
 * evidence out of the tenant rather than merely search for it.
 */
export const EDISCOVERY_ROLES = [
  "Case Management",
  "Compliance Search",
  "Hold",
  "Search And Purge",
  "Preview",
  "Review",
  "Export",
  "RMS Decrypt",
  "Custodian",
  "Communication",
  "Manage Review Set Tags",
] as const;

/** The subset that represents evidence egress rather than search. */
export const EGRESS_ROLES = ["Export", "RMS Decrypt", "Preview"] as const;

export function sanitizeInstanceName(name: string): string {
  return name.replace(/[^a-zA-Z0-9._-]/g, "-").slice(0, 120);
}

/**
 * Acquire a Microsoft Graph token from the active `az login` session. Note the
 * asymmetry with the compliance endpoint: az-minted tokens are rejected by
 * ps.compliance.protection.outlook.com but work fine against Graph, so
 * directory *reads* can use the az session even though the Purview session
 * cannot.
 */
/** Acquire a Graph bearer token from the operator's az session. */
export async function graphToken(): Promise<string> {
  // swamp-quality-ignore deno-command: Graph directory reads reuse the operator's az session; the extension carries no Graph credential of its own
  const cmd = new Deno.Command("az", {
    args: [
      "account",
      "get-access-token",
      "--resource",
      "https://graph.microsoft.com",
      "--output",
      "json",
    ],
    stdout: "piped",
    stderr: "piped",
  });
  const { code, stdout, stderr } = await cmd.output();
  if (code !== 0) {
    throw new Error(
      `Could not acquire a Graph token from the az session: ${
        new TextDecoder().decode(stderr)
      }`,
    );
  }
  let parsed: { accessToken?: string };
  try {
    parsed = JSON.parse(new TextDecoder().decode(stdout)) as {
      accessToken?: string;
    };
  } catch {
    throw new Error("az get-access-token returned output that is not JSON");
  }
  if (!parsed.accessToken) {
    throw new Error("az returned no Graph access token");
  }
  return parsed.accessToken;
}

export interface ResolvedPrincipal {
  input: string;
  id: string;
  displayName: string;
  userPrincipalName: string;
  /** Exchange alias; an Exchange object Name often carries it after a rename. */
  mailNickname?: string;
  /** Primary SMTP address, which can differ from the UPN. */
  mail?: string;
  /**
   * Every SMTP address on the account (proxyAddresses with the smtp: prefix
   * removed), lower-case. A role-group member's PrimarySmtpAddress is one of
   * these even when it is neither the UPN nor `mail`.
   */
  smtpAddresses?: string[];
}

/** Lower-cased SMTP addresses from a Graph proxyAddresses array. */
function smtpAddressesOf(proxy: unknown): string[] {
  if (!Array.isArray(proxy)) return [];
  return proxy
    .map((a) => String(a ?? ""))
    .filter((a) => /^smtp:/i.test(a))
    .map((a) => a.slice(5).trim().toLowerCase())
    .filter(Boolean);
}

/** The user fields resolvePrincipal selects from Graph. */
interface GraphUser {
  id: string;
  displayName?: string | null;
  userPrincipalName?: string | null;
  mailNickname?: string | null;
  mail?: string | null;
  proxyAddresses?: string[] | null;
}

function toResolved(input: string, u: GraphUser): ResolvedPrincipal {
  return {
    input,
    id: u.id,
    displayName: u.displayName ?? input,
    userPrincipalName: u.userPrincipalName ?? "",
    mailNickname: u.mailNickname ?? undefined,
    mail: u.mail ?? undefined,
    smtpAddresses: smtpAddressesOf(u.proxyAddresses),
  };
}

/**
 * Resolve a UPN, object id, or display name to a directory principal.
 *
 * This is required rather than optional. Whether Get-RoleGroupMember in a
 * Security & Compliance session populates ExternalDirectoryObjectId,
 * WindowsLiveID and PrimarySmtpAddress is not documented, and sessions have
 * been seen to return only a display name. Resolving the caller's input to an
 * object id, every address and the display name lets matchUserMember use
 * whichever of those the session actually returns: with only names, a UPN
 * supplied by a caller could never match role-group membership directly. Without this translation the audit reports "no access" for a
 * principal that in fact holds full export rights, which is a silent false
 * negative and the most dangerous way for a permission audit to be wrong.
 *
 * The direct lookup (UPN or object id) falls back to a display-name search
 * only on HTTP 404; any other failure (401, 403, 429 after retries, 5xx) is
 * thrown with its status. A display name that matches more than one user is
 * refused rather than resolved to the first hit.
 *
 * Throws when a principal cannot be resolved. Refusing to answer is correct
 * here: reporting an unverified principal as having no access would be worse
 * than failing.
 *
 * @param input - UPN, object id or display name
 * @param token - a Graph token already acquired this run; one is fetched from
 *   the az session when omitted
 */
export async function resolvePrincipal(
  input: string,
  token?: string,
): Promise<ResolvedPrincipal> {
  token ??= await graphToken();
  const headers = { Authorization: `Bearer ${token}` };
  const select =
    "$select=id,displayName,userPrincipalName,mailNickname,mail,proxyAddresses";

  // Direct lookup handles both UPN and object id.
  const direct = await graphGet(
    `https://graph.microsoft.com/v1.0/users/${
      encodeURIComponent(input)
    }?${select}`,
    headers,
  );
  if (direct.ok) {
    const u = await direct.json() as GraphUser;
    return toResolved(input, u);
  }
  if (direct.status !== 404) {
    // An auth, throttle or server failure is not "no such user": surface it
    // rather than fall through to a name search that would mask it.
    throw new Error(
      `Graph user lookup for '${input}' failed: HTTP ${direct.status} ${
        (await direct.text()).slice(0, 300)
      }`,
    );
  }
  await direct.body?.cancel();

  // Only a 404 falls back to a display-name match, so callers may pass either
  // form.
  const filter = encodeURIComponent(
    `displayName eq '${input.replace(/'/g, "''")}'`,
  );
  const byName = await graphGet(
    `https://graph.microsoft.com/v1.0/users?$filter=${filter}&${select}&$top=2`,
    headers,
  );
  if (!byName.ok) {
    throw new Error(
      `Graph display-name search for '${input}' failed: HTTP ${byName.status} ${
        (await byName.text()).slice(0, 300)
      }`,
    );
  }
  const body = await byName.json() as { value?: GraphUser[] };
  const hits = body.value ?? [];
  if (hits.length > 1) {
    throw new Error(
      `Display name '${input}' matches more than one user. Pass a ` +
        `userPrincipalName or object id so the audit describes the right person.`,
    );
  }
  if (hits.length === 1) return toResolved(input, hits[0]);

  throw new Error(
    `Could not resolve principal '${input}' to a directory object. ` +
      `Refusing to report eDiscovery access for an unverified principal, ` +
      `because an unresolved name would otherwise be indistinguishable from ` +
      `a principal that genuinely holds no access.`,
  );
}

/**
 * PowerShell functions placeCustodianHold uses to decide whether an existing
 * hold covers the requested mailboxes.
 * `Compare-HoldLocations $wantSets $locs $resolved` returns `same`,
 * `different` or `unverified`, and sets `$script:HoldCompareReason` to why an
 * `unverified` result could not be decided.
 *
 * - `$wantSets` holds one alias set per requested mailbox: the address the
 *   caller passed plus, when Graph resolution worked, its UPN, `mail` and
 *   every proxy SMTP address. `$resolved` says whether that resolution
 *   succeeded for every mailbox.
 * - Alias sets that share any normalised id are merged first, so one custodian
 *   given twice (by UPN and by SMTP, or in two letter cases) counts once.
 * - Each location yields normalised ids (trimmed, lower-cased, `smtp:`
 *   removed). A string location is its own id. For an object location, the ids
 *   are its PrimarySmtpAddress, Name, ImmutableIdentity and DisplayName; the
 *   object's own string form (`@{Name=...}`) is never used.
 * - A location counts as an address only if one of its ids matches
 *   `^[^@\s{]+@[^@\s]+$`.
 * - The comparison is decided in this order:
 *   1. No requested mailboxes (`no-request`) or no locations, because the
 *      policy has not distributed yet (`no-locations`): `unverified`.
 *   2. The location count differs from the number of merged mailboxes:
 *      `different` when the aliases were resolved, or when fewer mailboxes
 *      were requested than the hold has locations (merging can only shrink
 *      the request, never grow it). Otherwise `unverified`
 *      (`aliases-unresolved`): unresolved, one custodian given by UPN and by
 *      SMTP still counts twice.
 *   3. Every merged mailbox matches some location id: `same`.
 *   4. Some location is not an address (`not-addresses`), or the aliases were
 *      not resolved (`aliases-unresolved`; a UPN can differ from the primary
 *      SMTP address Purview reports): `unverified`.
 *   5. Anything else is a provable mismatch: `different`.
 *
 * Exported so a test can run it in a real PowerShell when one is available.
 */
export const HOLD_LOCATION_PS = `function ConvertTo-HoldId($v) {
    if ($null -eq $v) { return $null }
    $n = (([string]$v).Trim() -replace '^(?i)smtp:', '').ToLowerInvariant()
    if ($n) { return $n }
    return $null
  }
  function Get-LocationIdSet($l) {
    $cands = @()
    if ($l -is [string]) {
      $cands += $l
    } else {
      foreach ($p in 'PrimarySmtpAddress', 'Name', 'ImmutableIdentity', 'DisplayName') {
        if ($l.PSObject.Properties[$p] -and $l.$p) { $cands += [string]$l.$p }
      }
    }
    return ,@($cands | ForEach-Object { ConvertTo-HoldId $_ } | Where-Object { $_ } | Sort-Object -Unique)
  }
  function Merge-AliasSets($sets) {
    $merged = @()
    foreach ($set in @($sets)) { $merged += ,@($set) }
    do {
      $changed = $false
      $out = @()
      foreach ($set in $merged) {
        $hit = -1
        for ($k = 0; $k -lt $out.Count; $k++) {
          if (@($out[$k] | Where-Object { $set -contains $_ }).Count -gt 0) { $hit = $k; break }
        }
        if ($hit -lt 0) { $out += ,@($set) } else {
          $out[$hit] = @(@($out[$hit]) + @($set) | Sort-Object -Unique)
          $changed = $true
        }
      }
      $merged = $out
    } while ($changed)
    return ,$merged
  }
  function Compare-HoldLocations($wantSets, $locs, [bool]$resolved) {
    $script:HoldCompareReason = $null
    $sets = @()
    foreach ($ws in @($wantSets)) {
      $norm = @(@($ws) | ForEach-Object { ConvertTo-HoldId $_ } | Where-Object { $_ } | Sort-Object -Unique)
      if ($norm.Count -gt 0) { $sets += ,$norm }
    }
    if ($sets.Count -eq 0) { $script:HoldCompareReason = 'no-request'; return 'unverified' }
    $sets = Merge-AliasSets $sets
    $locList = @(@($locs) | Where-Object { $null -ne $_ -and -not ($_ -is [string] -and -not $_.Trim()) })
    if ($locList.Count -eq 0) { $script:HoldCompareReason = 'no-locations'; return 'unverified' }
    if ($locList.Count -ne $sets.Count) {
      if ($resolved -or $sets.Count -lt $locList.Count) { return 'different' }
      $script:HoldCompareReason = 'aliases-unresolved'
      return 'unverified'
    }
    $allIds = @()
    $allAddresses = $true
    foreach ($l in $locList) {
      $ids = Get-LocationIdSet $l
      $allIds += $ids
      if (@($ids | Where-Object { $_ -match '^[^@\\s{]+@[^@\\s]+$' }).Count -eq 0) { $allAddresses = $false }
    }
    $unmatched = @($sets | Where-Object { $set = $_; @($set | Where-Object { $allIds -contains $_ }).Count -eq 0 })
    if ($unmatched.Count -eq 0) { return 'same' }
    if (-not $allAddresses) { $script:HoldCompareReason = 'not-addresses'; return 'unverified' }
    if (-not $resolved) { $script:HoldCompareReason = 'aliases-unresolved'; return 'unverified' }
    return 'different'
  }`;

/** The only host a Graph bearer token is ever sent to. */
const GRAPH_ORIGIN = "https://graph.microsoft.com";

/**
 * Retry policy for the read-only Graph calls below. `sleep` is a seam so tests
 * run without real delays.
 */
export const graphRetryPolicy = {
  maxRetries: 3,
  baseDelayMs: 1000,
  maxDelayMs: 60000,
  timeoutMs: 30000,
  sleep: (ms: number): Promise<void> =>
    new Promise((resolve) => setTimeout(resolve, ms)),
};

/**
 * GET a Graph URL with the bearer token, after checking it is an https URL on
 * graph.microsoft.com. Retries 429 and 5xx (these are idempotent reads),
 * honouring Retry-After, and applies a per-request timeout.
 *
 * @param url - full Graph URL, including server-supplied nextLinks
 * @param headers - request headers carrying the bearer token
 */
export async function graphGet(
  url: string,
  headers: Record<string, string>,
): Promise<Response> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error("Graph link is not a valid URL");
  }
  if (parsed.origin !== GRAPH_ORIGIN) {
    throw new Error(
      `Refusing to send the Graph token to ${parsed.origin}: links must stay on ${GRAPH_ORIGIN}`,
    );
  }
  for (let attempt = 0;; attempt++) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), graphRetryPolicy.timeoutMs);
    let resp: Response;
    try {
      resp = await fetch(url, { headers, signal: ctrl.signal });
    } finally {
      clearTimeout(timer);
    }
    const transient = resp.status === 429 || resp.status >= 500;
    if (!transient || attempt >= graphRetryPolicy.maxRetries) return resp;
    let ms = graphRetryPolicy.baseDelayMs * 2 ** attempt;
    const ra = resp.headers.get("retry-after");
    if (ra) {
      const secs = Number(ra);
      if (Number.isFinite(secs)) ms = secs * 1000;
      else if (!Number.isNaN(Date.parse(ra))) {
        ms = Math.max(0, Date.parse(ra) - Date.now());
      }
    }
    await resp.body?.cancel();
    await graphRetryPolicy.sleep(Math.min(ms, graphRetryPolicy.maxDelayMs));
  }
}

/** Object ids and display names of the groups a user belongs to. */
export interface TransitiveGroups {
  ids: Set<string>;
  names: Set<string>;
}

/**
 * Every group a user belongs to, directly or through nesting, via Graph
 * transitiveMemberOf — by object id and by display name. Role-group membership
 * in Purview can be granted through a mail-enabled security group, and
 * Get-RoleGroupMember lists only the group, so matching the user's own name
 * against it misses the grant. Ids are what a role-group member is matched on
 * when the compliance session supplies one; names are the fallback.
 *
 * Throws on any Graph failure rather than returning a partial set: a missing
 * page would read as "not a member", the same false negative this exists to
 * prevent.
 *
 * @param userId - directory object id of the user
 * @returns the ids (lower-case) and display names of all transitive groups
 */
export async function transitiveGroups(
  userId: string,
): Promise<TransitiveGroups> {
  const token = await graphToken();
  const headers = { Authorization: `Bearer ${token}` };
  const ids = new Set<string>();
  const names = new Set<string>();
  let next: string | undefined = `https://graph.microsoft.com/v1.0/users/${
    encodeURIComponent(userId)
  }/transitiveMemberOf?$select=id,displayName&$top=999`;
  while (next) {
    // graphGet refuses any nextLink that leaves graph.microsoft.com, so the
    // bearer token is never sent elsewhere, and retries 429 and 5xx.
    const resp: Response = await graphGet(next, headers);
    if (!resp.ok) {
      throw new Error(
        `Graph transitiveMemberOf failed: ${resp.status} ${
          (await resp.text()).slice(0, 300)
        }`,
      );
    }
    const body = await resp.json() as {
      value?: Array<{ id?: string | null; displayName?: string | null }>;
      "@odata.nextLink"?: string;
    };
    if (!Array.isArray(body.value)) {
      throw new Error("Graph transitiveMemberOf returned no value array");
    }
    for (const g of body.value) {
      if (g.id) ids.add(g.id.toLowerCase());
      if (g.displayName) names.add(g.displayName);
    }
    next = body["@odata.nextLink"];
  }
  return { ids, names };
}

/**
 * One role-group member as read from Get-RoleGroupMember. The identifier
 * fields are selected defensively: a Security & Compliance session has been
 * seen to return them empty, in which case only `name` is usable.
 */
export interface RoleGroupMember {
  name: string;
  objectId?: string | null;
  upn?: string | null;
  smtp?: string | null;
  isGroup?: boolean;
}

/** How a principal was matched to a role-group member, if at all. */
export type MatchBasis = "objectId" | "upn" | "name";

/**
 * Normalize a display name for comparison: lower-case, trimmed, with a
 * trailing "(Shared)" / "(Archive)" / "(Group)" qualifier removed. Graph shows
 * a shared mailbox as "Alice Example (Shared)" where the role group stores
 * plain "Alice Example".
 */
export function normName(s: string): string {
  return s.toLowerCase().replace(/\s*\((shared|archive|group)\)\s*$/i, "")
    .trim();
}

/**
 * Match a resolved principal against one user member of a role group, by the
 * strongest identifier the member carries: object id, then UPN or SMTP
 * address, then display name or alias. Returns the basis of a match, or null.
 * `identified` says whether the member carried any directory identifier — when
 * it did not, a non-match rests on names alone and may be a rename.
 *
 * Works whether or not the session populates the identifier fields, member by
 * member: a populated ExternalDirectoryObjectId decides the match on its own
 * (a same-named different account is not a match); otherwise a populated
 * WindowsLiveID or PrimarySmtpAddress is compared with the principal's UPN,
 * `mail` and every proxy SMTP address (basis "upn" covers all of these); only
 * a member with neither falls back to display name or alias. Blank, null and
 * whitespace-only fields count as absent.
 *
 * @param p - the principal, resolved through Graph
 * @param m - one member from Get-RoleGroupMember
 */
export function matchUserMember(
  p: ResolvedPrincipal,
  m: RoleGroupMember,
): { basis: MatchBasis | null; identified: boolean } {
  const oid = (m.objectId ?? "").trim().toLowerCase();
  if (oid) {
    return {
      basis: oid === p.id.toLowerCase() ? "objectId" : null,
      identified: true,
    };
  }
  const addrs = [m.upn, m.smtp].map((a) => (a ?? "").trim().toLowerCase())
    .filter(Boolean);
  if (addrs.length > 0) {
    const mine = new Set(
      [p.userPrincipalName, p.mail, ...(p.smtpAddresses ?? [])]
        .map((a) => (a ?? "").trim().toLowerCase())
        .filter(Boolean),
    );
    return {
      basis: addrs.some((a) => mine.has(a)) ? "upn" : null,
      identified: true,
    };
  }
  const n = normName(m.name ?? "");
  const hit = n !== "" && (
    n === normName(p.displayName) ||
    (p.mailNickname ? n === p.mailNickname.toLowerCase() : false)
  );
  return { basis: hit ? "name" : null, identified: false };
}

/**
 * Match a nested group member of a role group against the principal's
 * transitive groups: by object id when the member carries one, else by name.
 *
 * @param groups - the principal's transitive groups
 * @param m - one group member from Get-RoleGroupMember
 */
export function matchGroupMember(
  groups: TransitiveGroups,
  m: RoleGroupMember,
): { basis: MatchBasis | null; identified: boolean } {
  const oid = (m.objectId ?? "").trim().toLowerCase();
  if (oid) {
    return { basis: groups.ids.has(oid) ? "objectId" : null, identified: true };
  }
  const n = normName(m.name ?? "");
  const hit = n !== "" && [...groups.names].some((g) => normName(g) === n);
  return { basis: hit ? "name" : null, identified: false };
}
