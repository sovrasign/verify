// Sovrasign Verify: what a verification report says, in plain words.
//
// The engine (SignPDF, compiled to WebAssembly) decides; this module only words its report:
// - identities in their long form ("Long (verifier, certificate)"): the
//   method, who vouched, the level by the evidence it rests on, "via Sovrasign" where trust rests
//   on us;
// - signing times: a device time is "not independently confirmed", bounded
//   below by the sign-in token's issue time and above by the first trusted timestamp after it (on
//   Free, the one document timestamp the service adds when the envelope ends).
//
// Every string in a report comes from the PDF, which anyone can write: this module returns plain
// strings and the page shows them with textContent only. No DOM here, so Node tests it
// (tools/verify-words.test.mjs).
//
// The words are in the visitor's language: l10n/verify_<lang>.arb through i18n.js `t`.

import { lang, t } from "./i18n.js";

/** The test identity provider of the engine (its private key is public): dev only. */
export const TEST_ISSUER = "https://mock-idp.signpdf.test";

const BIG = [
  ["https://accounts.google.com", "Google"],
  ["https://appleid.apple.com", "Apple"],
];

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const two = (n) => String(n).padStart(2, "0");

/** The viewer's time zone (an IANA name), or undefined for the browser's own. Tests set it. */
let viewerZone;

/** Show times in `zone` (an IANA name such as "America/Los_Angeles"); undefined: the browser's. */
export function useTimeZone(zone) {
  viewerZone = zone;
}

/** The parts of `d` in `zone`: numbers, and the zone's short English name ("PDT", "GMT+2"). */
function zoneParts(d, zone) {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: zone,
    year: "numeric",
    month: "numeric",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
    timeZoneName: "short",
  }).formatToParts(d);
  const get = (type) => parts.find((p) => p.type === type)?.value;
  return { y: +get("year"), m: +get("month"), d: +get("day"), h: +get("hour") % 24, min: +get("minute"), s: +get("second"), zone: get("timeZoneName") };
}

/**
 * A time as the viewer's clock shows it, with its zone's name, and the same instant in UTC as the
 * evidence states it: "29 Oct 2026, 23:04 PDT
 * (30 Oct, 06:04 UTC)"; in UTC itself only "3 Nov 2026, 14:02 UTC". With seconds: "14:02:11".
 * The input as is when it is no time.
 */
export function fmtTime(iso, { seconds = false, withUtc = true } = {}) {
  const d = new Date(iso);
  if (!iso || Number.isNaN(d.getTime())) return iso || t("time_unknown");
  // withUtc: false drops the UTC instant in brackets, for a short fact; the details keep it.
  if (!withUtc) return fmtTime(iso, { seconds }).replace(/ \([^()]*UTC\)$/, "");
  if (lang() !== "en") return fmtTimeIntl(d, seconds);
  const clock = (h, m, s) => `${two(h)}:${two(m)}${seconds ? `:${two(s)}` : ""}`;
  const utc = `${clock(d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds())} UTC`;
  const utcDay = `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]}`;
  let local;
  try {
    local = zoneParts(d, viewerZone);
  } catch (_) {
    local = null; // no Intl time zones: UTC only, as before
  }
  const sameAsUtc = !local || (local.y === d.getUTCFullYear() && local.m === d.getUTCMonth() + 1 && local.d === d.getUTCDate() && local.h === d.getUTCHours() && local.min === d.getUTCMinutes());
  if (sameAsUtc) return `${utcDay} ${d.getUTCFullYear()}, ${utc}`;
  const day = `${local.d} ${MONTHS[local.m - 1]}`;
  return `${day} ${local.y}, ${clock(local.h, local.min, local.s)} ${local.zone} (${day === utcDay ? "" : `${utcDay}, `}${utc})`;
}

/**
 * fmtTime in another language than English: the day and clock as that language writes them
 * (Intl), the zone's short name, and the same instant in UTC, as the English form does.
 */
function fmtTimeIntl(d, seconds) {
  const l = lang();
  const day = (zone) => new Intl.DateTimeFormat(l, { timeZone: zone, day: "numeric", month: "short", year: "numeric" }).format(d);
  const clock = (zone) =>
    new Intl.DateTimeFormat(l, { timeZone: zone, hour: "2-digit", minute: "2-digit", ...(seconds ? { second: "2-digit" } : {}), hourCycle: "h23" }).format(d);
  let local;
  try {
    local = zoneParts(d, viewerZone);
  } catch (_) {
    local = null;
  }
  const utc = `${clock("UTC")} UTC`;
  const sameDay = local && local.y === d.getUTCFullYear() && local.m === d.getUTCMonth() + 1 && local.d === d.getUTCDate();
  if (!local || (sameDay && local.h === d.getUTCHours() && local.min === d.getUTCMinutes())) return `${day("UTC")} ${utc}`;
  return `${day(viewerZone)} ${clock(viewerZone)} ${local.zone} (${sameDay ? "" : `${day("UTC")} `}${utc})`;
}

/** The local clock part of `2026-11-02T11:14:03+02:00`: "11:14". */
function localClock(local) {
  const m = /T(\d{2}):(\d{2})/.exec(local || "");
  return m ? `${m[1]}:${m[2]}` : "";
}

/**
 * Who a provider is, in words: the name the trust list gives it, else Google, Microsoft or Apple
 * by issuer, else the issuer's host.
 */
export function providerName(issuer, trust) {
  if (!issuer) return t("provider_unknown");
  const entry = (trust?.issuers || []).find((i) => i.issuer === issuer || templateMatches(i.issuer, issuer));
  if (entry?.name) return entry.name;
  for (const [iss, name] of BIG) if (iss === issuer) return name;
  if (/^https:\/\/login\.microsoftonline\.com\//.test(issuer)) return "Microsoft";
  try {
    return new URL(issuer).host;
  } catch {
    return issuer;
  }
}

// Microsoft's multi-tenant issuer in a trust list: `https://login.microsoftonline.com/{tenantid}/v2.0`.
function templateMatches(template, issuer) {
  if (!template.includes("{tenantid}")) return false;
  const [head, tail] = template.split("{tenantid}");
  return issuer.startsWith(head) && issuer.endsWith(tail) && issuer.length > head.length + tail.length;
}

/** The short name of an email-code provider: "Sovrasign email code" -> "Sovrasign". */
function codeSender(name) {
  return name.replace(/\s+email[- ]code$/i, "") || name;
}

/** Trust rests on us: the trust list names the provider as Sovrasign's own. */
export function isOurs(issuer, trust) {
  return /^sovrasign\b/i.test(providerName(issuer, trust));
}

// Assurance levels by the evidence they rest on; never a grade: the shared word
// list's level names (l10n/words.json checks verify:level_l1 to l5 against it).
const LEVELS = ["L1", "L2", "L3", "L4", "L5"];
const levelName = (level) => (LEVELS.includes(level) ? t(`level_${level.toLowerCase()}`) : "");

// Why an identity does not count, in words (verify_<lang>.arb why_*).
const TRUST_WHY = new Set([
  "unknown-issuer",
  "unknown-key",
  "untrusted-audience",
  "no-trusted-time",
  "no-trusted-time-unsigned",
  "outside-key-window",
  "distrusted-key",
  "algorithm-not-accepted",
  "insufficient-level",
  "insecure-dev",
  "workspace",
]);
const trustWhy = (code) => (TRUST_WHY.has(code) ? t(`why_${code.replaceAll("-", "_")}`) : t("why_other", { code }));

/**
 * What the person used with an email-code provider: the engine reads it from the sign-in itself
 * (`shown_by`: a code, a passkey, their account there, or not said). Without it, the trust list
 * names a provider that offers codes and passkeys. The level is the same for all of them.
 */
const SHOWN_BY = {
  code: { method: "m_email_code", evidence: "ev_email_code" },
  passkey: { method: "m_passkey", evidence: "ev_passkey" },
  account: { method: "m_account_session", evidence: "ev_own_account" },
  "not-specified": { method: "m_not_specified", evidence: "ev_not_specified" },
};
const shownBy = (basis) => SHOWN_BY[basis.shown_by] || { method: "m_code_or_passkey", evidence: "ev_code_or_passkey" };

/**
 * One piece of identity evidence in its long form. `email` is the address the
 * provider confirmed. `sent`: the preparer's revision, where the person sent the document and did
 * not sign it (bf-verify-preparer-account-session-line, Run 74). `approved`: an approval, which is
 * never called a signature (Run 78).
 */
export function evidenceText(basis, email, trust, sent = false, approved = false) {
  const seal = approved ? "_approval" : "";
  const who = email || t("address_unknown");
  const by = providerName(basis.issuer, trust);
  switch (basis.method) {
    case "email-code":
      return t(shownBy(basis).evidence, { email: who, service: codeSender(by), via: t("via_service", { service: codeSender(by) }) });
    case "account":
      return t(`ev_account${seal}`, { provider: by, email: who });
    case "organization":
      if (!["Google", "Microsoft", "Apple"].includes(by)) return t(`ev_org${seal}`, { org: by, email: who });
      return basis.organization
        ? t(`ev_org_big${seal}`, { provider: by, email: who, org: basis.organization })
        : t(`ev_account${seal}`, { provider: by, email: who });
    // Attested by the service's own provider, which the trust list names as its email code
    // ("Sovrasign email code"): the service's name only (t-sign-once follow-up, Run 73).
    case "phone":
      return t("ev_phone", { provider: codeSender(by) });
    // "Sign it myself" (founder, 2026-12-16): the account's own sign-in at the signing service.
    case "account-session":
      return t(sent ? "ev_account_session_sent" : `ev_account_session${seal}`, { service: codeSender(by), email: who });
    case "id-document":
      return t("ev_id", { provider: by });
    case "qualified":
      return t("ev_qualified", { provider: by });
    default:
      return `${basis.method} (${by})`;
  }
}

/** How a piece of evidence was made, in two or three words, for a signer's summary line. */
export function methodText(basis, trust) {
  const by = providerName(basis.issuer, trust);
  switch (basis.method) {
    case "email-code":
      return t(shownBy(basis).method);
    case "account":
    case "organization":
      return ["Google", "Microsoft", "Apple"].includes(by) ? t("m_provider", { provider: by }) : t("m_through", { provider: by });
    case "phone":
      return t("m_phone");
    case "account-session":
      return t("m_account_session");
    case "id-document":
      return t("m_id");
    case "qualified":
      return t("m_qualified");
    default:
      return basis.method || "";
  }
}

/**
 * Who approves and who signs in a report (envelope schema 19), or null when everybody signs:
 * {signed, approved, signers, approvers}. An older document's "approver" left a signature, and
 * is counted as what it left.
 */
export function approvals(report) {
  const slots = (report.envelope || {}).signers || [];
  const all = report.signatures || [];
  const approvers = slots.filter((x) => x.action === "approve").length;
  const approved = all.filter((s) => s.kind === "approved").length;
  if (!approvers && !approved) return null;
  const signed = all.filter((s) => s.kind === "signed").length;
  return { signed, approved, signers: Math.max(slots.length - approvers, signed), approvers: Math.max(approvers, approved) };
}

/** `key`, in its wording for an envelope where someone approves (`mix_`): "every signer" would leave them out. */
export const mixed = (report, key) => (approvals(report) ? `mix_${key}` : key);

/**
 * Whether nobody has signed or approved the copy a report is about. The file is the same whether its
 * request is still open or has ended, so the page can't say which (bf-verify-ended-unsigned).
 */
export const unsigned = (report) => !!report.integrity_ok && !!report.preparer && !(report.signatures || []).some((s) => ["signed", "approved"].includes(s.kind));

/**
 * The headline for a report: {kind: ok | warn | bad | info, title, line, links?}.
 *
 * A test document (the engine's `test: true`: signed in a test environment, never valid) says
 * so first, whatever else the report holds (Run 69b N1, DEV3 C): not "not every identity is
 * confirmed", which blames the trust list. Amber when it is intact, red when it also failed.
 */
export function verdict(report) {
  if (report.test) {
    const intact = report.integrity_ok;
    return { kind: intact ? "warn" : "bad", title: t("v_test_title"), line: t(intact ? "v_test_line" : "v_test_changed_line") };
  }
  // Never "since it was signed", nor a timestamp the service will not add: it adds one once someone signed.
  if (unsigned(report) && revisionStatus(report.preparer, report) !== "invalid") {
    return { kind: "warn", title: t("v_unsigned_title"), line: t(report.declined ? "v_unsigned_declined_line" : "v_unsigned_line") };
  }
  if (report.valid) return { kind: "ok", title: t("v_valid_title"), line: t(mixed(report, "v_valid_line")) };
  if (report.trusted_time_pending) return { kind: "warn", title: t("v_pending_title"), line: t(mixed(report, "v_pending_line")) };
  if (report.integrity_ok) return { kind: "warn", title: t("v_intact_title"), line: t(mixed(report, "v_intact_line")) };
  return { kind: "bad", title: t("v_bad_title"), line: t("v_bad_line") };
}

/**
 * The browser tab after a check (bf-verifier-tab-icon, founder 2026-12-07: "S plus result badge"):
 * the title names the answer ("Valid - Sovrasign Verify"); the Sovrasign S gets a small badge only
 * for an answer about the document itself (a report or a seal): a green check (`ok`: intact, every
 * identity confirmed), an amber "i" (`warn`: intact, not every identity confirmed, or a seal not
 * recognized), a red cross (`bad`: changed or not valid). A file the page could not read, or one
 * Sovrasign did not sign, keeps the plain S. The tab is a reminder only: any site can draw a check
 * in its tab, so the answer on the page is what counts.
 */
export function tabView(v, { aboutDocument }) {
  const badge = aboutDocument && ["ok", "warn", "bad"].includes(v.kind) ? v.kind : null;
  return { title: t("tab_result", { result: v.title }), badge };
}

/** The badges' drawings, in the 32-unit grid of brand/sovrasign/icon/favicon.svg, bottom right. */
const TAB_BADGES = {
  ok: ["#157a4a", "<path d='M20.9 24.6 L23.4 27.1 L28.1 22.2' fill='none' stroke='#ffffff' stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round'/>"],
  warn: ["#e9a23b", "<path d='M24.5 23.8 V28' fill='none' stroke='#2b1d00' stroke-width='2.2' stroke-linecap='round'/><circle cx='24.5' cy='21.1' r='1.3' fill='#2b1d00'/>"],
  bad: ["#b3261e", "<path d='M22.1 22.1 L26.9 26.9 M26.9 22.1 L22.1 26.9' fill='none' stroke='#ffffff' stroke-width='2.2' stroke-linecap='round'/>"],
};

/**
 * The tab icon's `href` with `badge` drawn on the S: `plain` is the page's own data: URL (build.mjs
 * `<!--icon-->`); a white ring keeps the badge apart from the S in light and dark tab bars. No
 * badge, or an icon that is not an inline SVG: `plain` unchanged.
 */
export function badgedIcon(plain, badge) {
  const prefix = "data:image/svg+xml,";
  const drawing = TAB_BADGES[badge];
  if (!drawing || !plain.startsWith(prefix)) return plain;
  const svg = decodeURIComponent(plain.slice(prefix.length));
  const end = svg.lastIndexOf("</svg>");
  if (end < 0) return plain;
  const [fill, mark] = drawing;
  const add = `<circle cx='24.5' cy='24.5' r='7.5' fill='#ffffff'/><circle cx='24.5' cy='24.5' r='6.3' fill='${fill}'/>${mark}`;
  const out = svg.slice(0, end) + add + svg.slice(end);
  return prefix + out.replace(/[%#<>{}]/g, (c) => encodeURIComponent(c));
}

/** Adobe Acrobat Reader and the European Commission's DSS validation demo (spec 01 Q2). */
export const OTHER_VERIFIERS = [
  { key: "v_other_link_acrobat", href: "https://get.adobe.com/reader/" },
  { key: "v_other_link_dss", href: "https://ec.europa.eu/digital-building-blocks/DSS/webapp-demo/validation" },
];

/**
 * How many PDF signatures a file carries, whoever made them: its signature dictionaries' byte
 * ranges (`/ByteRange [`), counted in the raw bytes. No validation and no trust judgement: only
 * whether the file has PDF signatures at all, for a file Sovrasign did not sign (spec 01 Q2).
 */
export function countPdfSignatures(bytes) {
  if (!bytes?.length) return 0;
  const text = new TextDecoder("latin1").decode(bytes);
  return (text.match(/\/ByteRange\s*\[/g) || []).length;
}

/**
 * The headline when the engine could not read the document at all. `pdfSignatures`: how many PDF
 * signatures the file carries (countPdfSignatures). A file Sovrasign did not sign gets a neutral
 * answer (`info`, not red: bf-verifier-other-vendor-message, spec 01 Q2): it is not bad, only not
 * ours. It says whether the file has PDF signatures and where to check them (`links`).
 */
export function errorVerdict(error, { pdfSignatures = 0 } = {}) {
  if (error.code === "updated") return { kind: "warn", title: t("v_updated_title"), line: t("v_updated_line") };
  if (error.code === 16) return { kind: "warn", title: t("v_newer_title"), line: t("v_newer_line") };
  if (/no embedded envelope/.test(error.message || "")) {
    const n = pdfSignatures;
    if (!n) return { kind: "info", title: t("v_other_title"), line: t("v_other_none") };
    const links = OTHER_VERIFIERS.map((l) => ({ text: t(l.key), href: l.href }));
    return { kind: "info", title: t("v_other_title"), line: t("v_other_signed", { n }), links };
  }
  return { kind: "bad", title: t("v_error_title"), line: error.message || String(error) };
}

/**
 * A certificate of completion sealed by Sovrasign (seal.js): what its seal says. The
 * certificate is a summary; the signed PDF is the proof, and each line says so. A certificate of
 * deletion (`what: "deletion"`) is the proof itself: its lines say what it records.
 */
export function sealVerdict(result) {
  if (result.statement?.what === "deletion") return deletionVerdict(result);
  if (result.statement?.what === "invoice") return invoiceVerdict(result);
  const time = sealTime(result);
  switch (result.state) {
    case "sealed":
      return { kind: "ok", title: t("s_sealed_title"), line: time ? t("s_sealed_line", { time }) : t("s_sealed_line_notime") };
    case "changed":
      return { kind: "bad", title: t("s_changed_title"), line: t("s_changed_line") };
    case "added":
      return { kind: "bad", title: t("s_added_title"), line: t("s_added_line") };
    case "unknown_key":
      return { kind: "warn", title: t("s_unknown_title"), line: t("s_unknown_line") };
    default:
      return { kind: "bad", title: t("s_invalid_title"), line: t("s_invalid_line") };
  }
}

/** When the seal says it was made, in words, or "". */
const sealTime = (result) => (result.statement?.iat ? fmtTime(new Date(result.statement.iat * 1000).toISOString()) : "");

/** An invoice or receipt sealed by Sovrasign: Stripe issued it,
 * the service sealed it when it was downloaded. */
function invoiceVerdict(result) {
  const time = sealTime(result);
  switch (result.state) {
    case "sealed":
      return { kind: "ok", title: t("inv_sealed_title"), line: time ? t("inv_sealed_line", { time }) : t("inv_sealed_line_notime") };
    case "changed":
    case "added":
      return { kind: "bad", title: t("inv_changed_title"), line: t("inv_changed_line") };
    case "unknown_key":
      return { kind: "warn", title: t("s_unknown_title"), line: t("inv_unknown_line") };
    default:
      return { kind: "bad", title: t("s_invalid_title"), line: t("inv_invalid_line") };
  }
}

/** A certificate of deletion sealed by Sovrasign. */
function deletionVerdict(result) {
  const time = sealTime(result);
  switch (result.state) {
    case "sealed":
      return { kind: "ok", title: t("del_sealed_title"), line: time ? t("del_sealed_line", { time }) : t("del_sealed_line_notime") };
    case "changed":
      return { kind: "bad", title: t("del_changed_title"), line: t("del_changed_line") };
    default:
      return { kind: "bad", title: t("s_invalid_title"), line: t("del_invalid_line") };
  }
}

/**
 * The engine's own words for what failed. An identity that only waits for a trusted timestamp has not
 * failed: the headline and that person's row say it.
 */
export function failures(report) {
  const waits = (report.findings || []).filter((f) => ["identity_no_trusted_time", "trusted_time_pending"].includes(f.code)).map((f) => f.text);
  return (report.messages || []).filter((m) => !waits.includes(m));
}

/** The envelope's state in one line. */
export function statusLine(report) {
  const env = report.envelope || {};
  const slots = (env.signers || []).length;
  const signed = (report.signatures || []).filter((s) => s.kind === "signed").length;
  const people = approvals(report);
  if (report.declined) return t(mixed(report, "st_declined"));
  if (people) return t(report.complete ? "mix_st_completed" : "mix_st_waiting", people);
  if (report.complete) return slots === 1 ? t("st_completed_single") : t("st_completed_all", { n: slots });
  return t("st_waiting", { signed, total: slots });
}

/** What a person's revision did: `declined`, `approved` (schema 19) or `signed`. */
const actOf = (s) => (["declined", "approved"].includes(s.kind) ? s.kind : "signed");

/** The revisions in order: the preparer's, then each signer's. */
export function revisions(report) {
  return [report.preparer, ...(report.signatures || [])].filter(Boolean);
}

/**
 * The document's trusted time, once per document: what bounds the last
 * revision bounds every earlier one. Null when every signature has its own trusted timestamp and
 * there is nothing more to say.
 */
export function documentTimeLine(report) {
  const all = revisions(report);
  const last = all[all.length - 1];
  if (!last || unsigned(report)) return null;
  const device = all.some((s) => s.time_source !== "tsa");
  if (last.existed_before) {
    const e = last.existed_before;
    return t("dt_existed_before", { time: fmtTime(e.time), tsa: e.tsa_name || t("tsa_unknown") });
  }
  return device ? t(mixed(report, "dt_device")) : null;
}

/** Where a trusted upper bound comes from, in words. */
function boundSource(e) {
  const tsa = e.tsa_name || t("tsa_unknown");
  return e.source === "later-signature" ? t("bound_later", { tsa }) : t("bound", { tsa });
}

/**
 * Who a revision names, as the page headlines it: the email address the engine verified, and only
 * when its provider is trusted (spec; SECURITY_MODEL). The sender's names for a slot
 * or for themself are text the sender typed: never the headline, and shown marked as such.
 */
function verifiedEmail(s) {
  return s.idp_email && s.identity_trust === "trusted" ? s.idp_email : "";
}

/** What an ID token says. The engine checks its signature (`identity_trust`); this only reads it. */
function claimsOf(token) {
  try {
    const body = atob(String(token).split(".")[1].replaceAll("-", "+").replaceAll("_", "/"));
    return JSON.parse(new TextDecoder().decode(Uint8Array.from(body, (c) => c.charCodeAt(0))));
  } catch {
    return null;
  }
}

/** The token says it is a workspace of ours, not a person (docs/design/form-publisher-identity.md). */
const isWorkspace = (claims) => typeof claims?.sub === "string" && claims.sub.startsWith("workspace:");

/**
 * The report as this page reads it. A workspace's sign-in says who published a form, and only that:
 * nobody signs, approves or declines with it. Our service refuses such a file, but one can be made
 * without it, and the engine finds the sign-in itself sound. So a signature that names a workspace of
 * ours is not verified as a person here, the document is not "valid", and the address in the sign-in,
 * which is nobody's, is not shown. Any other report comes back as it is.
 */
export function peopleOnly(report, trust) {
  const made = report?.envelope?.signatures || [];
  const byWorkspace = (s) =>
    s.kind !== "prepared" &&
    isOurs(s.idp_issuer, trust) &&
    made.some((m) => m.signer_id === s.signer_id && (isWorkspace({ sub: m.idp_subject }) || isWorkspace(claimsOf(m.id_token))));
  const wrong = (report?.signatures || []).filter(byWorkspace);
  if (!wrong.length) return report;
  const addresses = new Set(wrong.map((s) => s.idp_email).filter(Boolean));
  const out = JSON.parse(JSON.stringify(report), (_, v) =>
    typeof v === "string" ? [...addresses].reduce((text, a) => text.replaceAll(a, t("who_unverified")), v) : v,
  );
  out.valid = false;
  out.complete = false;
  out.trusted_time_pending = false;
  out.signatures = report.signatures.map((s, i) =>
    byWorkspace(s)
      ? { ...out.signatures[i], valid: false, identity_trust: "workspace", idp_email: "", idp_issuer: "", idp_actor: null, level: "", basis: [], detail: "" }
      : out.signatures[i],
  );
  return out;
}

/**
 * The workspace that published a form, when the file names one in place of a person
 * (docs/design/form-publisher-identity.md): {who, name}, or null for any other document. Its token
 * carries an address that is nobody's (`....invalid`), only because the format wants one: the page never
 * shows it. `who`:
 * the workspace's name, which it chose itself, or other words when there is none or when the
 * identity does not count.
 */
export function publisherOf(report, trust) {
  const p = report?.preparer;
  const claims = p && claimsOf(report.envelope?.created_by_id_token);
  if (!isWorkspace(claims) || claims.iss !== p.idp_issuer) return null;
  if (p.identity_trust !== "trusted") return { who: t("who_unverified"), name: "" };
  if (!isOurs(p.idp_issuer, trust)) return null;
  const given = typeof claims.name === "string" ? claims.name.trim() : "";
  const name = given.includes("@") ? "" : given;
  return { who: name || t("who_workspace"), name };
}

// Identity reasons that only say this verifier's trust list does not hold the provider, its key
// or the app the sign-in was made for, or that no trusted timestamp covers the signature yet: the
// signature may well be sound, but this page cannot confirm who made it.
const UNCONFIRMED = new Set(["unknown-issuer", "unknown-key", "untrusted-audience", "no-trusted-time"]);

/**
 * A revision's result: "valid"; "unconfirmed" when the document is intact and the only thing
 * wrong with this signature is a provider or key outside this verifier's trust list, or a missing
 * trusted timestamp (amber, never red); "invalid" for anything else, such as a broken signature or a wrong signer.
 */
export function revisionStatus(s, report) {
  if (s.valid) return "valid";
  if (!report.integrity_ok || !UNCONFIRMED.has(s.identity_trust)) return "invalid";
  const mine = (report.findings || []).filter(
    (f) => f.revision === s.index || (s.signer_id && f.signer === s.signer_id),
  );
  const unconfirmed = (f) => /^identity_(unknown_issuer|unknown_key|untrusted_audience|no_trusted_time)$/.test(f.code || "");
  return mine.length && mine.every(unconfirmed) ? "unconfirmed" : "invalid";
}

/** The tag for a status: {text, kind}. */
export function statusTag(status) {
  if (status === "valid") return { text: t("tag_valid"), kind: "ok" };
  if (status === "unconfirmed") return { text: t("tag_not_confirmed"), kind: "warn" };
  return { text: t("tag_not_valid"), kind: "bad" };
}

/**
 * How the signer says they signed in, when no trusted evidence backs it: the provider the token
 * names, with its address when the provider goes by a brand name ("Google sign-in
 * (accounts.google.com)"). The page shows why it is not confirmed beside it.
 */
function statedMethod(s, trust) {
  if (!s.idp_issuer) return "";
  const text = methodText({ method: "account", issuer: s.idp_issuer }, trust);
  let host = "";
  try {
    host = new URL(s.idp_issuer).host;
  } catch {
    host = "";
  }
  return host && !text.includes(host) ? `${text} (${host})` : text;
}

/**
 * One revision in words, for the page to lay out:
 * {role, who, label, email, valid, tags: [{text, kind}], method, identity: [lines], why, time,
 *  bounds, consent, code, detail}. `who` is the verified email (or "Unverified identity"); `label`
 * is the sender's unverified name for the slot (or their own), in words, or "". Who prepared a form
 * from a public link of ours published it: they sent it to nobody. Where the file names a workspace
 * instead (publisherOf), `who` is its name and `email` is "". A form's first signer has no `label`:
 * their slot's name is the form's own placeholder.
 */
export function revisionView(s, report, trust, pageHost = "") {
  const env = report.envelope || {};
  const slot = slotNamed(report, publicFormView(report, trust, pageHost), s.signer_id);
  const preparer = s.kind === "prepared";
  const workspace = preparer ? publisherOf(report, trust) : null;
  const published = preparer && (workspace !== null || publicFormView(report, trust, pageHost) !== null);
  const act = published ? "published" : preparer ? "sent" : actOf(s);
  const role = t(published ? "role_published" : preparer ? "role_prepared" : `role_${act}`);
  const email = workspace ? "" : verifiedEmail(s);
  const who = workspace?.who || email || t("who_unverified");
  const given = (preparer ? env.created_by : slot?.name) || "";
  // Someone of a signing group (schema 19): the engine names the group beside who acted.
  const label = s.group ? t("label_group", { group: s.group }) : workspace ? (workspace.name ? t("label_workspace") : "") : given && given !== email ? t(preparer ? "label_preparer" : "label_slot", { name: given }) : "";
  // Prepared through an app (the token's RFC 8693 `act`, as its provider states it): Sovrasign
  // prepared revision 0 for its member, who confirmed the send in that app.
  // The app's name is the one it registered: shown as text, never as the headline.
  let through = "";
  if (s.idp_actor && email) {
    const app = s.idp_actor.name || s.idp_actor.sub;
    through =
      preparer && isOurs(s.idp_issuer, trust)
        ? t("prepared_through", { member: email, app })
        : t("acting_through", { app, provider: providerName(s.idp_issuer, trust) });
  }

  const status = revisionStatus(s, report);
  const tags = [statusTag(status)];
  // A level says how an address was confirmed: a workspace has none to confirm.
  if (s.level && !workspace) {
    const ours = (s.basis || []).some((b) => isOurs(b.issuer, trust));
    const via = ours ? ` · ${t("via_service", { service: "Sovrasign" })}` : "";
    tags.push({ text: `${s.level} ${levelName(s.level)}${via}`.trim(), kind: "level" });
  }

  // Identity: the evidence in its long form; without trusted evidence, who claimed it and why
  // it does not count.
  const basis = s.basis || [];
  const identity = basis.length
    ? basis.filter(() => !workspace).map((b) => evidenceText(b, s.idp_email, trust, preparer, act === "approved"))
    : !workspace && (s.idp_email || s.idp_issuer)
      ? [t("id_stated", { email: s.idp_email || t("id_an_address"), provider: providerName(s.idp_issuer, trust) })]
      : [];
  const method =
    [...new Set(basis.map((b) => methodText(b, trust)).filter(Boolean))].join(", ") || statedMethod(s, trust);
  const why = s.identity_trust && s.identity_trust !== "trusted" ? trustWhy(s.identity_trust === "no-trusted-time" && unsigned(report) ? "no-trusted-time-unsigned" : s.identity_trust) : "";

  // Time.
  let time;
  let bounds = "";
  if (s.time_source === "tsa") {
    const ts = s.timestamp || {};
    time = t(`t_tsa_${act}`, {
      time: fmtTime(ts.time || s.signed_at, { seconds: true }),
      tsa: ts.tsa_name || s.existed_before?.tsa_name || t("tsa_unknown"),
    });
  } else {
    const local =
      s.local_signed_at && s.utc_offset && s.utc_offset !== "+00:00" ? t("t_local", { clock: localClock(s.local_signed_at), offset: s.utc_offset }) : "";
    time = t(`t_dev_${act}`, { time: fmtTime(s.signed_at), local });
    const after = s.token_issued_at ? fmtTime(s.token_issued_at) : "";
    if (s.existed_before) {
      const before = { before: fmtTime(s.existed_before.time), source: boundSource(s.existed_before) };
      bounds = after ? t("b_window", { after, ...before }) : t("b_before", before);
    } else {
      bounds = after ? t("b_none_after", { after }) : t("b_none");
    }
  }

  // The drawing beside the caption (schema 6+): decoration, never who signed.
  const drawing = s.drawing === "typed" ? t("drawing_typed") : s.drawing === "drawn" ? t("drawing_drawn") : "";

  let consent = "";
  if (s.esign_consent) {
    const c = s.esign_consent;
    consent = t("consent_line", { version: c.version, lang: c.lang, time: fmtTime(c.at) });
  }
  return {
    role,
    who,
    label,
    through,
    email,
    valid: !!s.valid,
    status,
    tags,
    method,
    identity,
    why,
    time,
    bounds,
    drawing,
    consent,
    consentSha: s.esign_consent?.sha256 || "",
    code: s.signature_code ? `Sig ${s.signature_code}` : "",
    // The engine's own line. For a Not confirmed signature it only says "identity verified as …"
    // (the token checks out against the keys it carries, not against this trust list), which
    // reads against "Unverified identity": left out. A failure keeps it.
    detail: status === "unconfirmed" ? "" : s.detail || "",
  };
}

/**
 * A signer's or the sender's card, as the page lays it out: the summary line (who, Valid, level, method) and any warning or failure
 * always show; the evidence (proof, clock, timestamp window, drawing, consent, Sig code) sits behind
 * a "Details" button, closed by default and open in print. `view` is revisionView's result.
 * {alerts: [lines], details: [{text, muted}]}.
 */
export function revisionCard(view) {
  const alerts = [];
  if (view.why) alerts.push(view.why);
  if (view.detail && !view.valid) alerts.push(view.detail);
  const details = [];
  for (const line of view.identity) details.push({ text: line, muted: false });
  details.push({ text: view.time, muted: false });
  if (view.bounds) details.push({ text: view.bounds, muted: true });
  if (view.drawing) details.push({ text: view.drawing, muted: true });
  if (view.consent) details.push({ text: view.consent, muted: true });
  if (view.code) details.push({ text: t("sig_code_line", { code: view.code }), muted: true });
  return { alerts, details };
}

/** The link and version a form's sealed file names (service_link, service/api/src/signing_links/mod.rs). */
const PUBLIC_FORM = /^https:\/\/([^/?#]+)\/about-public-links#[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.[1-9]\d*$/;

/**
 * A form from a public link of ours (Run 75): {title, note, line, more, page, first}, or null for any other document, and
 * for one the check found something wrong with. The file's address is only what its preparer says,
 * so it counts when our own identity service confirmed who prepared the file and the address is ours:
 * that service's host, or this page's (`pageHost`) or one beside it (app.x and sign.x). The words
 * say "the sender states", and never the link's name, which the file doesn't hold. `note`: the form
 * has a closing date and nothing trusted shows that this copy was signed before it, or "". `page`: the
 * form's address without its "#...", for the engine's certificate. `first`: the slot nobody was named
 * for in advance, or "" when the engine did not find exactly one.
 */
export function publicFormView(report, trust, pageHost = "") {
  const host = PUBLIC_FORM.exec(report.service_link || "")?.[1];
  const issuer = report.preparer?.idp_issuer || "";
  if (!report.valid || !host || !isOurs(issuer, trust) || !URL.canParse(issuer)) return null;
  const beside = (h) => /^[^.]+(\..+\..+)$/.exec(h)?.[1] ?? h;
  if (host !== new URL(issuer).host && beside(host) !== beside(pageHost)) return null;
  return {
    title: t("public_form_title"),
    note: closingNote(report),
    line: t("public_form_what"),
    more: [t("public_form_first"), t("public_form_proves"), t("public_form_copy", { sha256: report.document_sha256 })],
    page: report.service_link.split("#")[0],
    first: firstSigner(report),
  };
}

/** The engine compares the signer's own clock with the closing date when nothing trusted is there. */
function closingNote(report) {
  const closes = Date.parse(report.envelope?.policy?.expiry ?? "");
  if (Number.isNaN(closes)) return "";
  const inTime = (s) => s.time_source === "tsa" || Date.parse(s.existed_before?.time ?? "") <= closes;
  return (report.signatures || []).every(inTime) ? "" : t("public_form_closing", { time: fmtTime(report.envelope.policy.expiry) });
}

const OPEN_SLOT = /does not pin an email, domain, tenant or subject/;

/** The engine's findings about what the page does not show as signed: said in the reader's language. */
const NOT_SHOWN = { letters_not_shown: "found_letters", value_not_shown_whole: "found_text", identity_not_shown_whole: "found_address" };

/**
 * The engine's warnings, with those of NOT_SHOWN as one line of this page's own per kind: the engine
 * says one per field, in English. The fields are named after it, by the names in the document.
 */
function inWords(report) {
  const said = new Map();
  const out = [];
  for (const text of report.warnings || []) {
    const key = NOT_SHOWN[(report.findings || []).find((f) => f.text === text)?.code];
    if (!key) out.push(text);
    else if (said.has(key)) said.get(key).push(text);
    else {
      said.set(key, [text]);
      out.push({ key });
    }
  }
  return out.map((w) => {
    if (typeof w === "string") return w;
    const about = (report.envelope?.fields || []).filter((f) => said.get(w.key).some((text) => text.includes(`: field ${f.id} (`)));
    const names = [...new Set(about.map((f) => (f.name || f.label || "").trim()).filter(Boolean))];
    return names.length ? `${t(w.key)} ${t("found_fields", { names: nameList(names) })}` : t(w.key);
  });
}

/** The one slot the engine found open to anyone, when it signs first; else "". */
function firstSigner(report) {
  const open = (report.findings || []).filter((f) => f.code === "slot_policy_weak" && OPEN_SLOT.test(f.text));
  const slots = report.envelope?.signers || [];
  const slot = open.length === 1 ? slots.find((x) => x.id === open[0].signer) : null;
  return slot && slots.every((x) => x.id === slot.id || x.order > slot.order) ? slot.id : "";
}

/** The slot `id`. A form's first signer was named by nobody: "Submitter", the placeholder, is left out. */
function slotNamed(report, form, id) {
  const slot = (report.envelope?.signers || []).find((x) => x.id === id);
  return slot && form?.first === slot.id ? { ...slot, name: "" } : slot;
}

/**
 * What the people who signed after a form's first signer filled in: Map(slot id -> [field names]), in
 * the document's order. The same rules as the engine's certificate (signpdf public_form.rs): not what
 * the first signer could read (a value the sender filled in, left as it was), nor the signer's own
 * name or address, nor what signing itself puts there (a signature, the date signed).
 */
function filledAfter(report, form) {
  const out = new Map();
  const env = report.envelope || {};
  const signed = (report.signatures || []).filter((s) => s.kind === "signed");
  const from = form?.first ? signed.findIndex((s) => s.signer_id === form.first) : -1;
  if (from < 0) return out;
  const words = (x) => String(x || "").trim().split(/\s+/).join(" ").toLowerCase();
  const kept = new Set((report.form?.prefilled || []).filter((p) => !p.changed).map((p) => p.field));
  for (const s of signed.slice(from + 1)) {
    const slot = (env.signers || []).find((x) => x.id === s.signer_id);
    const names = new Set();
    for (const f of env.fields || []) {
      if (f.assigned_signer !== s.signer_id || !filledIn(f) || kept.has(f.id)) continue;
      if (f.field_type === "text" && [words(slot?.name), words(s.idp_email)].includes(words(f.value))) continue;
      const radio = f.field_type === "radio";
      names.add((radio && f.group) || f.name || (!radio && f.label?.trim() ? f.label : "") || f.group || f.id);
    }
    if (names.size) out.set(s.signer_id, [...names]);
  }
  return out;
}

/** The signer gave this field its content. */
function filledIn(f) {
  if (["checkbox", "radio"].includes(f.field_type)) return f.value === "true";
  if (f.field_type === "date") return !f.signing_date && !!f.value;
  return ["text", "multiline", "number", "dropdown"].includes(f.field_type) && !!f.value;
}

/**
 * The engine's warnings to show beside `form` (publicFormView, or null). A form from a public link
 * leaves its first signer open on purpose, and its card says so in the reader's language: the
 * engine's own technical line about that one slot would say it twice. Any other warning stays, and
 * so does every one of these when more than one slot is open. The raw report keeps them all.
 */
export function shownWarnings(report, form) {
  const all = inWords(report);
  if (!form || all.filter((w) => OPEN_SLOT.test(w)).length !== 1) return all;
  return all.filter((w) => !OPEN_SLOT.test(w));
}

/**
 * The summary's "Sent by" line: the preparer's verified email, never the envelope's own fields
 * (which the sender typed), or "" when the preparer's identity is not verified or is a workspace's.
 */
export function senderLine(report, trust) {
  const prep = report.preparer;
  const email = prep && !publisherOf(report, trust) ? verifiedEmail(prep) : "";
  return email ? t("sent_by", { email }) : "";
}

/** A document timestamp in words. */
export function stampView(d) {
  const ts = d.timestamp || {};
  const trusted = ts.verified && ts.signature_valid && ts.trusted;
  const values = { time: fmtTime(ts.time, { seconds: true }), tsa: ts.tsa_name || t("tsa_unknown") };
  return {
    valid: !!d.valid,
    line: t(d.added_validation_data ? "stamp_line_vd" : "stamp_line", values),
    trust: trusted ? t("stamp_trusted") : ts.detail ? t("stamp_not_trusted_why", { detail: ts.detail }) : t("stamp_not_trusted"),
    detail: d.detail || "",
  };
}

/** The trust list holds the test sign-in (anyone can sign as anyone): a development list. */
export function isDevTrust(trust) {
  return (trust?.issuers || []).some((i) => i.issuer === TEST_ISSUER);
}

/** The documents of an envelope signed together as one PDF: "Name (pages 2–3)". */
export function documentsView(report) {
  return ((report.envelope || {}).documents || []).map((d) => {
    const last = d.first_page + d.page_count;
    return {
      line: d.page_count === 1 ? t("doc_page", { name: d.name, page: last }) : t("doc_pages", { name: d.name, from: d.first_page + 1, to: last }),
      sha256: d.source_digest || "",
    };
  });
}

/**
 * The three facts under the verdict, as the page lays them out: [{kind, label, value, sub}], where
 * kind is ok | warn | bad | date | info | help (the fact's mark). A changed copy gets "Changed after
 * signing", who signed only when signatures still cover it, and what to do instead of a time.
 */
export function factsView(report) {
  const all = revisions(report);
  const facts = [];
  const intact = !!report.integrity_ok;
  facts.push(
    intact
      ? { kind: "ok", label: t("fact_document"), value: t(unsigned(report) ? "fact_unchanged_unsigned" : mixed(report, "fact_unchanged")), sub: "" }
      : { kind: "bad", label: t("fact_document"), value: t("fact_changed"), sub: t("fact_changed_sub") },
  );
  const slots = ((report.envelope || {}).signers || []).length;
  const signed = (report.signatures || []).filter((s) => s.kind === "signed").length;
  if (!all.length) {
    facts.push({ kind: "info", label: t(mixed(report, "fact_signers")), value: t("fact_not_shown"), sub: intact ? "" : t("fact_not_shown_sub") });
  } else if (report.declined) {
    facts.push({ kind: "bad", label: t(mixed(report, "fact_signers")), value: t("fact_declined"), sub: "" });
  } else {
    const total = Math.max(slots, signed);
    const people = approvals(report);
    facts.push({ kind: report.complete ? "ok" : "warn", label: t(mixed(report, "fact_signers")), value: people ? t("mix_fact_signed", people) : t("fact_signed", { signed, total }), sub: "" });
  }
  if (!intact) {
    facts.push({ kind: "help", label: t("fact_todo"), value: t("fact_todo_main"), sub: t("fact_todo_sub") });
    return facts;
  }
  if (unsigned(report)) return facts;
  const last = all[all.length - 1];
  const e = last?.existed_before;
  facts.push(
    e
      ? { kind: "date", label: t("fact_sealed"), value: fmtTime(e.time, { withUtc: false }), sub: "" }
      : { kind: "info", label: t("fact_sealed"), value: t("fact_not_sealed"), sub: "" },
  );
  return facts;
}

/** Names as one list in the page's language ("Pet details, Plate number and Deposit"). */
function nameList(names) {
  try {
    return new Intl.ListFormat(lang(), { style: "long", type: "conjunction" }).format(names);
  } catch {
    return names.join(", ");
  }
}

/**
 * What the verifier checked about a valid document's smart fields (envelope schema 16, ESG-E21;
 * mockup SF8 B), from the engine's `report.form`: [{lead, line}], each a green line under the
 * facts, `lead` in bold. "Form rules checked" when the document has show/hide rules: the fields
 * the answers hid are empty, and every required field shown is filled in. Then the values the
 * sender filled in, and whether a signer changed one (which only an editable value allows). A
 * document that breaks a rule is not valid: the engine's message says why, among the problems.
 */
export function formChecksView(report) {
  const form = report.form;
  if (!report.valid || !form) return [];
  const lines = [];
  const fields = (report.envelope || {}).fields || [];
  const hidden = form.hidden || [];
  if (hidden.length || fields.some((f) => f.condition)) {
    const said = [];
    if (hidden.length) said.push(t("form_rules_hidden", { n: hidden.length }));
    said.push(t("form_rules_required"));
    lines.push({ lead: t("form_rules_lead"), line: said.join(" ") });
  }
  // A sender value on a field the answers hid is not in the document (the field is empty, and the
  // line above counts it): it is not counted as filled in (Run 71 walk 3, W3).
  const hiddenIds = new Set(hidden.map((h) => `${h.signer}\u0000${h.field}`));
  const prefilled = (form.prefilled || []).filter((p) => !hiddenIds.has(`${p.signer}\u0000${p.field}`));
  if (prefilled.length) {
    const n = prefilled.length;
    const changed = prefilled.filter((p) => p.changed).map((p) => p.name);
    lines.push({
      lead: t("form_prefill", { n, names: nameList(prefilled.map((p) => p.name)) }),
      line: changed.length ? t("form_prefill_changed", { names: nameList(changed) }) : t("form_prefill_kept", { n }),
    });
  }
  return lines;
}

/** Card brands by the name on the card, never translated; any other is "card". */
const CARD_BRANDS = {
  visa: "Visa",
  mastercard: "Mastercard",
  amex: "American Express",
  discover: "Discover",
  diners: "Diners Club",
  jcb: "JCB",
  unionpay: "UnionPay",
};

/** A moment in words, in UTC, as the statement gives it ("December 22, 2026 at 10:15 UTC"). */
function momentText(at) {
  const when = new Date(at);
  if (!at || Number.isNaN(when.getTime())) return String(at || t("time_unknown"));
  return new Intl.DateTimeFormat(lang(), {
    year: "numeric",
    month: "long",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
    timeZone: "UTC",
    timeZoneName: "short",
  }).format(when);
}

/**
 * The payments the document records (the report's `payments`, envelope schema 18), one per signer
 * who had one: [{test, lines, notes}]. The same sentences as the engine's own Verify page (signpdf
 * web/verifier/verifier-i18n.js, paymentText). It never says anything was paid: the file holds a
 * card hold at most, and only a statement that counts (`confirmed_by`) makes that more than a record
 * made at signing. A changed copy proves nothing about a payment: none is shown.
 *
 * The payee, the labels and the terms are the sender's words. The person is named as in the signers
 * table: by the slot's name only when the address under it is verified.
 */
export function paymentsView(report, trust, pageHost = "") {
  if (!report.integrity_ok) return [];
  const form = publicFormView(report, trust, pageHost);
  return (report.payments || []).map((p) => {
    const money = (amount) => `${p.currency} ${amount}`;
    const said = {
      who: payerName(p.signer, report, form),
      total: money(p.total),
      payee: `${p.payee} (${p.payee_country})`,
    };
    const lines = [t({ none: "pay_none", skipped: "pay_skipped" }[p.status] || "pay_held", said)];
    if (p.status === "held") {
      const hold = { card: `${CARD_BRANDS[p.brand] || t("pay_card")} \u2022\u2022\u2022\u2022 ${p.last4}`, time: momentText(p.at) };
      lines.push(
        p.confirmed_by
          ? t("pay_confirmed", {
              ...hold,
              provider: codeSender(providerName(p.confirmed_by, trust)),
              processor: p.processor === "stripe" ? "Stripe" : p.processor,
            })
          : t("pay_recorded", hold),
      );
      lines.push(t("pay_not_in_file"));
    }
    const notes = (p.lines || []).map((l) => `${l.label}: ${money(l.amount)}`);
    if (p.tax_included) notes.push(t("pay_tax"));
    if (p.balance) notes.push(t("pay_balance", { label: p.balance.label, amount: money(p.balance.amount) }));
    if (p.refund_terms) notes.push(t("pay_refunds", { terms: p.refund_terms }));
    notes.push(t("pay_contact", { contact: p.contact }));
    if (p.reference) notes.push(t("pay_reference", { reference: p.reference, account: p.account }));
    if (p.statement) notes.push(t("pay_words", { words: p.statement }));
    if (p.keep_card) notes.push(t("pay_keep_card"));
    return { test: p.test ? t("pay_test") : "", lines, notes };
  });
}

/** Who a payment's signer is: the slot's name or the address, once the address is verified. */
function payerName(signer, report, form) {
  const s = (report.signatures || []).find((x) => x.signer_id === signer && x.kind === "signed");
  const email = s ? verifiedEmail(s) : "";
  const name = slotNamed(report, form, signer)?.name || "";
  if (!email) return t("who_unverified");
  return name && !name.includes("@") ? name : email;
}

/**
 * The signers table: one row per person, in signing order. The sender who also signed is one row
 * ("Sent, then signed"), matched by the address the engine verified. The name comes first only when
 * the address under it is verified; where it came from stays in the technical details.
 * `filled`: on a public form, what this person filled in after the first signer signed, or "".
 * [{name, who, did, filled, method, valid, alerts}]
 */
export function signerRows(report, trust, pageHost = "") {
  const rows = [];
  const form = publicFormView(report, trust, pageHost);
  const first = form ? "published" : "sent";
  const later = new Map([...filledAfter(report, form)].map(([id, names]) => [verifiedEmail(report.signatures.find((s) => s.signer_id === id)), names]));
  for (const s of revisions(report)) {
    const v = revisionView(s, report, trust, pageHost);
    const env = report.envelope || {};
    const slot = slotNamed(report, form, s.signer_id);
    // A name that carries an address could pass for a verified one: such a name is left out.
    const typed = (s.kind === "prepared" ? env.created_by : slot?.name) || "";
    // A signing group's name is not the person's: it stands on a line of its own.
    const given = s.group || typed.includes("@") ? "" : typed;
    const group = s.group ? v.label : "";
    const did = s.kind === "prepared" ? first : actOf(s);
    const alerts = revisionCard(v).alerts;
    const prev = rows.find((r) => r.email && r.email === v.email && r.did === first && (did === "signed" || (first === "sent" && did === "approved")));
    if (prev) {
      prev.did = `${first}_${did}`;
      prev.valid = prev.valid && v.valid;
      prev.status = worse(prev.status, v.status);
      prev.method = [...new Set([prev.method, v.method].filter(Boolean).flatMap((m) => m.split(", ")))].join(", ");
      prev.alerts.push(...alerts.filter((a) => !prev.alerts.includes(a)));
      prev.group ||= group;
      if (!prev.name && v.email && given && given !== v.email) prev.name = given;
      continue;
    }
    rows.push({ email: v.email, name: v.email && given && given !== v.email ? given : "", who: v.who, group, did, method: v.method, valid: v.valid, status: v.status, alerts });
  }
  const filled = (email) => (email && later.has(email) ? t("filled_after", { names: later.get(email).join(", ") }) : "");
  return rows.map((r) => ({ ...r, did: t(`did_${r.did}`), filled: filled(r.email) }));
}

const RANK = { valid: 0, unconfirmed: 1, invalid: 2 };
const worse = (a, b) => (RANK[b] > RANK[a] ? b : a);

const AUDIT_ACTIONS = new Set(["prepared", "signed", "approved", "declined"]);

/**
 * One line of the activity the service recorded in the document: {time, what, who, detail}. A form
 * its workspace published names the workspace: the entry's own words hold the address in its sign-in, which is nobody's.
 */
export function auditView(e, report, trust) {
  const action = String(e.action || "");
  const workspace = action === "prepared" ? publisherOf(report, trust) : null;
  if (workspace) return { time: fmtTime(e.at, { seconds: true }), what: t("did_published"), who: workspace.who, detail: "" };
  return {
    time: fmtTime(e.at, { seconds: true }),
    what: AUDIT_ACTIONS.has(action) ? t(`au_${action}`) : action,
    who: e.actor_name || "",
    detail: e.details || "",
  };
}
