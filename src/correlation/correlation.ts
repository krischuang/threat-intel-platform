/**
 * Deterministic, rule-based correlation of security events into
 * incidents. No ML, no external threat-intel feed: every rule is a
 * fixed, explainable condition an analyst reviewing an incident can
 * verify by hand.
 */

export type EventType = "failed_login" | "waf_block" | "ids_alert";

export interface SecurityEvent {
  id: string;
  type: EventType;
  sourceIp: string;
  target: string;
  occurredAt: Date;
}

export const RULE_BRUTE_FORCE = "brute_force_attempt";
export const RULE_KNOWN_MALICIOUS = "known_malicious_source";

const BRUTE_FORCE_WINDOW_MS = 5 * 60 * 1000;
const BRUTE_FORCE_THRESHOLD = 5;

// RFC 5737 TEST-NET-3 — reserved for documentation, never a real
// routable address, so it's safe to ship as a "known bad" example
// without pointing at anyone's real infrastructure.
const KNOWN_MALICIOUS_PREFIXES = ["203.0.113."];

export interface CorrelationResult {
  triggeredRules: string[];
  severity: "none" | "medium" | "high" | "critical";
}

/**
 * Evaluates a newly-reported event against the same source IP's recent
 * failed_login events (for the brute-force rule) and the known-bad-IP
 * list. recentFailedLoginsFromSameIp must already be filtered to the
 * same sourceIp; this function only applies the time window.
 */
export function correlate(
  event: SecurityEvent,
  recentFailedLoginsFromSameIp: SecurityEvent[],
): CorrelationResult {
  const triggeredRules: string[] = [];

  if (isKnownMalicious(event.sourceIp)) {
    triggeredRules.push(RULE_KNOWN_MALICIOUS);
  }

  if (event.type === "failed_login") {
    const withinWindow = recentFailedLoginsFromSameIp.filter(
      (e) => event.occurredAt.getTime() - e.occurredAt.getTime() <= BRUTE_FORCE_WINDOW_MS,
    );
    // +1 counts the event being evaluated itself.
    if (withinWindow.length + 1 >= BRUTE_FORCE_THRESHOLD) {
      triggeredRules.push(RULE_BRUTE_FORCE);
    }
  }

  return { triggeredRules, severity: severityFor(triggeredRules) };
}

function isKnownMalicious(ip: string): boolean {
  return KNOWN_MALICIOUS_PREFIXES.some((prefix) => ip.startsWith(prefix));
}

function severityFor(triggeredRules: string[]): CorrelationResult["severity"] {
  if (triggeredRules.includes(RULE_KNOWN_MALICIOUS)) return "critical";
  if (triggeredRules.includes(RULE_BRUTE_FORCE)) return "high";
  return "none";
}
