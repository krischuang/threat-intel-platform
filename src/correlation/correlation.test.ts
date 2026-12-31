import { describe, expect, it } from "vitest";
import { correlate, RULE_BRUTE_FORCE, RULE_KNOWN_MALICIOUS, type SecurityEvent } from "./correlation.js";

function event(overrides: Partial<SecurityEvent> = {}): SecurityEvent {
  return {
    id: "evt-1",
    type: "failed_login",
    sourceIp: "198.51.100.5", // TEST-NET-2, unremarkable for these tests
    target: "ssh-bastion",
    occurredAt: new Date(),
    ...overrides,
  };
}

describe("correlate", () => {
  it("does not flag a single failed login with no history", () => {
    const result = correlate(event(), []);
    expect(result.triggeredRules).toEqual([]);
    expect(result.severity).toBe("none");
  });

  it("flags brute force on the 5th failed login within the window", () => {
    const now = new Date();
    const history = [
      event({ occurredAt: new Date(now.getTime() - 10_000) }),
      event({ occurredAt: new Date(now.getTime() - 60_000) }),
      event({ occurredAt: new Date(now.getTime() - 120_000) }),
      event({ occurredAt: new Date(now.getTime() - 180_000) }),
    ];
    const result = correlate(event({ occurredAt: now }), history);

    expect(result.triggeredRules).toContain(RULE_BRUTE_FORCE);
    expect(result.severity).toBe("high");
  });

  it("does not flag brute force on only 4 failed logins", () => {
    const now = new Date();
    const history = [
      event({ occurredAt: new Date(now.getTime() - 10_000) }),
      event({ occurredAt: new Date(now.getTime() - 60_000) }),
      event({ occurredAt: new Date(now.getTime() - 120_000) }),
    ];
    const result = correlate(event({ occurredAt: now }), history);

    expect(result.triggeredRules).not.toContain(RULE_BRUTE_FORCE);
  });

  it("ignores failed logins outside the 5-minute window", () => {
    const now = new Date();
    const history = [
      event({ occurredAt: new Date(now.getTime() - 10 * 60_000) }),
      event({ occurredAt: new Date(now.getTime() - 11 * 60_000) }),
      event({ occurredAt: new Date(now.getTime() - 12 * 60_000) }),
      event({ occurredAt: new Date(now.getTime() - 13 * 60_000) }),
    ];
    const result = correlate(event({ occurredAt: now }), history);

    expect(result.triggeredRules).not.toContain(RULE_BRUTE_FORCE);
  });

  it("flags a known-malicious source IP regardless of event type", () => {
    const result = correlate(event({ type: "waf_block", sourceIp: "203.0.113.42" }), []);

    expect(result.triggeredRules).toContain(RULE_KNOWN_MALICIOUS);
    expect(result.severity).toBe("critical");
  });

  it("does not flag an unrelated IP as known-malicious", () => {
    const result = correlate(event({ sourceIp: "198.51.100.5" }), []);
    expect(result.triggeredRules).not.toContain(RULE_KNOWN_MALICIOUS);
  });

  it("escalates to critical when both rules trigger, not just high", () => {
    const now = new Date();
    const history = [
      event({ sourceIp: "203.0.113.42", occurredAt: new Date(now.getTime() - 10_000) }),
      event({ sourceIp: "203.0.113.42", occurredAt: new Date(now.getTime() - 20_000) }),
      event({ sourceIp: "203.0.113.42", occurredAt: new Date(now.getTime() - 30_000) }),
      event({ sourceIp: "203.0.113.42", occurredAt: new Date(now.getTime() - 40_000) }),
    ];
    const result = correlate(event({ sourceIp: "203.0.113.42", occurredAt: now }), history);

    expect(result.triggeredRules).toEqual(
      expect.arrayContaining([RULE_BRUTE_FORCE, RULE_KNOWN_MALICIOUS]),
    );
    expect(result.severity).toBe("critical");
  });

  it("only counts failed_login events toward brute force, not waf_block/ids_alert", () => {
    const result = correlate(event({ type: "waf_block" }), []);
    expect(result.triggeredRules).not.toContain(RULE_BRUTE_FORCE);
  });
});
