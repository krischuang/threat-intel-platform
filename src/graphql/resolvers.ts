import { GraphQLError } from "graphql";
import { randomUUID } from "node:crypto";
import { correlate, type EventType, type SecurityEvent } from "../correlation/correlation.js";
import { hasRole } from "../auth/auth.js";
import * as db from "../db/db.js";
import type { GraphQLContext } from "./context.js";

const READ_ROLES = ["analyst", "admin"];
const WRITE_ROLES = ["analyst", "admin"];
const ACK_ROLES = ["admin"];

function requireRole(ctx: GraphQLContext, roles: string[]): void {
  if (!roles.some((r) => hasRole(ctx.subject, r))) {
    throw new GraphQLError(`requires one of roles [${roles.join(", ")}]`, {
      extensions: { code: "FORBIDDEN" },
    });
  }
}

const GRAPHQL_TO_INTERNAL_TYPE: Record<string, EventType> = {
  FAILED_LOGIN: "failed_login",
  WAF_BLOCK: "waf_block",
  IDS_ALERT: "ids_alert",
};
const INTERNAL_TO_GRAPHQL_TYPE: Record<EventType, string> = {
  failed_login: "FAILED_LOGIN",
  waf_block: "WAF_BLOCK",
  ids_alert: "IDS_ALERT",
};

function serializeEvent(event: SecurityEvent) {
  return {
    id: event.id,
    type: INTERNAL_TO_GRAPHQL_TYPE[event.type],
    sourceIp: event.sourceIp,
    target: event.target,
    occurredAt: event.occurredAt.toISOString(),
  };
}

const BRUTE_FORCE_LOOKBACK_MS = 10 * 60 * 1000; // generous: correlate() re-applies the tight 5-minute window itself

export const resolvers = {
  Query: {
    event: async (_: unknown, { id }: { id: string }, ctx: GraphQLContext) => {
      requireRole(ctx, READ_ROLES);
      const event = await db.getEvent(id);
      return event ? serializeEvent(event) : null;
    },
    incident: async (_: unknown, { id }: { id: string }, ctx: GraphQLContext) => {
      requireRole(ctx, READ_ROLES);
      return db.getIncident(id);
    },
    incidents: async (_: unknown, { limit }: { limit?: number }, ctx: GraphQLContext) => {
      requireRole(ctx, READ_ROLES);
      return db.listIncidents(limit ?? 50);
    },
  },
  Mutation: {
    reportEvent: async (
      _: unknown,
      args: { type: string; sourceIp: string; target: string },
      ctx: GraphQLContext,
    ) => {
      requireRole(ctx, WRITE_ROLES);

      const event: SecurityEvent = {
        id: randomUUID(),
        type: GRAPHQL_TO_INTERNAL_TYPE[args.type]!,
        sourceIp: args.sourceIp,
        target: args.target,
        occurredAt: new Date(),
      };
      await db.putEvent(event);

      const since = new Date(event.occurredAt.getTime() - BRUTE_FORCE_LOOKBACK_MS).toISOString();
      const history = await db.recentFailedLoginsForIp(event.sourceIp, since);
      const result = correlate(event, history);

      if (result.triggeredRules.length === 0) {
        return { event: serializeEvent(event), incident: null };
      }

      const incident: Omit<db.IncidentRecord, "partition"> = {
        id: randomUUID(),
        eventId: event.id,
        sourceIp: event.sourceIp,
        triggeredRules: result.triggeredRules,
        severity: result.severity,
        status: "open",
        createdAt: new Date().toISOString(),
      };
      await db.putIncident(incident);

      return { event: serializeEvent(event), incident };
    },
    acknowledgeIncident: async (_: unknown, { id }: { id: string }, ctx: GraphQLContext) => {
      requireRole(ctx, ACK_ROLES);
      const updated = await db.acknowledgeIncident(id);
      if (!updated) {
        throw new GraphQLError(`no incident with id ${id}`, { extensions: { code: "NOT_FOUND" } });
      }
      return updated;
    },
  },
};
