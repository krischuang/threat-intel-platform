import type { YogaInitialContext } from "graphql-yoga";
import { AuthError, verifyToken, type AuthenticatedSubject } from "../auth/auth.js";

export interface GraphQLContext extends YogaInitialContext {
  subject: AuthenticatedSubject;
}

/** Every request must carry a valid bearer token — there is no
 * unauthenticated query path, including introspection-only queries. */
export async function buildContext(initial: YogaInitialContext): Promise<GraphQLContext> {
  const header = initial.request.headers.get("authorization") ?? "";
  const match = /^Bearer (.+)$/.exec(header);
  if (!match) {
    throw new AuthError("missing bearer token");
  }
  const subject = await verifyToken(match[1]!);
  return { ...initial, subject };
}
