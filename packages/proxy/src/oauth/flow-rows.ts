import { prisma } from "../db.js";
import type { AuthorizationRequest, Prisma } from "../generated/prisma/client.js";
import { setFlowRef } from "../request-context.js";

// Every load or create of an AuthorizationRequest goes through here, so the
// request's log lines are always tagged with the flow's flowRef.

/** First matching flow row, or null. Tags the request's logs when found. */
export async function findFlowRow(where: Prisma.AuthorizationRequestWhereInput): Promise<AuthorizationRequest | null> {
  const row = await prisma.authorizationRequest.findFirst({ where });
  if (row) setFlowRef(row.flowRef);
  return row;
}

/** Creates a flow row and tags the request's logs with its flowRef. */
export async function createFlowRow(data: Prisma.AuthorizationRequestCreateInput): Promise<AuthorizationRequest> {
  const row = await prisma.authorizationRequest.create({ data });
  setFlowRef(row.flowRef);
  return row;
}
