import { APIGatewayProxyEvent, APIGatewayProxyResult } from "aws-lambda";
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import {
  DynamoDBDocumentClient,
  ScanCommand,
  GetCommand,
  PutCommand,
  UpdateCommand,
  DeleteCommand,
  BatchWriteCommand,
} from "@aws-sdk/lib-dynamodb";
import { getAuthContext, can, AuthContext } from "./rbac";

const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({}));
const TABLE = process.env.MAIN_TABLE as string;

const RESOURCE_TABLES = [
  "login-users",
  "guardians",
  "children",
  "tutor-assignments",
  "absence-requests",
  "makeup-slots",
  "makeup-matchings",
  "guardian-replies",
  "state-transitions",
  "lesson-schedules",
  "trial-records",
] as const;

type ResourceName = (typeof RESOURCE_TABLES)[number];

const REQUIRED_FIELDS: Record<ResourceName, string[]> = {
  "login-users": ["loginId", "passwordHash", "name", "role", "isActive"],
  guardians: ["guardianName", "childName", "isContactRegistered", "receptionStatus"],
  children: ["guardianId", "name", "category"],
  "tutor-assignments": ["tutorId", "childId", "startDate", "isActive"],
  "absence-requests": ["guardianId", "childId", "absenceDate", "receptionMethod", "status"],
  "makeup-slots": ["date", "startTime", "endTime", "availability"],
  "makeup-matchings": ["absenceRequestId", "childId", "guardianId", "requestedDate", "hasCandidate", "status", "replyConfirmed"],
  "guardian-replies": ["absenceRequestId", "guardianId", "childId", "status", "replyConfirmed"],
  "state-transitions": ["targetId", "targetType", "toState"],
  "lesson-schedules": ["lessonDate", "startTime", "endTime", "tutorId", "childId", "scheduleStatus", "hasChange"],
  "trial-records": ["trialChildId", "tutorId", "trialDate", "progressNote", "isConfirmed", "sendStatus"],
};

function json(statusCode: number, body: unknown): APIGatewayProxyResult {
  return {
    statusCode,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  };
}

function isResourceName(value: string): value is ResourceName {
  return (RESOURCE_TABLES as readonly string[]).includes(value);
}

async function writeAudit(
  auth: AuthContext,
  action: string,
  resource: string,
  targetId: string,
  detail?: unknown,
): Promise<void> {
  await ddb.send(
    new PutCommand({
      TableName: TABLE,
      Item: {
        pk: "AUDIT",
        sk: `${new Date().toISOString()}#${crypto.randomUUID()}`,
        action,
        resource,
        targetId,
        actorId: auth.userId,
        actorName: auth.name,
        actorRole: auth.role,
        detail: detail ?? null,
        createdAt: new Date().toISOString(),
      },
    }),
  );
}

function validate(resource: ResourceName, body: Record<string, unknown>): string[] {
  const errors: string[] = [];
  for (const field of REQUIRED_FIELDS[resource]) {
    if (body[field] === undefined || body[field] === null || body[field] === "") {
      errors.push(`${field} is required`);
    }
  }
  return errors;
}

function parsePath(path: string): { resource?: string; id?: string; bulk: boolean } {
  const parts = path.split("/").filter(Boolean); // ['api', resource, id?, 'bulk'?]
  return {
    resource: parts[1],
    id: parts[2] === "bulk" ? undefined : parts[2],
    bulk: parts[parts.length - 1] === "bulk",
  };
}

async function handleList(resource: ResourceName): Promise<APIGatewayProxyResult> {
  const res = await ddb.send(
    new ScanCommand({
      TableName: TABLE,
      FilterExpression: "#r = :r AND begins_with(pk, :p)",
      ExpressionAttributeNames: { "#r": "resource" },
      ExpressionAttributeValues: { ":r": resource, ":p": "ITEM#" },
    }),
  );
  return json(200, { items: res.Items ?? [] });
}

async function handleGet(resource: ResourceName, id: string): Promise<APIGatewayProxyResult> {
  const res = await ddb.send(
    new GetCommand({ TableName: TABLE, Key: { pk: `ITEM#${resource}`, sk: id } }),
  );
  if (!res.Item) return json(404, { message: "Not found" });
  return json(200, res.Item);
}

async function handleCreate(
  resource: ResourceName,
  body: Record<string, unknown>,
  auth: AuthContext,
): Promise<APIGatewayProxyResult> {
  const errors = validate(resource, body);
  if (errors.length) return json(400, { message: "Validation failed", errors });

  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const item = {
    pk: `ITEM#${resource}`,
    sk: id,
    id,
    resource,
    ...body,
    createdAt: now,
    updatedAt: now,
    createdBy: auth.userId,
  };
  await ddb.send(new PutCommand({ TableName: TABLE, Item: item }));
  await writeAudit(auth, "CREATE", resource, id, { fields: Object.keys(body) });
  return json(201, item);
}

async function handleUpdate(
  resource: ResourceName,
  id: string,
  body: Record<string, unknown>,
  auth: AuthContext,
): Promise<APIGatewayProxyResult> {
  const existing = await ddb.send(
    new GetCommand({ TableName: TABLE, Key: { pk: `ITEM#${resource}`, sk: id } }),
  );
  if (!existing.Item) return json(404, { message: "Not found" });

  const merged = { ...existing.Item, ...body };
  const errors = validate(resource, merged);
  if (errors.length) return json(400, { message: "Validation failed", errors });

  const now = new Date().toISOString();
  const names: Record<string, string> = { "#updatedAt": "updatedAt" };
  const values: Record<string, unknown> = { ":updatedAt": now };
  const sets: string[] = ["#updatedAt = :updatedAt"];
  Object.entries(body).forEach(([k, v], i) => {
    if (k === "id" || k === "pk" || k === "sk") return;
    names[`#f${i}`] = k;
    values[`:v${i}`] = v;
    sets.push(`#f${i} = :v${i}`);
  });

  const res = await ddb.send(
    new UpdateCommand({
      TableName: TABLE,
      Key: { pk: `ITEM#${resource}`, sk: id },
      UpdateExpression: `SET ${sets.join(", ")}`,
      ExpressionAttributeNames: names,
      ExpressionAttributeValues: values,
      ReturnValues: "ALL_NEW",
    }),
  );
  await writeAudit(auth, "UPDATE", resource, id, { fields: Object.keys(body) });
  return json(200, res.Attributes);
}

async function handleDelete(
  resource: ResourceName,
  id: string,
  auth: AuthContext,
): Promise<APIGatewayProxyResult> {
  const existing = await ddb.send(
    new GetCommand({ TableName: TABLE, Key: { pk: `ITEM#${resource}`, sk: id } }),
  );
  if (!existing.Item) return json(404, { message: "Not found" });

  await ddb.send(new DeleteCommand({ TableName: TABLE, Key: { pk: `ITEM#${resource}`, sk: id } }));
  await writeAudit(auth, "DELETE", resource, id);
  return json(200, { message: "Deleted", id });
}

async function handleBulk(
  resource: ResourceName,
  body: { items?: Record<string, unknown>[] },
  auth: AuthContext,
): Promise<APIGatewayProxyResult> {
  if (!Array.isArray(body.items)) {
    return json(400, { message: "items must be an array" });
  }

  const now = new Date().toISOString();
  const errors: string[] = [];
  const writeRequests: { PutRequest: { Item: Record<string, unknown> } }[] = [];

  body.items.forEach((raw, index) => {
    const v = validate(resource, raw);
    if (v.length) {
      errors.push(`item[${index}]: ${v.join(", ")}`);
      return;
    }
    const id = crypto.randomUUID();
    writeRequests.push({
      PutRequest: {
        Item: {
          pk: `ITEM#${resource}`,
          sk: id,
          id,
          resource,
          ...raw,
          createdAt: now,
          updatedAt: now,
          createdBy: auth.userId,
        },
      },
    });
  });

  let imported = 0;
  let failed = body.items.length - writeRequests.length;

  for (let i = 0; i < writeRequests.length; i += 25) {
    const chunk = writeRequests.slice(i, i + 25);
    try {
      let unprocessed: Record<string, unknown> | undefined = { [TABLE]: chunk };
      let attempt = 0;
      while (unprocessed && Object.keys(unprocessed).length && attempt < 5) {
        const res = await ddb.send(new BatchWriteCommand({ RequestItems: unprocessed as never }));
        unprocessed = res.UnprocessedItems as Record<string, unknown> | undefined;
        attempt++;
      }
      const left = unprocessed?.[TABLE] as unknown[] | undefined;
      const leftCount = left?.length ?? 0;
      imported += chunk.length - leftCount;
      failed += leftCount;
      if (leftCount) errors.push(`batch ${i / 25}: ${leftCount} items unprocessed`);
    } catch (e) {
      failed += chunk.length;
      errors.push(`batch ${i / 25}: ${(e as Error).message}`);
    }
  }

  await writeAudit(auth, "BULK_IMPORT", resource, "-", { imported, failed });
  return json(200, { imported, failed, errors });
}

export async function handler(event: APIGatewayProxyEvent): Promise<APIGatewayProxyResult> {
  try {
    const auth = getAuthContext(event);
    if (!auth) return json(403, { message: "Forbidden" });

    const { resource, id, bulk } = parsePath(event.path);
    if (!resource || !isResourceName(resource)) {
      return json(404, { message: "Unknown resource" });
    }

    const method = event.httpMethod;
    let body: Record<string, unknown> = {};
    if (event.body) {
      try {
        body = JSON.parse(event.body);
      } catch {
        return json(400, { message: "Invalid JSON body" });
      }
    }

    if (bulk && method === "POST") {
      if (!can(auth.role, "bulk")) return json(403, { message: "Forbidden" });
      return await handleBulk(resource, body as { items?: Record<string, unknown>[] }, auth);
    }

    switch (method) {
      case "GET":
        if (!can(auth.role, "read")) return json(403, { message: "Forbidden" });
        return id ? await handleGet(resource, id) : await handleList(resource);

      case "POST":
        if (!can(auth.role, "write")) return json(403, { message: "Forbidden" });
        return await handleCreate(resource, body, auth);

      case "PUT":
      case "PATCH":
        if (!can(auth.role, "write")) return json(403, { message: "Forbidden" });
        if (!id) return json(400, { message: "id is required" });
        return await handleUpdate(resource, id, body, auth);

      case "DELETE":
        if (!can(auth.role, "delete")) return json(403, { message: "Forbidden" });
        if (!id) return json(400, { message: "id is required" });
        return await handleDelete(resource, id, auth);

      default:
        return json(405, { message: "Method not allowed" });
    }
  } catch (err) {
    console.error(err);
    return json(500, { message: "Internal server error" });
  }
}