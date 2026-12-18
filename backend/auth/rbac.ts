import { APIGatewayProxyEvent } from "aws-lambda";

export type Role = "admin" | "operator" | "viewer";

export interface AuthContext {
  userId: string;
  name: string;
  role: Role;
}

const ROLE_PERMISSIONS: Record<Role, { read: boolean; write: boolean; bulk: boolean; delete: boolean }> = {
  admin: { read: true, write: true, bulk: true, delete: true },
  operator: { read: true, write: true, bulk: true, delete: false },
  viewer: { read: true, write: false, bulk: false, delete: false },
};

export function getAuthContext(event: APIGatewayProxyEvent): AuthContext | null {
  const claims = event.requestContext?.authorizer?.claims as Record<string, string> | undefined;
  if (!claims) return null;
  const role = claims["custom:role"] as Role | undefined;
  if (!role || !(role in ROLE_PERMISSIONS)) return null;
  return {
    userId: claims.sub,
    name: claims.name ?? claims.email ?? claims.sub,
    role,
  };
}

export function can(role: Role, action: "read" | "write" | "bulk" | "delete"): boolean {
  return ROLE_PERMISSIONS[role][action];
}