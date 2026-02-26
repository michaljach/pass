import type { Envelope } from "./crypto";

const API_BASE = import.meta.env.VITE_API_BASE ?? "http://localhost:8080";

type APIError = {
  error?: {
    code?: string;
    message?: string;
  };
};

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {})
    }
  });

  if (!res.ok) {
    const payload = (await res.json().catch(() => ({}))) as APIError;
    throw new Error(payload.error?.message ?? `Request failed: ${res.status}`);
  }

  return (await res.json()) as T;
}

export type RegisterInput = {
  email: string;
  authVerifier: string;
  kdf: { alg: string; m: number; t: number; p: number; salt: string };
  accountPublicKey: string;
  encryptedAccountMaterial: Envelope;
  device: { name: string; platform: string };
};

export type AuthResponse = {
  user_id: string;
  device_id: string;
  access_token: string;
  refresh_token: string;
  expires_in: number;
};

export type PreloginResponse = {
  exists: boolean;
  user_id?: string;
  kdf?: { alg: string; m: number; t: number; p: number; salt: string };
};

export type MeResponse = {
  user_id: string;
  email: string;
  kdf: { alg: string; m: number; t: number; p: number; salt: string };
  account_public_key: string;
  encrypted_account_material: Envelope;
  device_id: string;
};

export type CreateVaultResponse = {
  vault_id: string;
  revision: number;
  key_version: number;
};

export type VaultSummary = {
  vault_id: string;
  name_enc: Envelope;
  description_enc?: Envelope;
  revision: number;
  role: string;
  key_version: number;
  wrapped_vault_key: Envelope;
};

export type ListVaultsResponse = {
  vaults: VaultSummary[];
};

export type CreateItemResponse = {
  item_id: string;
  revision: number;
  item_version: number;
};

export type ItemSummary = {
  item_id: string;
  latest_version: number;
  latest_revision: number;
  deleted: boolean;
  updated_at: string;
};

export type ListItemsResponse = {
  items: ItemSummary[];
  next_cursor: string;
};

export type ItemPayloadResponse = {
  item_id: string;
  latest_version: number;
  latest_revision: number;
  deleted: boolean;
  updated_at: string;
  wrapped_item_key: Envelope;
  payload_enc: Envelope;
};

export type ItemVersion = {
  version: number;
  revision: number;
  wrapped_item_key: Envelope;
  payload_enc: Envelope;
  created_at: string;
};

export type ItemVersionsResponse = {
  versions: ItemVersion[];
};

export type SyncChange = {
  seq: number;
  type: string;
  vault_id?: string;
  item_id?: string;
  payload: Record<string, unknown>;
  at: string;
};

export type SyncResponse = {
  changes: SyncChange[];
  next_cursor: number;
};

export async function register(input: RegisterInput): Promise<AuthResponse> {
  return request<AuthResponse>("/v1/auth/register", {
    method: "POST",
    body: JSON.stringify({
      email: input.email,
      auth_verifier: input.authVerifier,
      kdf: input.kdf,
      account_public_key: input.accountPublicKey,
      encrypted_account_material: input.encryptedAccountMaterial,
      device: input.device
    })
  });
}

export async function prelogin(email: string): Promise<PreloginResponse> {
  return request<PreloginResponse>("/v1/auth/prelogin", {
    method: "POST",
    body: JSON.stringify({ email })
  });
}

export async function login(input: { email: string; authVerifier: string; device: { name: string; platform: string } }): Promise<AuthResponse> {
  return request<AuthResponse>("/v1/auth/login", {
    method: "POST",
    body: JSON.stringify({
      email: input.email,
      auth_verifier: input.authVerifier,
      device: input.device
    })
  });
}

export async function me(accessToken: string): Promise<MeResponse> {
  return request<MeResponse>("/v1/me", {
    headers: {
      Authorization: `Bearer ${accessToken}`
    }
  });
}

export async function createVault(accessToken: string, body: {
  name_enc: Envelope;
  description_enc?: Envelope;
  wrapped_vault_key: Envelope;
}): Promise<CreateVaultResponse> {
  return request<CreateVaultResponse>("/v1/vaults", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`
    },
    body: JSON.stringify(body)
  });
}

export async function listVaults(accessToken: string): Promise<ListVaultsResponse> {
  return request<ListVaultsResponse>("/v1/vaults", {
    headers: {
      Authorization: `Bearer ${accessToken}`
    }
  });
}

export async function createItem(accessToken: string, vaultID: string, body: {
  item_id?: string;
  base_revision: number;
  wrapped_item_key: Envelope;
  payload_enc: Envelope;
}): Promise<CreateItemResponse> {
  return request<CreateItemResponse>(`/v1/vaults/${vaultID}/items`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`
    },
    body: JSON.stringify(body)
  });
}

export async function listItems(accessToken: string, vaultID: string): Promise<ListItemsResponse> {
  return request<ListItemsResponse>(`/v1/vaults/${vaultID}/items?limit=200`, {
    headers: {
      Authorization: `Bearer ${accessToken}`
    }
  });
}

export async function getItem(accessToken: string, vaultID: string, itemID: string): Promise<ItemPayloadResponse> {
  return request<ItemPayloadResponse>(`/v1/vaults/${vaultID}/items/${itemID}`, {
    headers: {
      Authorization: `Bearer ${accessToken}`
    }
  });
}

export async function updateItem(accessToken: string, vaultID: string, itemID: string, body: {
  base_revision: number;
  wrapped_item_key?: Envelope;
  payload_enc: Envelope;
}): Promise<CreateItemResponse> {
  return request<CreateItemResponse>(`/v1/vaults/${vaultID}/items/${itemID}`, {
    method: "PUT",
    headers: {
      Authorization: `Bearer ${accessToken}`
    },
    body: JSON.stringify(body)
  });
}

export async function deleteItem(accessToken: string, vaultID: string, itemID: string, baseRevision: number): Promise<{ item_id: string; revision: number; deleted: boolean }> {
  return request<{ item_id: string; revision: number; deleted: boolean }>(`/v1/vaults/${vaultID}/items/${itemID}`, {
    method: "DELETE",
    headers: {
      Authorization: `Bearer ${accessToken}`
    },
    body: JSON.stringify({ base_revision: baseRevision })
  });
}

export async function restoreItem(accessToken: string, vaultID: string, itemID: string, baseRevision: number): Promise<{ item_id: string; revision: number; deleted: boolean }> {
  return request<{ item_id: string; revision: number; deleted: boolean }>(`/v1/vaults/${vaultID}/items/${itemID}/restore`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`
    },
    body: JSON.stringify({ base_revision: baseRevision })
  });
}

export async function listItemVersions(accessToken: string, vaultID: string, itemID: string): Promise<ItemVersionsResponse> {
  return request<ItemVersionsResponse>(`/v1/vaults/${vaultID}/items/${itemID}/versions`, {
    headers: {
      Authorization: `Bearer ${accessToken}`
    }
  });
}

export async function sync(accessToken: string, cursor: number): Promise<SyncResponse> {
  return request<SyncResponse>(`/v1/sync?cursor=${cursor}&limit=200`, {
    headers: {
      Authorization: `Bearer ${accessToken}`
    }
  });
}

export function createSyncEventSource(accessToken: string, cursor: number): EventSource {
  const url = `${API_BASE}/v1/sync/stream?cursor=${cursor}&access_token=${encodeURIComponent(accessToken)}`;
  return new EventSource(url);
}
