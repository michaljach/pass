import { FormEvent, useEffect, useMemo, useRef, useState } from "react";
import { NavLink, Navigate, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import {
  createItem,
  createSyncEventSource,
  createVault,
  deleteItem,
  getItem,
  listItemVersions,
  listItems,
  listVaults,
  login,
  me,
  prelogin,
  register,
  restoreItem,
  sync,
  updateItem,
  type AuthResponse,
  type ItemVersion,
  type SyncChange,
  type VaultSummary
} from "./lib/api";
import { fromBase64Url, toBase64Url } from "./lib/base64";
import {
  authVerifier,
  createSigningKeypair,
  decryptJSON,
  deriveMasterKey,
  encryptJSON,
  randomBytes,
  unwrapKey,
  wrapKey,
  type Envelope
} from "./lib/crypto";

type Mode = "register" | "login";

type VaultState = {
  id: string;
  name: string;
  role: string;
  key: Uint8Array;
  revision: number;
};

type SessionState = {
  accessToken: string;
  userID: string;
  deviceID: string;
  accountKey: Uint8Array;
  email: string;
};

type LoginField = {
  id: string;
  kind: string;
  value: string;
};

type LoginPayload = {
  type: string;
  title: string;
  fields: LoginField[];
  uris?: string[];
  notes?: string;
};

type ItemState = {
  id: string;
  deleted: boolean;
  latestVersion: number;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  itemKey: Uint8Array;
};

type VersionRow = {
  version: number;
  revision: number;
  createdAt: string;
  title: string;
};

type PersistedSession = {
  accessToken: string;
  userID: string;
  deviceID: string;
  accountKey: string;
  email: string;
};

const SESSION_STORAGE_KEY = "pass.session.v1";
const CURSOR_STORAGE_KEY = "pass.cursor.v1";

function deviceName(): string {
  const platform = navigator.platform || "web";
  return `Web ${platform}`;
}

function loginSummary(auth: AuthResponse) {
  return {
    accessToken: auth.access_token,
    userID: auth.user_id,
    deviceID: auth.device_id
  };
}

function serializeSession(session: SessionState): PersistedSession {
  return {
    accessToken: session.accessToken,
    userID: session.userID,
    deviceID: session.deviceID,
    accountKey: toBase64Url(session.accountKey),
    email: session.email
  };
}

function deserializeSession(raw: unknown): SessionState | null {
  if (!raw || typeof raw !== "object") {
    return null;
  }

  const candidate = raw as Partial<PersistedSession>;
  if (
    typeof candidate.accessToken !== "string" ||
    typeof candidate.userID !== "string" ||
    typeof candidate.deviceID !== "string" ||
    typeof candidate.accountKey !== "string" ||
    typeof candidate.email !== "string"
  ) {
    return null;
  }

  try {
    return {
      accessToken: candidate.accessToken,
      userID: candidate.userID,
      deviceID: candidate.deviceID,
      accountKey: fromBase64Url(candidate.accountKey),
      email: candidate.email
    };
  } catch {
    return null;
  }
}

function fieldValue(payload: LoginPayload, id: string): string {
  return payload.fields.find((field) => field.id === id)?.value ?? "";
}

function toLoginPayload(fields: {
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
}): LoginPayload {
  return {
    type: "login",
    title: fields.title,
    fields: [
      { id: "username", kind: "text", value: fields.username },
      { id: "password", kind: "concealed", value: fields.password }
    ],
    uris: [fields.url],
    notes: fields.notes
  };
}

async function hydrateVault(vault: VaultSummary, accountKey: Uint8Array): Promise<VaultState> {
  const vaultKey = await unwrapKey(accountKey, vault.wrapped_vault_key as Envelope);
  const namePayload = await decryptJSON<{ name?: string }>(vaultKey, vault.name_enc as Envelope).catch(
    () => ({ name: "Encrypted Vault" })
  );

  return {
    id: vault.vault_id,
    name: namePayload.name?.trim() || "Encrypted Vault",
    role: vault.role,
    key: vaultKey,
    revision: vault.revision
  };
}

function AuthView(props: {
  mode: Mode;
  setMode: (next: Mode) => void;
  email: string;
  setEmail: (next: string) => void;
  password: string;
  setPassword: (next: string) => void;
  busy: boolean;
  onSubmit: (event: FormEvent) => Promise<void>;
  message: string;
}) {
  const { mode, setMode, email, setEmail, password, setPassword, busy, onSubmit, message } = props;

  return (
    <main className="auth-shell">
      <section className="auth-card">
        <div className="auth-header">
          <h1>Pass</h1>
          <p>Secure vault manager with live sync</p>
          <code className="status-pill">{message}</code>
        </div>

        <div className="tabs">
          <button className={mode === "register" ? "active" : ""} onClick={() => setMode("register")} disabled={busy}>
            Register
          </button>
          <button className={mode === "login" ? "active" : ""} onClick={() => setMode("login")} disabled={busy}>
            Login
          </button>
        </div>

        <form className="stack" onSubmit={(event) => void onSubmit(event)}>
          <label>
            Email
            <input value={email} onChange={(event) => setEmail(event.target.value)} required type="email" autoComplete="email" />
          </label>
          <label>
            Master Password
            <input
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              required
              type="password"
              autoComplete={mode === "register" ? "new-password" : "current-password"}
            />
          </label>
          <button disabled={busy} type="submit">
            {busy ? "Working..." : mode === "register" ? "Create account" : "Unlock"}
          </button>
        </form>
      </section>
    </main>
  );
}

export default function App() {
  const navigate = useNavigate();
  const location = useLocation();

  const [mode, setMode] = useState<Mode>("register");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [vaultName, setVaultName] = useState("Personal");
  const [selectedVaultID, setSelectedVaultID] = useState("");
  const [selectedItemID, setSelectedItemID] = useState("");
  const [itemTitle, setItemTitle] = useState("Example Login");
  const [itemUsername, setItemUsername] = useState("alice@example.com");
  const [itemPassword, setItemPassword] = useState("change-me");
  const [itemURL, setItemURL] = useState("https://example.com");
  const [itemNotes, setItemNotes] = useState("Created from MVP UI");
  const [session, setSession] = useState<SessionState | null>(null);
  const [vaults, setVaults] = useState<VaultState[]>([]);
  const [itemsByVault, setItemsByVault] = useState<Record<string, ItemState[]>>({});
  const [cursor, setCursor] = useState(0);
  const [events, setEvents] = useState<SyncChange[]>([]);
  const [versionRows, setVersionRows] = useState<VersionRow[]>([]);
  const [busy, setBusy] = useState(false);
  const [hydratingSession, setHydratingSession] = useState(true);
  const [message, setMessage] = useState("Ready");

  const streamRef = useRef<EventSource | null>(null);
  const sessionRef = useRef<SessionState | null>(null);
  const vaultsRef = useRef<VaultState[]>([]);
  const selectedVaultIDRef = useRef("");
  const hydratingSessionRef = useRef(true);
  const refreshInFlightRef = useRef<Record<string, Promise<void> | undefined>>({});
  const refreshQueuedRef = useRef<Record<string, boolean>>({});

  useEffect(() => {
    sessionRef.current = session;
  }, [session]);

  useEffect(() => {
    vaultsRef.current = vaults;
  }, [vaults]);

  useEffect(() => {
    selectedVaultIDRef.current = selectedVaultID;
  }, [selectedVaultID]);

  useEffect(() => {
    hydratingSessionRef.current = hydratingSession;
  }, [hydratingSession]);

  const selectedVault = useMemo(
    () => vaults.find((vault) => vault.id === selectedVaultID),
    [selectedVaultID, vaults]
  );

  const selectedItems = useMemo(
    () => (selectedVaultID ? itemsByVault[selectedVaultID] ?? [] : []),
    [itemsByVault, selectedVaultID]
  );

  const selectedItem = useMemo(
    () => selectedItems.find((item) => item.id === selectedItemID) ?? null,
    [selectedItems, selectedItemID]
  );

  async function loadVaultsFromServer(accessToken: string, accountKey: Uint8Array): Promise<VaultState[]> {
    const response = await listVaults(accessToken);
    const nextVaults = await Promise.all(response.vaults.map((vault) => hydrateVault(vault, accountKey)));
    setVaults(nextVaults);
    if (nextVaults.length > 0) {
      setSelectedVaultID((current) => current || nextVaults[0].id);
    } else {
      setSelectedVaultID("");
    }
    return nextVaults;
  }

  function loadItemIntoEditor(item: ItemState) {
    setSelectedItemID(item.id);
    setItemTitle(item.title);
    setItemUsername(item.username);
    setItemPassword(item.password);
    setItemURL(item.url);
    setItemNotes(item.notes);
  }

  async function refreshVaultItemsByID(vaultID: string) {
    const currentSession = sessionRef.current;
    if (!currentSession) {
      return;
    }

    const vault = vaultsRef.current.find((entry) => entry.id === vaultID);
    if (!vault) {
      return;
    }

    const summaries = await listItems(currentSession.accessToken, vault.id);
    const hydrated = await Promise.all(
      summaries.items.map(async (summary) => {
        try {
          const detail = await getItem(currentSession.accessToken, vault.id, summary.item_id);
          const itemKey = await unwrapKey(vault.key, detail.wrapped_item_key as Envelope);
          const payload = await decryptJSON<LoginPayload>(itemKey, detail.payload_enc as Envelope);
          return {
            id: summary.item_id,
            deleted: detail.deleted,
            latestVersion: detail.latest_version,
            title: payload.title,
            username: fieldValue(payload, "username"),
            password: fieldValue(payload, "password"),
            url: payload.uris?.[0] ?? "",
            notes: payload.notes ?? "",
            itemKey
          } as ItemState;
        } catch {
          return null;
        }
      })
    );

    const nextItems = hydrated.filter((item): item is ItemState => item !== null);
    setItemsByVault((current) => ({ ...current, [vault.id]: nextItems }));
    if (selectedItemID && !nextItems.some((item) => item.id === selectedItemID)) {
      setSelectedItemID("");
      setVersionRows([]);
    }
  }

  function requestVaultRefresh(vaultID: string): Promise<void> {
    if (!vaultID) {
      return Promise.resolve();
    }

    const existing = refreshInFlightRef.current[vaultID];
    if (existing) {
      refreshQueuedRef.current[vaultID] = true;
      return existing;
    }

    const run = (async () => {
      try {
        do {
          refreshQueuedRef.current[vaultID] = false;
          await refreshVaultItemsByID(vaultID);
        } while (refreshQueuedRef.current[vaultID]);
      } finally {
        delete refreshInFlightRef.current[vaultID];
      }
    })();

    refreshInFlightRef.current[vaultID] = run;
    return run;
  }

  useEffect(() => {
    let cancelled = false;

    async function restoreSession() {
      try {
        const raw = window.localStorage.getItem(SESSION_STORAGE_KEY);
        const rawCursor = window.localStorage.getItem(CURSOR_STORAGE_KEY);
        if (rawCursor) {
          const parsedCursor = Number.parseInt(rawCursor, 10);
          if (Number.isFinite(parsedCursor) && parsedCursor >= 0) {
            setCursor(parsedCursor);
          }
        }

        if (!raw) {
          return;
        }

        const restored = deserializeSession(JSON.parse(raw));
        if (!restored) {
          window.localStorage.removeItem(SESSION_STORAGE_KEY);
          return;
        }

        setSession(restored);
        sessionRef.current = restored;
        const restoredVaults = await loadVaultsFromServer(restored.accessToken, restored.accountKey);
        if (restoredVaults.length > 0) {
          navigate(`/vaults/${restoredVaults[0].id}`, { replace: true });
        }

        if (!cancelled) {
          setMessage("Session restored");
        }
      } catch {
        window.localStorage.removeItem(SESSION_STORAGE_KEY);
        window.localStorage.removeItem(CURSOR_STORAGE_KEY);
        if (!cancelled) {
          setSession(null);
          setVaults([]);
          setItemsByVault({});
          setSelectedVaultID("");
          setSelectedItemID("");
          setVersionRows([]);
          setMessage("Session expired, log in again");
        }
      } finally {
        if (!cancelled) {
          setHydratingSession(false);
        }
      }
    }

    void restoreSession();

    return () => {
      cancelled = true;
    };
  }, [navigate]);

  useEffect(() => {
    try {
      if (!session) {
        window.localStorage.removeItem(SESSION_STORAGE_KEY);
        return;
      }
      window.localStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(serializeSession(session)));
    } catch {
      setMessage("Session storage unavailable");
    }
  }, [session]);

  useEffect(() => {
    try {
      if (!session) {
        window.localStorage.removeItem(CURSOR_STORAGE_KEY);
        return;
      }
      window.localStorage.setItem(CURSOR_STORAGE_KEY, String(cursor));
    } catch {
      setMessage("Session storage unavailable");
    }
  }, [cursor, session]);

  useEffect(() => {
    if (!session || !selectedVaultID || hydratingSession) {
      return;
    }
    void requestVaultRefresh(selectedVaultID);
  }, [session, selectedVaultID, hydratingSession]);

  useEffect(() => {
    if (!session) {
      if (streamRef.current) {
        streamRef.current.close();
        streamRef.current = null;
      }
      return;
    }

    if (streamRef.current) {
      streamRef.current.close();
      streamRef.current = null;
    }

    const es = createSyncEventSource(session.accessToken, cursor);
    streamRef.current = es;

    const onChange = (event: Event) => {
      const messageEvent = event as MessageEvent<string>;
      const change = JSON.parse(messageEvent.data) as SyncChange;
      applySync([change], change.seq);
      setMessage(`Live sync event: ${change.type}`);

      const currentSession = sessionRef.current;
      const currentVaultID = selectedVaultIDRef.current;
      if (!currentSession || !currentVaultID || hydratingSessionRef.current) {
        return;
      }
      if (!change.vault_id || change.vault_id !== currentVaultID) {
        return;
      }
      void requestVaultRefresh(currentVaultID);
    };

    const onError = () => {
      setMessage("Live sync reconnecting...");
    };

    es.addEventListener("change", onChange as EventListener);
    es.addEventListener("error", onError as EventListener);

    return () => {
      es.removeEventListener("change", onChange as EventListener);
      es.removeEventListener("error", onError as EventListener);
      es.close();
    };
  }, [session, cursor]);

  useEffect(() => {
    if (!session || hydratingSession) {
      return;
    }

    const vaultPathMatch = location.pathname.match(/^\/vaults\/([\w-]+)$/);
    if (vaultPathMatch) {
      const routeVaultID = vaultPathMatch[1];
      if (routeVaultID !== selectedVaultID) {
        setSelectedVaultID(routeVaultID);
      }
      return;
    }

    if (location.pathname === "/" || location.pathname === "/vaults" || location.pathname === "/auth") {
      if (selectedVaultID) {
        navigate(`/vaults/${selectedVaultID}`, { replace: true });
      } else {
        navigate("/vaults", { replace: true });
      }
    }
  }, [session, hydratingSession, location.pathname, selectedVaultID, navigate]);

  async function handleAuthSubmit(event: FormEvent) {
    if (mode === "register") {
      await doRegister(event);
      return;
    }
    await doLogin(event);
  }

  async function doRegister(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    try {
      const salt = await randomBytes(16);
      const masterKey = await deriveMasterKey({
        password,
        salt,
        mCostKiB: 262144,
        tCost: 3
      });
      const verifier = await authVerifier(masterKey);
      const accountKey = await randomBytes(32);
      const signing = await createSigningKeypair();

      const accountMaterial = await encryptJSON(
        masterKey,
        {
          aek: toBase64Url(accountKey),
          sign_sk: toBase64Url(signing.privateKey)
        },
        { scope: "account-material" }
      );

      const auth = await register({
        email,
        authVerifier: toBase64Url(verifier),
        kdf: {
          alg: "argon2id",
          m: 262144,
          t: 3,
          p: 1,
          salt: toBase64Url(salt)
        },
        accountPublicKey: toBase64Url(signing.publicKey),
        encryptedAccountMaterial: accountMaterial,
        device: { name: deviceName(), platform: "web" }
      });

      const basics = loginSummary(auth);
      const nextSession = { ...basics, accountKey, email };
      setSession(nextSession);
      setVaults([]);
      setItemsByVault({});
      setSelectedVaultID("");
      setSelectedItemID("");
      setMessage("Registered and unlocked");
      navigate("/vaults", { replace: true });
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function doLogin(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    try {
      const pre = await prelogin(email);
      if (!pre.exists || !pre.kdf) {
        throw new Error("Account not found");
      }

      const masterKey = await deriveMasterKey({
        password,
        salt: fromBase64Url(pre.kdf.salt),
        mCostKiB: pre.kdf.m,
        tCost: pre.kdf.t
      });
      const verifier = await authVerifier(masterKey);
      const auth = await login({
        email,
        authVerifier: toBase64Url(verifier),
        device: { name: deviceName(), platform: "web" }
      });

      const profile = await me(auth.access_token);
      const accountMaterial = await decryptJSON<{ aek: string }>(
        masterKey,
        profile.encrypted_account_material as Envelope
      );

      const nextSession: SessionState = {
        ...loginSummary(auth),
        accountKey: fromBase64Url(accountMaterial.aek),
        email: profile.email
      };

      setSession(nextSession);
      const nextVaults = await loadVaultsFromServer(nextSession.accessToken, nextSession.accountKey);
      if (nextVaults.length > 0) {
        navigate(`/vaults/${nextVaults[0].id}`, { replace: true });
      } else {
        navigate("/vaults", { replace: true });
      }
      setMessage("Logged in and unlocked");
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function doCreateVault(event: FormEvent) {
    event.preventDefault();
    if (!session) {
      return;
    }

    setBusy(true);
    try {
      const vaultKey = await randomBytes(32);
      const nameEnc = await encryptJSON(vaultKey, { name: vaultName }, { scope: "vault-name" });
      const wrappedVaultKey = await wrapKey(session.accountKey, vaultKey, "vault-key");

      const created = await createVault(session.accessToken, {
        name_enc: nameEnc,
        wrapped_vault_key: wrappedVaultKey
      });

      const nextVault: VaultState = {
        id: created.vault_id,
        name: vaultName,
        role: "owner",
        key: vaultKey,
        revision: created.revision
      };

      setVaults((current) => [...current, nextVault]);
      setSelectedVaultID(nextVault.id);
      setVaultName("Personal");
      navigate(`/vaults/${nextVault.id}`);
      setMessage(`Created vault ${nextVault.name}`);
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function doCreateItem(event: FormEvent) {
    event.preventDefault();
    if (!session || !selectedVault) {
      return;
    }

    setBusy(true);
    try {
      const itemKey = await randomBytes(32);
      const wrappedItemKey = await wrapKey(selectedVault.key, itemKey, "item-key");
      const payload = toLoginPayload({
        title: itemTitle,
        username: itemUsername,
        password: itemPassword,
        url: itemURL,
        notes: itemNotes
      });

      const payloadEnc = await encryptJSON(itemKey, payload, {
        scope: "item",
        vault_id: selectedVault.id
      });

      const created = await createItem(session.accessToken, selectedVault.id, {
        base_revision: selectedVault.revision,
        wrapped_item_key: wrappedItemKey,
        payload_enc: payloadEnc
      });

      setVaults((current) =>
        current.map((vault) =>
          vault.id === selectedVault.id ? { ...vault, revision: created.revision } : vault
        )
      );
      await requestVaultRefresh(selectedVault.id);
      setSelectedItemID(created.item_id);
      setMessage(`Created item ${created.item_id}`);
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function doLoadItem(itemID: string) {
    if (!session || !selectedVault) {
      return;
    }

    setBusy(true);
    try {
      const detail = await getItem(session.accessToken, selectedVault.id, itemID);
      const itemKey = await unwrapKey(selectedVault.key, detail.wrapped_item_key as Envelope);
      const payload = await decryptJSON<LoginPayload>(itemKey, detail.payload_enc as Envelope);

      const hydrated: ItemState = {
        id: detail.item_id,
        deleted: detail.deleted,
        latestVersion: detail.latest_version,
        title: payload.title,
        username: fieldValue(payload, "username"),
        password: fieldValue(payload, "password"),
        url: payload.uris?.[0] ?? "",
        notes: payload.notes ?? "",
        itemKey
      };

      setItemsByVault((current) => {
        const existing = current[selectedVault.id] ?? [];
        const next = existing.map((entry) => (entry.id === hydrated.id ? hydrated : entry));
        if (!next.some((entry) => entry.id === hydrated.id)) {
          next.push(hydrated);
        }
        return { ...current, [selectedVault.id]: next };
      });

      loadItemIntoEditor(hydrated);
      setVersionRows([]);
      setMessage(`Loaded item ${itemID}`);
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function doUpdateItem(event: FormEvent) {
    event.preventDefault();
    if (!session || !selectedVault || !selectedItem) {
      return;
    }
    if (selectedItem.deleted) {
      setMessage("Restore item before updating it");
      return;
    }

    setBusy(true);
    try {
      const payload = toLoginPayload({
        title: itemTitle,
        username: itemUsername,
        password: itemPassword,
        url: itemURL,
        notes: itemNotes
      });

      const payloadEnc = await encryptJSON(selectedItem.itemKey, payload, {
        scope: "item",
        vault_id: selectedVault.id,
        item_id: selectedItem.id
      });

      const updated = await updateItem(session.accessToken, selectedVault.id, selectedItem.id, {
        base_revision: selectedVault.revision,
        payload_enc: payloadEnc
      });

      setVaults((current) =>
        current.map((vault) =>
          vault.id === selectedVault.id ? { ...vault, revision: updated.revision } : vault
        )
      );
      await requestVaultRefresh(selectedVault.id);
      setMessage(`Updated item ${selectedItem.id}`);
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function doDeleteRestore(item: ItemState) {
    if (!session || !selectedVault) {
      return;
    }

    setBusy(true);
    try {
      const response = item.deleted
        ? await restoreItem(session.accessToken, selectedVault.id, item.id, selectedVault.revision)
        : await deleteItem(session.accessToken, selectedVault.id, item.id, selectedVault.revision);

      setVaults((current) =>
        current.map((vault) =>
          vault.id === selectedVault.id ? { ...vault, revision: response.revision } : vault
        )
      );
      await requestVaultRefresh(selectedVault.id);
      setMessage(item.deleted ? `Restored item ${item.id}` : `Deleted item ${item.id}`);
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function doShowVersions(item: ItemState) {
    if (!session || !selectedVault) {
      return;
    }

    setBusy(true);
    try {
      const response = await listItemVersions(session.accessToken, selectedVault.id, item.id);
      const decoded = await Promise.all(
        response.versions.map(async (version: ItemVersion) => {
          const versionKey = await unwrapKey(selectedVault.key, version.wrapped_item_key as Envelope);
          const payload = await decryptJSON<LoginPayload>(versionKey, version.payload_enc as Envelope).catch(
            () => ({ title: "Encrypted version" } as LoginPayload)
          );
          return {
            version: version.version,
            revision: version.revision,
            createdAt: version.created_at,
            title: payload.title || "Encrypted version"
          };
        })
      );
      setVersionRows(decoded);
      setMessage(`Loaded ${decoded.length} version(s) for ${item.id}`);
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function applySync(changes: SyncChange[], nextCursor: number) {
    if (changes.length > 0) {
      setEvents((current) => [...changes.slice().reverse(), ...current].slice(0, 120));
      setVaults((current) => {
        let copy = [...current];
        for (const change of changes) {
          const payload = change.payload;
          const vaultID = typeof payload.vault_id === "string" ? payload.vault_id : change.vault_id;
          const revision = typeof payload.revision === "number" ? payload.revision : undefined;
          if (!vaultID || revision === undefined) {
            continue;
          }
          copy = copy.map((vault) =>
            vault.id === vaultID && revision > vault.revision ? { ...vault, revision } : vault
          );
        }
        return copy;
      });
    }
    setCursor((current) => Math.max(current, nextCursor));
  }

  async function doSyncNow() {
    if (!session) {
      return;
    }

    setBusy(true);
    try {
      const next = await sync(session.accessToken, cursor);
      applySync(next.changes, next.next_cursor);
      if (selectedVault) {
        await requestVaultRefresh(selectedVault.id);
      }
      setMessage(`Synced ${next.changes.length} change(s)`);
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function switchVault(vaultID: string) {
    setSelectedVaultID(vaultID);
    setSelectedItemID("");
    setVersionRows([]);
    navigate(`/vaults/${vaultID}`);
  }

  function clearEditor() {
    setSelectedItemID("");
    setItemTitle("Example Login");
    setItemUsername("alice@example.com");
    setItemPassword("change-me");
    setItemURL("https://example.com");
    setItemNotes("Created from MVP UI");
  }

  function lock() {
    setSession(null);
    setVaults([]);
    setItemsByVault({});
    setEvents([]);
    setCursor(0);
    setSelectedVaultID("");
    setSelectedItemID("");
    setVersionRows([]);
    window.localStorage.removeItem(SESSION_STORAGE_KEY);
    window.localStorage.removeItem(CURSOR_STORAGE_KEY);
    setMessage("Locked");
    navigate("/auth", { replace: true });
  }

  if (hydratingSession) {
    return (
      <main className="auth-shell">
        <section className="auth-card">
          <p>Restoring session...</p>
        </section>
      </main>
    );
  }

  if (!session) {
    return (
      <AuthView
        mode={mode}
        setMode={setMode}
        email={email}
        setEmail={setEmail}
        password={password}
        setPassword={setPassword}
        busy={busy}
        onSubmit={handleAuthSubmit}
        message={message}
      />
    );
  }

  return (
    <div className="app-frame">
      <aside className="sidebar">
        <div className="sidebar-brand">
          <h1>Pass</h1>
          <p>Vault Console</p>
        </div>

        <form className="stack sidebar-create" onSubmit={(event) => void doCreateVault(event)}>
          <label>
            New Vault
            <input value={vaultName} onChange={(event) => setVaultName(event.target.value)} required />
          </label>
          <button disabled={busy} type="submit">Create</button>
        </form>

        <nav className="sidebar-nav">
          <NavLink to={selectedVaultID ? `/vaults/${selectedVaultID}` : "/vaults"} className={({ isActive }) => isActive ? "nav-link active" : "nav-link"}>
            Vault Workspace
          </NavLink>
          <NavLink to="/activity" className={({ isActive }) => isActive ? "nav-link active" : "nav-link"}>
            Activity
          </NavLink>
          <NavLink to="/settings" className={({ isActive }) => isActive ? "nav-link active" : "nav-link"}>
            Settings
          </NavLink>
        </nav>

        <div className="sidebar-vaults">
          <p className="sidebar-label">Vaults</p>
          <ul>
            {vaults.map((vault) => (
              <li key={vault.id}>
                <button
                  type="button"
                  className={selectedVaultID === vault.id ? "vault-pill active" : "vault-pill"}
                  onClick={() => switchVault(vault.id)}
                >
                  <span>{vault.name}</span>
                  <small>rev {vault.revision}</small>
                </button>
              </li>
            ))}
            {vaults.length === 0 ? <li className="small">No vaults yet</li> : null}
          </ul>
        </div>
      </aside>

      <section className="main-panel">
        <header className="topbar card">
          <div>
            <strong>{session.email}</strong>
            <p className="small">Cursor {cursor}</p>
          </div>
          <div className="row">
            <code className="status-pill">{message}</code>
            <button className="btn-outline" onClick={() => void doSyncNow()} disabled={busy}>Sync now</button>
            <button className="btn-ghost" onClick={lock}>Lock</button>
          </div>
        </header>

        <main className="route-content">
          <Routes>
            <Route
              path="/vaults"
              element={
                <section className="card">
                  <h2>Create your first vault</h2>
                  <p className="small">Use the sidebar form to create a vault, then select it to manage items.</p>
                </section>
              }
            />
            <Route
              path="/vaults/:vaultID"
              element={
                selectedVault ? (
                  <div className="workspace-grid">
                    <section className="card">
                      <h2>{selectedItem ? "Edit Item" : "Create Item"}</h2>
                      <form className="stack" onSubmit={(event) => void (selectedItem ? doUpdateItem(event) : doCreateItem(event))}>
                        <label>
                          Title
                          <input value={itemTitle} onChange={(event) => setItemTitle(event.target.value)} required />
                        </label>
                        <label>
                          Username
                          <input value={itemUsername} onChange={(event) => setItemUsername(event.target.value)} required />
                        </label>
                        <label>
                          Password
                          <input value={itemPassword} onChange={(event) => setItemPassword(event.target.value)} required />
                        </label>
                        <label>
                          URL
                          <input value={itemURL} onChange={(event) => setItemURL(event.target.value)} required />
                        </label>
                        <label>
                          Notes
                          <input value={itemNotes} onChange={(event) => setItemNotes(event.target.value)} />
                        </label>
                        <div className="row">
                          <button disabled={busy || !selectedVault} type="submit">
                            {selectedItem ? "Update item" : "Create item"}
                          </button>
                          {selectedItem ? (
                            <button className="btn-outline" type="button" onClick={clearEditor}>
                              Clear
                            </button>
                          ) : null}
                        </div>
                      </form>
                    </section>

                    <section className="card">
                      <h2>Items in {selectedVault.name}</h2>
                      <ul className="item-list">
                        {selectedItems.map((item) => (
                          <li key={item.id} className={item.deleted ? "item-row deleted" : "item-row"}>
                            <div>
                              <strong>{item.title || "Untitled"}</strong>
                              <p className="small mono">{item.id} (v{item.latestVersion})</p>
                            </div>
                            <div className="row">
                              <button className="btn-outline" type="button" onClick={() => void doLoadItem(item.id)}>Load</button>
                              <button className="btn-ghost" type="button" onClick={() => void doShowVersions(item)}>Versions</button>
                              <button
                                className={item.deleted ? "btn-outline" : "btn-destructive"}
                                type="button"
                                onClick={() => void doDeleteRestore(item)}
                              >
                                {item.deleted ? "Restore" : "Delete"}
                              </button>
                            </div>
                          </li>
                        ))}
                        {selectedItems.length === 0 ? <li>No items yet</li> : null}
                      </ul>
                    </section>

                    <section className="card full-span">
                      <h2>Version History</h2>
                      <ul className="feed">
                        {versionRows.map((row) => (
                          <li key={`${row.version}-${row.revision}`}>
                            <strong>{row.title}</strong>
                            <span>
                              v{row.version} / rev {row.revision} / {new Date(row.createdAt).toLocaleString()}
                            </span>
                          </li>
                        ))}
                        {versionRows.length === 0 ? <li>No version data loaded</li> : null}
                      </ul>
                    </section>
                  </div>
                ) : (
                  <section className="card">
                    <h2>Vault not found</h2>
                    <p className="small">Select an existing vault from the sidebar.</p>
                  </section>
                )
              }
            />
            <Route
              path="/activity"
              element={
                <section className="card">
                  <h2>Live Activity Feed</h2>
                  <p className="small">Recent sync events propagated to this client.</p>
                  <ul className="feed">
                    {events.map((event) => (
                      <li key={`${event.seq}-${event.type}`}>
                        <strong>{event.type}</strong>
                        <span>
                          #{event.seq} / {event.vault_id ?? "-"}
                        </span>
                      </li>
                    ))}
                    {events.length === 0 ? <li>No events yet</li> : null}
                  </ul>
                </section>
              }
            />
            <Route
              path="/settings"
              element={
                <section className="card settings-grid">
                  <div>
                    <h2>Session</h2>
                    <p className="small">User ID: {session.userID}</p>
                    <p className="small">Device ID: {session.deviceID}</p>
                  </div>
                  <div>
                    <h2>Data</h2>
                    <p className="small">Vaults: {vaults.length}</p>
                    <p className="small">Active vault items: {selectedItems.length}</p>
                    <button className="btn-outline" type="button" onClick={() => void doSyncNow()} disabled={busy}>
                      Force sync
                    </button>
                  </div>
                </section>
              }
            />
            <Route path="*" element={<Navigate to={selectedVaultID ? `/vaults/${selectedVaultID}` : "/vaults"} replace />} />
          </Routes>
        </main>
      </section>
    </div>
  );
}
