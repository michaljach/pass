package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type contextKey string

const claimsContextKey = contextKey("claims")

type deviceInput struct {
	Name     string `json:"name"`
	Platform string `json:"platform"`
}

type kdfInput struct {
	Alg  string `json:"alg"`
	M    int    `json:"m"`
	T    int    `json:"t"`
	P    int    `json:"p"`
	Salt string `json:"salt"`
}

type registerRequest struct {
	Email                    string          `json:"email"`
	AuthVerifier             string          `json:"auth_verifier"`
	KDF                      kdfInput        `json:"kdf"`
	AccountPublicKey         string          `json:"account_public_key"`
	EncryptedAccountMaterial json.RawMessage `json:"encrypted_account_material"`
	Device                   deviceInput     `json:"device"`
}

type preloginRequest struct {
	Email string `json:"email"`
}

type loginRequest struct {
	Email        string      `json:"email"`
	AuthVerifier string      `json:"auth_verifier"`
	Device       deviceInput `json:"device"`
}

type createVaultRequest struct {
	NameEnc         json.RawMessage `json:"name_enc"`
	DescriptionEnc  json.RawMessage `json:"description_enc"`
	WrappedVaultKey json.RawMessage `json:"wrapped_vault_key"`
}

type createItemRequest struct {
	ItemID         string          `json:"item_id"`
	BaseRevision   int64           `json:"base_revision"`
	WrappedItemKey json.RawMessage `json:"wrapped_item_key"`
	PayloadEnc     json.RawMessage `json:"payload_enc"`
}

type updateItemRequest struct {
	BaseRevision   int64           `json:"base_revision"`
	WrappedItemKey json.RawMessage `json:"wrapped_item_key"`
	PayloadEnc     json.RawMessage `json:"payload_enc"`
}

type itemRevisionRequest struct {
	BaseRevision int64 `json:"base_revision"`
}

type syncChange struct {
	Seq     int64           `json:"seq"`
	Type    string          `json:"type"`
	VaultID *string         `json:"vault_id,omitempty"`
	ItemID  *string         `json:"item_id,omitempty"`
	Payload json.RawMessage `json:"payload"`
	At      time.Time       `json:"at"`
}

func (a *app) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", a.cfg.AllowedOrigin)
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *app) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authz := r.Header.Get("Authorization")
		tokenValue := ""
		parts := strings.SplitN(authz, " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			tokenValue = strings.TrimSpace(parts[1])
		}
		if tokenValue == "" {
			if strings.HasSuffix(r.URL.Path, "/sync/stream") {
				tokenValue = strings.TrimSpace(r.URL.Query().Get("access_token"))
			}
		}
		if tokenValue == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing access token")
			return
		}

		token, err := jwt.ParseWithClaims(tokenValue, &authClaims{}, func(token *jwt.Token) (any, error) {
			if token.Method != jwt.SigningMethodHS256 {
				return nil, errors.New("unexpected jwt method")
			}
			return []byte(a.cfg.JWTSecret), nil
		})
		if err != nil || !token.Valid {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid token")
			return
		}

		claims, ok := token.Claims.(*authClaims)
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid claims")
			return
		}

		ctx := context.WithValue(r.Context(), claimsContextKey, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func getClaims(ctx context.Context) (*authClaims, error) {
	v := ctx.Value(claimsContextKey)
	claims, ok := v.(*authClaims)
	if !ok || claims == nil {
		return nil, errors.New("claims missing")
	}
	return claims, nil
}

func (a *app) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	if req.Email == "" || req.AuthVerifier == "" || req.KDF.Salt == "" || len(req.EncryptedAccountMaterial) == 0 || req.AccountPublicKey == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "missing required fields")
		return
	}

	authVerifier, err := decodeBase64URL(req.AuthVerifier)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid auth_verifier")
		return
	}
	kdfSalt, err := decodeBase64URL(req.KDF.Salt)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid kdf salt")
		return
	}
	pubKey, err := decodeBase64URL(req.AccountPublicKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid account_public_key")
		return
	}

	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot start transaction")
		return
	}
	defer tx.Rollback(ctx)

	userID := uuid.New()
	_, err = tx.Exec(ctx, `
		INSERT INTO users (
		  id, email, auth_verifier, kdf_alg, kdf_salt, kdf_m_cost, kdf_t_cost, kdf_p_cost, account_public_key, encrypted_account_material
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
	`, userID, strings.ToLower(strings.TrimSpace(req.Email)), authVerifier, req.KDF.Alg, kdfSalt, req.KDF.M, req.KDF.T, req.KDF.P, pubKey, []byte(req.EncryptedAccountMaterial))
	if err != nil {
		writeError(w, http.StatusConflict, "conflict", "email already registered")
		return
	}

	deviceID := uuid.New()
	deviceName := strings.TrimSpace(req.Device.Name)
	if deviceName == "" {
		deviceName = "Unnamed Device"
	}
	devicePlatform := strings.TrimSpace(req.Device.Platform)
	if devicePlatform == "" {
		devicePlatform = "web"
	}

	_, err = tx.Exec(ctx, `INSERT INTO devices (id, user_id, name, platform) VALUES ($1,$2,$3,$4)`, deviceID, userID, deviceName, devicePlatform)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot create device")
		return
	}

	accessToken, refreshToken, expiresIn, err := a.createSessionTx(ctx, tx, userID, deviceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot create session")
		return
	}

	if err := tx.Commit(ctx); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot commit transaction")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"user_id":       userID.String(),
		"device_id":     deviceID.String(),
		"access_token":  accessToken,
		"refresh_token": refreshToken,
		"expires_in":    expiresIn,
	})
}

func (a *app) handlePrelogin(w http.ResponseWriter, r *http.Request) {
	var req preloginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	row := a.db.QueryRow(r.Context(), `
		SELECT id, kdf_alg, kdf_salt, kdf_m_cost, kdf_t_cost, kdf_p_cost
		FROM users
		WHERE email = $1 AND deleted_at IS NULL
	`, strings.ToLower(strings.TrimSpace(req.Email)))

	var userID uuid.UUID
	var alg string
	var salt []byte
	var m, t, p int
	if err := row.Scan(&userID, &alg, &salt, &m, &t, &p); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusOK, map[string]any{"exists": false})
			return
		}
		writeError(w, http.StatusInternalServerError, "internal", "cannot load prelogin")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"exists":  true,
		"user_id": userID.String(),
		"kdf":     map[string]any{"alg": alg, "m": m, "t": t, "p": p, "salt": encodeBase64URL(salt)},
	})
}

func (a *app) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.Email == "" || req.AuthVerifier == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "missing email or auth_verifier")
		return
	}

	incomingVerifier, err := decodeBase64URL(req.AuthVerifier)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid auth_verifier")
		return
	}

	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot start transaction")
		return
	}
	defer tx.Rollback(ctx)

	var userID uuid.UUID
	var authVerifier []byte
	err = tx.QueryRow(ctx, `
		SELECT id, auth_verifier
		FROM users
		WHERE email = $1 AND deleted_at IS NULL
	`, strings.ToLower(strings.TrimSpace(req.Email))).Scan(&userID, &authVerifier)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid credentials")
		return
	}

	if len(authVerifier) != len(incomingVerifier) || subtle.ConstantTimeCompare(authVerifier, incomingVerifier) != 1 {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid credentials")
		return
	}

	deviceID := uuid.New()
	deviceName := strings.TrimSpace(req.Device.Name)
	if deviceName == "" {
		deviceName = "Unnamed Device"
	}
	devicePlatform := strings.TrimSpace(req.Device.Platform)
	if devicePlatform == "" {
		devicePlatform = "web"
	}

	_, err = tx.Exec(ctx, `INSERT INTO devices (id, user_id, name, platform) VALUES ($1,$2,$3,$4)`, deviceID, userID, deviceName, devicePlatform)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot create device")
		return
	}

	accessToken, refreshToken, expiresIn, err := a.createSessionTx(ctx, tx, userID, deviceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot create session")
		return
	}

	if err := tx.Commit(ctx); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot commit transaction")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":       userID.String(),
		"device_id":     deviceID.String(),
		"access_token":  accessToken,
		"refresh_token": refreshToken,
		"expires_in":    expiresIn,
	})
}

func (a *app) handleMe(w http.ResponseWriter, r *http.Request) {
	claims, err := getClaims(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid session")
		return
	}

	var email string
	var kdfAlg string
	var kdfSalt []byte
	var m, t, p int
	var accountPublicKey []byte
	var encryptedAccountMaterial []byte
	err = a.db.QueryRow(r.Context(), `
		SELECT email, kdf_alg, kdf_salt, kdf_m_cost, kdf_t_cost, kdf_p_cost, account_public_key, encrypted_account_material
		FROM users
		WHERE id = $1 AND deleted_at IS NULL
	`, claims.UserID).Scan(&email, &kdfAlg, &kdfSalt, &m, &t, &p, &accountPublicKey, &encryptedAccountMaterial)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":                    claims.UserID.String(),
		"email":                      email,
		"kdf":                        map[string]any{"alg": kdfAlg, "m": m, "t": t, "p": p, "salt": encodeBase64URL(kdfSalt)},
		"account_public_key":         encodeBase64URL(accountPublicKey),
		"encrypted_account_material": json.RawMessage(encryptedAccountMaterial),
		"device_id":                  claims.DeviceID.String(),
	})
}

func (a *app) handleListVaults(w http.ResponseWriter, r *http.Request) {
	claims, err := getClaims(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid session")
		return
	}

	rows, err := a.db.Query(r.Context(), `
		SELECT v.id, v.name_enc, v.description_enc, v.current_revision, vm.role, vmk.key_version, vmk.wrapped_vault_key
		FROM vaults v
		JOIN vault_members vm
		  ON vm.vault_id = v.id
		 AND vm.user_id = $1
		 AND vm.removed_at IS NULL
		JOIN LATERAL (
		  SELECT key_version, wrapped_vault_key
		  FROM vault_member_keys
		  WHERE vault_id = v.id AND user_id = $1
		  ORDER BY key_version DESC
		  LIMIT 1
		) vmk ON TRUE
		WHERE v.deleted_at IS NULL
		ORDER BY v.created_at DESC
	`, claims.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot list vaults")
		return
	}
	defer rows.Close()

	vaults := make([]map[string]any, 0)
	for rows.Next() {
		var vaultID uuid.UUID
		var nameEnc []byte
		var descriptionEnc []byte
		var revision int64
		var role string
		var keyVersion int
		var wrappedVaultKey []byte
		if err := rows.Scan(&vaultID, &nameEnc, &descriptionEnc, &revision, &role, &keyVersion, &wrappedVaultKey); err != nil {
			writeError(w, http.StatusInternalServerError, "internal", "cannot read vault row")
			return
		}

		entry := map[string]any{
			"vault_id":          vaultID.String(),
			"name_enc":          json.RawMessage(nameEnc),
			"revision":          revision,
			"role":              role,
			"key_version":       keyVersion,
			"wrapped_vault_key": json.RawMessage(wrappedVaultKey),
		}
		if len(descriptionEnc) > 0 {
			entry["description_enc"] = json.RawMessage(descriptionEnc)
		}
		vaults = append(vaults, entry)
	}
	if err := rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot finalize vault list")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"vaults": vaults})
}

func (a *app) handleCreateVault(w http.ResponseWriter, r *http.Request) {
	claims, err := getClaims(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid session")
		return
	}

	var req createVaultRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if len(req.NameEnc) == 0 || len(req.WrappedVaultKey) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "missing encrypted fields")
		return
	}

	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot start transaction")
		return
	}
	defer tx.Rollback(ctx)

	vaultID := uuid.New()
	currentRevision := int64(1)
	_, err = tx.Exec(ctx, `
		INSERT INTO vaults (id, owner_user_id, name_enc, description_enc, key_version, current_revision)
		VALUES ($1,$2,$3,$4,1,$5)
	`, vaultID, claims.UserID, []byte(req.NameEnc), nullableBytes(req.DescriptionEnc), currentRevision)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot create vault")
		return
	}

	_, err = tx.Exec(ctx, `INSERT INTO vault_members (vault_id, user_id, role) VALUES ($1,$2,'owner')`, vaultID, claims.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot create vault membership")
		return
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO vault_member_keys (vault_id, user_id, key_version, wrapped_vault_key)
		VALUES ($1,$2,1,$3)
	`, vaultID, claims.UserID, []byte(req.WrappedVaultKey))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot create wrapped key")
		return
	}

	payload, _ := json.Marshal(map[string]any{"revision": currentRevision, "vault_id": vaultID.String()})
	_, err = tx.Exec(ctx, `
		INSERT INTO sync_events (user_id, vault_id, event_type, event_payload)
		VALUES ($1,$2,'vault.created',$3)
	`, claims.UserID, vaultID, payload)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot append sync event")
		return
	}

	if err := tx.Commit(ctx); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot commit transaction")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"vault_id":    vaultID.String(),
		"revision":    currentRevision,
		"key_version": 1,
	})
}

func (a *app) handleListItems(w http.ResponseWriter, r *http.Request) {
	claims, err := getClaims(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid session")
		return
	}

	vaultID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "vaultID")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid vault id")
		return
	}

	var memberExists bool
	err = a.db.QueryRow(r.Context(), `
		SELECT EXISTS(
		  SELECT 1
		  FROM vault_members
		  WHERE vault_id = $1 AND user_id = $2 AND removed_at IS NULL
		)
	`, vaultID, claims.UserID).Scan(&memberExists)
	if err != nil || !memberExists {
		writeError(w, http.StatusForbidden, "forbidden", "not a vault member")
		return
	}

	limit := int32(200)
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid limit")
			return
		}
		if parsed > 500 {
			parsed = 500
		}
		limit = int32(parsed)
	}

	rows, err := a.db.Query(r.Context(), `
		SELECT id, latest_version, latest_revision, deleted, updated_at
		FROM items
		WHERE vault_id = $1
		ORDER BY updated_at DESC
		LIMIT $2
	`, vaultID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot list items")
		return
	}
	defer rows.Close()

	items := make([]map[string]any, 0, limit)
	for rows.Next() {
		var itemID uuid.UUID
		var latestVersion int
		var latestRevision int64
		var deleted bool
		var updatedAt time.Time
		if err := rows.Scan(&itemID, &latestVersion, &latestRevision, &deleted, &updatedAt); err != nil {
			writeError(w, http.StatusInternalServerError, "internal", "cannot read item row")
			return
		}
		items = append(items, map[string]any{
			"item_id":         itemID.String(),
			"latest_version":  latestVersion,
			"latest_revision": latestRevision,
			"deleted":         deleted,
			"updated_at":      updatedAt,
		})
	}
	if err := rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot finalize item list")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"items":       items,
		"next_cursor": "",
	})
}

func (a *app) handleGetItem(w http.ResponseWriter, r *http.Request) {
	claims, err := getClaims(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid session")
		return
	}

	vaultID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "vaultID")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid vault id")
		return
	}
	itemID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "itemID")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid item id")
		return
	}

	var memberExists bool
	err = a.db.QueryRow(r.Context(), `
		SELECT EXISTS(
		  SELECT 1
		  FROM vault_members
		  WHERE vault_id = $1 AND user_id = $2 AND removed_at IS NULL
		)
	`, vaultID, claims.UserID).Scan(&memberExists)
	if err != nil || !memberExists {
		writeError(w, http.StatusForbidden, "forbidden", "not a vault member")
		return
	}

	var latestVersion int
	var latestRevision int64
	var deleted bool
	var updatedAt time.Time
	var wrappedItemKey []byte
	var payloadEnc []byte
	err = a.db.QueryRow(r.Context(), `
		SELECT i.latest_version, i.latest_revision, i.deleted, i.updated_at, iv.wrapped_item_key, iv.payload_enc
		FROM items i
		JOIN item_versions iv
		  ON iv.item_id = i.id
		 AND iv.version = i.latest_version
		WHERE i.vault_id = $1 AND i.id = $2
	`, vaultID, itemID).Scan(&latestVersion, &latestRevision, &deleted, &updatedAt, &wrappedItemKey, &payloadEnc)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "item not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal", "cannot fetch item")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"item_id":          itemID.String(),
		"latest_version":   latestVersion,
		"latest_revision":  latestRevision,
		"deleted":          deleted,
		"updated_at":       updatedAt,
		"wrapped_item_key": json.RawMessage(wrappedItemKey),
		"payload_enc":      json.RawMessage(payloadEnc),
	})
}

func (a *app) handleCreateItem(w http.ResponseWriter, r *http.Request) {
	claims, err := getClaims(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid session")
		return
	}

	vaultID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "vaultID")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid vault id")
		return
	}

	var req createItemRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if len(req.WrappedItemKey) == 0 || len(req.PayloadEnc) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "missing encrypted fields")
		return
	}

	itemID := uuid.New()
	if strings.TrimSpace(req.ItemID) != "" {
		itemID, err = uuid.Parse(req.ItemID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid item id")
			return
		}
	}

	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot start transaction")
		return
	}
	defer tx.Rollback(ctx)

	var memberExists bool
	err = tx.QueryRow(ctx, `
		SELECT EXISTS(
		  SELECT 1 FROM vault_members
		  WHERE vault_id = $1 AND user_id = $2 AND removed_at IS NULL
		)
	`, vaultID, claims.UserID).Scan(&memberExists)
	if err != nil || !memberExists {
		writeError(w, http.StatusForbidden, "forbidden", "not a vault member")
		return
	}

	var currentRevision int64
	err = tx.QueryRow(ctx, `
		SELECT current_revision
		FROM vaults
		WHERE id = $1 AND deleted_at IS NULL
		FOR UPDATE
	`, vaultID).Scan(&currentRevision)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "vault not found")
		return
	}

	if req.BaseRevision != currentRevision {
		writeError(w, http.StatusConflict, "conflict", fmt.Sprintf("base_revision %d is stale, current is %d", req.BaseRevision, currentRevision))
		return
	}

	newRevision := currentRevision + 1
	_, err = tx.Exec(ctx, `
		INSERT INTO items (id, vault_id, latest_version, latest_revision, deleted, created_by)
		VALUES ($1,$2,1,$3,false,$4)
	`, itemID, vaultID, newRevision, claims.UserID)
	if err != nil {
		writeError(w, http.StatusConflict, "conflict", "item already exists")
		return
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO item_versions (item_id, vault_id, version, revision, wrapped_item_key, payload_enc, created_by)
		VALUES ($1,$2,1,$3,$4,$5,$6)
	`, itemID, vaultID, newRevision, []byte(req.WrappedItemKey), []byte(req.PayloadEnc), claims.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot create item version")
		return
	}

	_, err = tx.Exec(ctx, `UPDATE vaults SET current_revision = $2, updated_at = NOW() WHERE id = $1`, vaultID, newRevision)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot update vault revision")
		return
	}

	payload, _ := json.Marshal(map[string]any{
		"vault_id":     vaultID.String(),
		"item_id":      itemID.String(),
		"revision":     newRevision,
		"item_version": 1,
	})
	if err := a.appendSyncEventForVaultMembers(ctx, tx, vaultID, &itemID, "item.created", payload); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot append sync event")
		return
	}

	if err := tx.Commit(ctx); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot commit transaction")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"item_id":      itemID.String(),
		"revision":     newRevision,
		"item_version": 1,
	})
}

func (a *app) handleUpdateItem(w http.ResponseWriter, r *http.Request) {
	claims, err := getClaims(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid session")
		return
	}

	vaultID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "vaultID")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid vault id")
		return
	}
	itemID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "itemID")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid item id")
		return
	}

	var req updateItemRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if len(req.PayloadEnc) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "missing payload_enc")
		return
	}

	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot start transaction")
		return
	}
	defer tx.Rollback(ctx)

	var memberExists bool
	err = tx.QueryRow(ctx, `
		SELECT EXISTS(
		  SELECT 1 FROM vault_members
		  WHERE vault_id = $1 AND user_id = $2 AND removed_at IS NULL
		)
	`, vaultID, claims.UserID).Scan(&memberExists)
	if err != nil || !memberExists {
		writeError(w, http.StatusForbidden, "forbidden", "not a vault member")
		return
	}

	var currentRevision int64
	err = tx.QueryRow(ctx, `
		SELECT current_revision
		FROM vaults
		WHERE id = $1 AND deleted_at IS NULL
		FOR UPDATE
	`, vaultID).Scan(&currentRevision)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "vault not found")
		return
	}
	if req.BaseRevision != currentRevision {
		writeError(w, http.StatusConflict, "conflict", fmt.Sprintf("base_revision %d is stale, current is %d", req.BaseRevision, currentRevision))
		return
	}

	var latestVersion int
	var deleted bool
	var existingWrappedKey []byte
	err = tx.QueryRow(ctx, `
		SELECT i.latest_version, i.deleted, iv.wrapped_item_key
		FROM items i
		JOIN item_versions iv ON iv.item_id = i.id AND iv.version = i.latest_version
		WHERE i.vault_id = $1 AND i.id = $2
		FOR UPDATE
	`, vaultID, itemID).Scan(&latestVersion, &deleted, &existingWrappedKey)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "item not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal", "cannot load item")
		return
	}
	if deleted {
		writeError(w, http.StatusConflict, "conflict", "item is deleted")
		return
	}

	wrappedItemKey := existingWrappedKey
	if len(req.WrappedItemKey) > 0 {
		wrappedItemKey = []byte(req.WrappedItemKey)
	}

	newRevision := currentRevision + 1
	newVersion := latestVersion + 1
	_, err = tx.Exec(ctx, `
		INSERT INTO item_versions (item_id, vault_id, version, revision, wrapped_item_key, payload_enc, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
	`, itemID, vaultID, newVersion, newRevision, wrappedItemKey, []byte(req.PayloadEnc), claims.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot create item version")
		return
	}

	_, err = tx.Exec(ctx, `
		UPDATE items
		SET latest_version = $3, latest_revision = $4, updated_at = NOW(), deleted = FALSE, deleted_at = NULL
		WHERE id = $1 AND vault_id = $2
	`, itemID, vaultID, newVersion, newRevision)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot update item")
		return
	}

	_, err = tx.Exec(ctx, `UPDATE vaults SET current_revision = $2, updated_at = NOW() WHERE id = $1`, vaultID, newRevision)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot update vault revision")
		return
	}

	payload, _ := json.Marshal(map[string]any{
		"vault_id":     vaultID.String(),
		"item_id":      itemID.String(),
		"revision":     newRevision,
		"item_version": newVersion,
	})
	if err := a.appendSyncEventForVaultMembers(ctx, tx, vaultID, &itemID, "item.updated", payload); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot append sync event")
		return
	}

	if err := tx.Commit(ctx); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot commit transaction")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"item_id":      itemID.String(),
		"revision":     newRevision,
		"item_version": newVersion,
	})
}

func (a *app) handleDeleteItem(w http.ResponseWriter, r *http.Request) {
	claims, err := getClaims(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid session")
		return
	}

	vaultID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "vaultID")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid vault id")
		return
	}
	itemID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "itemID")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid item id")
		return
	}

	var req itemRevisionRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot start transaction")
		return
	}
	defer tx.Rollback(ctx)

	var memberExists bool
	err = tx.QueryRow(ctx, `
		SELECT EXISTS(
		  SELECT 1 FROM vault_members
		  WHERE vault_id = $1 AND user_id = $2 AND removed_at IS NULL
		)
	`, vaultID, claims.UserID).Scan(&memberExists)
	if err != nil || !memberExists {
		writeError(w, http.StatusForbidden, "forbidden", "not a vault member")
		return
	}

	var currentRevision int64
	err = tx.QueryRow(ctx, `
		SELECT current_revision
		FROM vaults
		WHERE id = $1 AND deleted_at IS NULL
		FOR UPDATE
	`, vaultID).Scan(&currentRevision)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "vault not found")
		return
	}
	if req.BaseRevision != currentRevision {
		writeError(w, http.StatusConflict, "conflict", fmt.Sprintf("base_revision %d is stale, current is %d", req.BaseRevision, currentRevision))
		return
	}

	var latestVersion int
	var deleted bool
	err = tx.QueryRow(ctx, `
		SELECT latest_version, deleted
		FROM items
		WHERE vault_id = $1 AND id = $2
		FOR UPDATE
	`, vaultID, itemID).Scan(&latestVersion, &deleted)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "item not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal", "cannot load item")
		return
	}
	if deleted {
		writeError(w, http.StatusConflict, "conflict", "item already deleted")
		return
	}

	newRevision := currentRevision + 1
	_, err = tx.Exec(ctx, `
		UPDATE items
		SET deleted = TRUE, deleted_at = NOW(), latest_revision = $3, updated_at = NOW()
		WHERE vault_id = $1 AND id = $2
	`, vaultID, itemID, newRevision)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot delete item")
		return
	}

	_, err = tx.Exec(ctx, `UPDATE vaults SET current_revision = $2, updated_at = NOW() WHERE id = $1`, vaultID, newRevision)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot update vault revision")
		return
	}

	payload, _ := json.Marshal(map[string]any{
		"vault_id":     vaultID.String(),
		"item_id":      itemID.String(),
		"revision":     newRevision,
		"item_version": latestVersion,
		"deleted":      true,
	})
	if err := a.appendSyncEventForVaultMembers(ctx, tx, vaultID, &itemID, "item.deleted", payload); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot append sync event")
		return
	}

	if err := tx.Commit(ctx); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot commit transaction")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"item_id":  itemID.String(),
		"revision": newRevision,
		"deleted":  true,
	})
}

func (a *app) handleItemVersions(w http.ResponseWriter, r *http.Request) {
	claims, err := getClaims(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid session")
		return
	}

	vaultID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "vaultID")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid vault id")
		return
	}
	itemID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "itemID")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid item id")
		return
	}

	var memberExists bool
	err = a.db.QueryRow(r.Context(), `
		SELECT EXISTS(
		  SELECT 1 FROM vault_members
		  WHERE vault_id = $1 AND user_id = $2 AND removed_at IS NULL
		)
	`, vaultID, claims.UserID).Scan(&memberExists)
	if err != nil || !memberExists {
		writeError(w, http.StatusForbidden, "forbidden", "not a vault member")
		return
	}

	rows, err := a.db.Query(r.Context(), `
		SELECT version, revision, wrapped_item_key, payload_enc, created_at
		FROM item_versions
		WHERE vault_id = $1 AND item_id = $2
		ORDER BY version DESC
		LIMIT 50
	`, vaultID, itemID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot list item versions")
		return
	}
	defer rows.Close()

	versions := make([]map[string]any, 0, 50)
	for rows.Next() {
		var version int
		var revision int64
		var wrappedItemKey []byte
		var payloadEnc []byte
		var createdAt time.Time
		if err := rows.Scan(&version, &revision, &wrappedItemKey, &payloadEnc, &createdAt); err != nil {
			writeError(w, http.StatusInternalServerError, "internal", "cannot read item version")
			return
		}
		versions = append(versions, map[string]any{
			"version":          version,
			"revision":         revision,
			"wrapped_item_key": json.RawMessage(wrappedItemKey),
			"payload_enc":      json.RawMessage(payloadEnc),
			"created_at":       createdAt,
		})
	}
	if err := rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot finalize item version list")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"versions": versions})
}

func (a *app) handleRestoreItem(w http.ResponseWriter, r *http.Request) {
	claims, err := getClaims(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid session")
		return
	}

	vaultID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "vaultID")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid vault id")
		return
	}
	itemID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "itemID")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid item id")
		return
	}

	var req itemRevisionRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot start transaction")
		return
	}
	defer tx.Rollback(ctx)

	var memberExists bool
	err = tx.QueryRow(ctx, `
		SELECT EXISTS(
		  SELECT 1 FROM vault_members
		  WHERE vault_id = $1 AND user_id = $2 AND removed_at IS NULL
		)
	`, vaultID, claims.UserID).Scan(&memberExists)
	if err != nil || !memberExists {
		writeError(w, http.StatusForbidden, "forbidden", "not a vault member")
		return
	}

	var currentRevision int64
	err = tx.QueryRow(ctx, `
		SELECT current_revision
		FROM vaults
		WHERE id = $1 AND deleted_at IS NULL
		FOR UPDATE
	`, vaultID).Scan(&currentRevision)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "vault not found")
		return
	}
	if req.BaseRevision != currentRevision {
		writeError(w, http.StatusConflict, "conflict", fmt.Sprintf("base_revision %d is stale, current is %d", req.BaseRevision, currentRevision))
		return
	}

	var latestVersion int
	var deleted bool
	err = tx.QueryRow(ctx, `
		SELECT latest_version, deleted
		FROM items
		WHERE vault_id = $1 AND id = $2
		FOR UPDATE
	`, vaultID, itemID).Scan(&latestVersion, &deleted)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "item not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal", "cannot load item")
		return
	}
	if !deleted {
		writeError(w, http.StatusConflict, "conflict", "item is not deleted")
		return
	}

	newRevision := currentRevision + 1
	_, err = tx.Exec(ctx, `
		UPDATE items
		SET deleted = FALSE, deleted_at = NULL, latest_revision = $3, updated_at = NOW()
		WHERE vault_id = $1 AND id = $2
	`, vaultID, itemID, newRevision)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot restore item")
		return
	}

	_, err = tx.Exec(ctx, `UPDATE vaults SET current_revision = $2, updated_at = NOW() WHERE id = $1`, vaultID, newRevision)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot update vault revision")
		return
	}

	payload, _ := json.Marshal(map[string]any{
		"vault_id":     vaultID.String(),
		"item_id":      itemID.String(),
		"revision":     newRevision,
		"item_version": latestVersion,
		"deleted":      false,
	})
	if err := a.appendSyncEventForVaultMembers(ctx, tx, vaultID, &itemID, "item.restored", payload); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot append sync event")
		return
	}

	if err := tx.Commit(ctx); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot commit transaction")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"item_id":  itemID.String(),
		"revision": newRevision,
		"deleted":  false,
	})
}

func (a *app) appendSyncEventForVaultMembers(ctx context.Context, tx pgx.Tx, vaultID uuid.UUID, itemID *uuid.UUID, eventType string, payload []byte) error {
	rows, err := tx.Query(ctx, `
		SELECT user_id
		FROM vault_members
		WHERE vault_id = $1 AND removed_at IS NULL
	`, vaultID)
	if err != nil {
		return err
	}

	memberIDs := make([]uuid.UUID, 0, 4)
	for rows.Next() {
		var userID uuid.UUID
		if err := rows.Scan(&userID); err != nil {
			rows.Close()
			return err
		}
		memberIDs = append(memberIDs, userID)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	for _, userID := range memberIDs {
		if itemID == nil {
			if _, err := tx.Exec(ctx, `
				INSERT INTO sync_events (user_id, vault_id, event_type, event_payload)
				VALUES ($1,$2,$3,$4)
			`, userID, vaultID, eventType, payload); err != nil {
				return err
			}
			continue
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO sync_events (user_id, vault_id, item_id, event_type, event_payload)
			VALUES ($1,$2,$3,$4,$5)
		`, userID, vaultID, *itemID, eventType, payload); err != nil {
			return err
		}
	}

	return nil
}

func (a *app) handleSync(w http.ResponseWriter, r *http.Request) {
	claims, err := getClaims(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid session")
		return
	}

	cursor := int64(0)
	if raw := strings.TrimSpace(r.URL.Query().Get("cursor")); raw != "" {
		cursor, err = strconv.ParseInt(raw, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid cursor")
			return
		}
	}

	limit := int32(200)
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid limit")
			return
		}
		if parsed > 500 {
			parsed = 500
		}
		limit = int32(parsed)
	}

	changes, nextCursor, err := a.fetchSyncEvents(r.Context(), claims.UserID, cursor, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "cannot fetch sync events")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"changes":     changes,
		"next_cursor": nextCursor,
	})
}

func (a *app) handleSyncStream(w http.ResponseWriter, r *http.Request) {
	claims, err := getClaims(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid session")
		return
	}

	cursor := int64(0)
	if raw := strings.TrimSpace(r.URL.Query().Get("cursor")); raw != "" {
		cursor, err = strconv.ParseInt(raw, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid cursor")
			return
		}
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "internal", "streaming unsupported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(": connected\n\n"))
	flusher.Flush()

	ticker := time.NewTicker(time.Duration(a.cfg.SyncPollSeconds) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			changes, nextCursor, err := a.fetchSyncEvents(r.Context(), claims.UserID, cursor, 200)
			if err != nil {
				_, _ = w.Write([]byte("event: error\ndata: {\"message\":\"sync failed\"}\n\n"))
				flusher.Flush()
				continue
			}
			if len(changes) == 0 {
				_, _ = w.Write([]byte(": keepalive\n\n"))
				flusher.Flush()
				continue
			}
			for _, change := range changes {
				payload, _ := json.Marshal(change)
				_, _ = w.Write([]byte("event: change\n"))
				_, _ = w.Write([]byte("data: "))
				_, _ = w.Write(payload)
				_, _ = w.Write([]byte("\n\n"))
			}
			flusher.Flush()
			cursor = nextCursor
		}
	}
}

func (a *app) fetchSyncEvents(ctx context.Context, userID uuid.UUID, cursor int64, limit int32) ([]syncChange, int64, error) {
	rows, err := a.db.Query(ctx, `
		SELECT seq, COALESCE(vault_id::text, ''), COALESCE(item_id::text, ''), event_type, event_payload, created_at
		FROM sync_events
		WHERE user_id = $1 AND seq > $2
		ORDER BY seq ASC
		LIMIT $3
	`, userID, cursor, limit)
	if err != nil {
		return nil, cursor, err
	}
	defer rows.Close()

	changes := make([]syncChange, 0, limit)
	nextCursor := cursor
	for rows.Next() {
		var c syncChange
		var vaultText string
		var itemText string
		if err := rows.Scan(&c.Seq, &vaultText, &itemText, &c.Type, &c.Payload, &c.At); err != nil {
			return nil, cursor, err
		}
		if vaultText != "" {
			v := vaultText
			c.VaultID = &v
		}
		if itemText != "" {
			i := itemText
			c.ItemID = &i
		}
		changes = append(changes, c)
		nextCursor = c.Seq
	}

	return changes, nextCursor, rows.Err()
}

func (a *app) createSessionTx(ctx context.Context, tx pgx.Tx, userID, deviceID uuid.UUID) (string, string, int, error) {
	now := time.Now().UTC()
	expiresAt := now.Add(a.cfg.AccessTTL)
	claims := authClaims{
		UserID:   userID,
		DeviceID: deviceID,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID.String(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}

	accessToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(a.cfg.JWTSecret))
	if err != nil {
		return "", "", 0, err
	}

	refreshToken, err := randomToken(32)
	if err != nil {
		return "", "", 0, err
	}
	tokenHash := sha256.Sum256([]byte(refreshToken))

	_, err = tx.Exec(ctx, `
		INSERT INTO sessions (user_id, device_id, refresh_token_hash, token_family_id, expires_at)
		VALUES ($1,$2,$3,$4,$5)
	`, userID, deviceID, tokenHash[:], uuid.New(), now.Add(a.cfg.RefreshTTL))
	if err != nil {
		return "", "", 0, err
	}

	return accessToken, refreshToken, int(a.cfg.AccessTTL / time.Second), nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
		},
	})
}

func decodeJSON(r *http.Request, out any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("invalid json: %w", err)
	}
	return nil
}

func decodeBase64URL(v string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(v)
}

func encodeBase64URL(v []byte) string {
	return base64.RawURLEncoding.EncodeToString(v)
}

func randomToken(size int) (string, error) {
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return encodeBase64URL(b), nil
}

func nullableBytes(v json.RawMessage) any {
	if len(v) == 0 {
		return nil
	}
	return []byte(v)
}
