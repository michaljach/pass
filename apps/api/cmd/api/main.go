package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type config struct {
	Port            int
	DatabaseURL     string
	JWTSecret       string
	AccessTTL       time.Duration
	RefreshTTL      time.Duration
	AllowedOrigin   string
	SyncPollSeconds int
}

type app struct {
	db  *pgxpool.Pool
	cfg config
}

type authClaims struct {
	UserID   uuid.UUID `json:"uid"`
	DeviceID uuid.UUID `json:"did"`
	jwt.RegisteredClaims
}

func main() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	ctx := context.Background()
	db, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("db connect error: %v", err)
	}
	defer db.Close()

	if err := db.Ping(ctx); err != nil {
		log.Fatalf("db ping error: %v", err)
	}

	a := &app{db: db, cfg: cfg}
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(15 * time.Second))
	r.Use(a.cors)

	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	r.Route("/v1", func(r chi.Router) {
		r.Post("/auth/register", a.handleRegister)
		r.Post("/auth/prelogin", a.handlePrelogin)
		r.Post("/auth/login", a.handleLogin)

		r.Group(func(r chi.Router) {
			r.Use(a.auth)
			r.Get("/me", a.handleMe)
			r.Get("/vaults", a.handleListVaults)
			r.Post("/vaults", a.handleCreateVault)
			r.Get("/vaults/{vaultID}/items", a.handleListItems)
			r.Get("/vaults/{vaultID}/items/{itemID}", a.handleGetItem)
			r.Post("/vaults/{vaultID}/items", a.handleCreateItem)
			r.Put("/vaults/{vaultID}/items/{itemID}", a.handleUpdateItem)
			r.Delete("/vaults/{vaultID}/items/{itemID}", a.handleDeleteItem)
			r.Get("/vaults/{vaultID}/items/{itemID}/versions", a.handleItemVersions)
			r.Post("/vaults/{vaultID}/items/{itemID}/restore", a.handleRestoreItem)
			r.Get("/sync", a.handleSync)
			r.Get("/sync/stream", a.handleSyncStream)
		})
	})

	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.Port),
		Handler:           r,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("api listening on :%d", cfg.Port)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	log.Println("api stopped")
}

func loadConfig() (config, error) {
	getInt := func(key string, fallback int) (int, error) {
		if v := os.Getenv(key); v != "" {
			i, err := strconv.Atoi(v)
			if err != nil {
				return 0, fmt.Errorf("invalid %s: %w", key, err)
			}
			return i, nil
		}
		return fallback, nil
	}

	port, err := getInt("PORT", 8080)
	if err != nil {
		return config{}, err
	}
	accessSeconds, err := getInt("ACCESS_TOKEN_TTL_SECONDS", 900)
	if err != nil {
		return config{}, err
	}
	refreshHours, err := getInt("REFRESH_TOKEN_TTL_HOURS", 720)
	if err != nil {
		return config{}, err
	}
	syncPoll, err := getInt("SYNC_POLL_SECONDS", 2)
	if err != nil {
		return config{}, err
	}

	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		return config{}, errors.New("DATABASE_URL is required")
	}
	jwtSecret := os.Getenv("JWT_SECRET")
	if jwtSecret == "" {
		return config{}, errors.New("JWT_SECRET is required")
	}

	allowedOrigin := os.Getenv("ALLOWED_ORIGIN")
	if allowedOrigin == "" {
		allowedOrigin = "*"
	}

	return config{
		Port:            port,
		DatabaseURL:     databaseURL,
		JWTSecret:       jwtSecret,
		AccessTTL:       time.Duration(accessSeconds) * time.Second,
		RefreshTTL:      time.Duration(refreshHours) * time.Hour,
		AllowedOrigin:   allowedOrigin,
		SyncPollSeconds: syncPoll,
	}, nil
}
