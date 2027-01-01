// Package main demonstrates embedding harness-control via pkg/server and registering
// an in-process capability module with its own policy domain + DomainHandler, goose
// migrations, Gin routes, i18n catalog, and console navigation extension.
package main

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/FusionSync/harness-control/pkg/server"
)

//go:embed migrations/postgres/*.sql
var pgMigrations embed.FS

//go:embed migrations/sqlite/*.sql
var sqliteMigrations embed.FS

//go:embed locales/*.json
var localeFiles embed.FS

// NoteItem is persisted in the module-owned `notes_items` table.
type NoteItem struct {
	ID        uuid.UUID `gorm:"type:uuid;primaryKey" json:"id"`
	OwnerID   uuid.UUID `gorm:"type:uuid;not null" json:"ownerId"`
	Title     string    `gorm:"type:varchar(128);not null" json:"title"`
	Body      string    `gorm:"type:text;not null;default:''" json:"body"`
	CreatedAt time.Time `gorm:"not null" json:"createdAt"`
}

func (NoteItem) TableName() string { return "notes_items" }

type notesHandler struct {
	server.BaseDomainHandler
}

func (notesHandler) ValidateRule(_ context.Context, rule *server.PolicyRule) error {
	switch strings.TrimSpace(rule.Action) {
	case "*", "read", "write":
		return nil
	default:
		return fmt.Errorf("unsupported notes action %q (allowed: *, read, write)", rule.Action)
	}
}

func (notesHandler) EnrichTicket(_ context.Context, req server.TicketRequest, _ server.EvalDecision, claims map[string]any) error {
	claims["pep"] = "embedded-notes-v1"
	claims["notes_actions"] = append([]string(nil), req.Allow...)
	return nil
}

// NewNotesModule constructs the example in-process module.
func NewNotesModule() (server.Module, error) {
	pgSub, err := fs.Sub(pgMigrations, "migrations/postgres")
	if err != nil {
		return server.Module{}, err
	}
	sqliteSub, err := fs.Sub(sqliteMigrations, "migrations/sqlite")
	if err != nil {
		return server.Module{}, err
	}

	consolePage := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><body><h1>Notes Module Extension</h1></body></html>`))
	})

	return server.Module{
		Name: "notes",
		Migrations: &server.MigrationSpec{
			Postgres:  pgSub,
			SQLite:    sqliteSub,
			TableName: "goose_db_version_notes",
		},
		Policy: &server.PolicyModule{
			Capabilities: server.DomainCapabilities{
				Domain:      "notes",
				Description: "Shared team notes (embedded module example)",
				Capabilities: []server.CapabilityDefinition{
					{Action: "read", Label: "Read Notes", Description: "Read shared notes on a node"},
					{Action: "write", Label: "Write Notes", Description: "Create or edit shared notes on a node"},
				},
			},
			Handler: notesHandler{},
		},
		I18n: &server.I18nCatalog{
			FS: localeFiles,
			Files: map[string]string{
				"en":    "locales/en.json",
				"zh-CN": "locales/zh-CN.json",
			},
		},
		ConsoleNav: []server.ConsoleNavEntry{
			{
				ID:        "notes-home",
				Module:    "notes",
				Group:     "Extensions",
				Label:     "Team Notes",
				Path:      "/console/ext/notes/",
				Icon:      "file-text",
				AdminOnly: false,
				Order:     10,
			},
		},
		ConsoleHandler: consolePage,
		MountRoutes: func(rc server.RouteContext) error {
			rc.Authed.GET("/notes", func(c *gin.Context) {
				p, ok := rc.Principal(c)
				if !ok {
					rc.WriteError(c, http.StatusUnauthorized, "unauthenticated", "missing principal")
					return
				}
				var items []NoteItem
				tx := rc.DB.WithContext(c.Request.Context()).Model(&NoteItem{})
				if !p.IsAdmin() {
					tx = tx.Where("owner_id = ?", p.UserID)
				}
				if err := tx.Order("created_at DESC").Find(&items).Error; err != nil {
					rc.WriteError(c, http.StatusInternalServerError, "internal", err.Error())
					return
				}
				c.JSON(http.StatusOK, gin.H{"notes": items})
			})

			rc.Authed.POST("/notes", func(c *gin.Context) {
				p, ok := rc.Principal(c)
				if !ok {
					rc.WriteError(c, http.StatusUnauthorized, "unauthenticated", "missing principal")
					return
				}
				var req struct {
					Title string `json:"title"`
					Body  string `json:"body"`
				}
				if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Title) == "" {
					rc.WriteError(c, http.StatusBadRequest, "bad_request", "title is required")
					return
				}
				dec, err := rc.EvaluatePolicy(c.Request.Context(), server.EvalRequest{
					SubjectID:    p.UserID,
					Domain:       "notes",
					ResourceType: "node",
					ResourceID:   "*",
					OwnerID:      p.UserID,
					Action:       "write",
				})
				if err != nil {
					rc.WriteError(c, http.StatusInternalServerError, "internal", err.Error())
					return
				}
				if !dec.Allowed {
					rc.WriteError(c, http.StatusForbidden, "forbidden", "notes write denied: "+dec.Reason)
					return
				}
				item := NoteItem{
					ID:        uuid.New(),
					OwnerID:   p.UserID,
					Title:     strings.TrimSpace(req.Title),
					Body:      req.Body,
					CreatedAt: time.Now().UTC(),
				}
				if err := rc.DB.WithContext(c.Request.Context()).Create(&item).Error; err != nil {
					rc.WriteError(c, http.StatusInternalServerError, "internal", err.Error())
					return
				}
				c.JSON(http.StatusCreated, item)
			})
			return nil
		},
	}, nil
}

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := server.LoadConfig()
	if err != nil {
		logger.Error("load config failed", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	srv, err := server.New(ctx, cfg, server.WithLogger(logger))
	if err != nil {
		logger.Error("init server failed", "err", err)
		os.Exit(1)
	}
	defer srv.Close()

	mod, err := NewNotesModule()
	if err != nil {
		logger.Error("build notes module failed", "err", err)
		os.Exit(1)
	}
	if err := srv.RegisterModule(ctx, mod); err != nil {
		logger.Error("register notes module failed", "err", err)
		os.Exit(1)
	}
	if err := srv.Run(ctx); err != nil {
		logger.Error("server exited with error", "err", err)
		os.Exit(1)
	}
}
