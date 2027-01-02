package contract_test

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	ctlapi "github.com/FusionSync/fusion-control/internal/control/api"
	"github.com/FusionSync/fusion-control/internal/control/auth"
	"github.com/FusionSync/fusion-control/internal/control/ice"
	"github.com/FusionSync/fusion-control/internal/control/lease"
	"github.com/FusionSync/fusion-control/internal/control/mesh"
	"github.com/FusionSync/fusion-control/internal/control/policy"
	ctlsignal "github.com/FusionSync/fusion-control/internal/control/signal"
	"github.com/FusionSync/fusion-control/internal/control/store"
	"github.com/FusionSync/fusion-control/internal/modules/compute"
	"github.com/FusionSync/fusion-control/pkg/sdk/controlv1"
	"github.com/FusionSync/fusion-control/pkg/sdk/meshv1"
	"github.com/FusionSync/fusion-control/pkg/server"
	southboundv1 "github.com/FusionSync/fusion-control/pkg/southbound/v1"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("failed to locate repo root from %s: %v", wd, err)
	}
	return root
}

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(raw)
}

// -----------------------------------------------------------------------------
// 1. Dockerfile & Docker Compose compliance checks (PostgreSQL 16 + Redis 7)
// -----------------------------------------------------------------------------

func TestDockerfileAndCompose(t *testing.T) {
	ctrlDF := readRepoFile(t, "Dockerfile")
	for _, want := range []string{
		"golang:1.23",
		"CGO_ENABLED=0",
		"go.sum",
		"migrations",
		"./cmd/fusion-control",
		"distroless",
		"alpine:",
		`ENTRYPOINT ["/usr/local/bin/fusion-control"]`,
	} {
		if !strings.Contains(ctrlDF, want) {
			t.Errorf("Dockerfile missing %q", want)
		}
	}

	compose := readRepoFile(t, "deploy/docker/docker-compose.yml")
	for _, want := range []string{
		"postgres:",
		"postgres:16",
		"redis:",
		"redis:7",
		"fusion-control:",
		"FUSION_CONTROL_DB_DRIVER",
		"FUSION_CONTROL_DB_DSN",
		"FUSION_CONTROL_REDIS_URL",
		`user: "1000:1000"`,
		"read_only: true",
		"healthcheck:",
	} {
		if !strings.Contains(compose, want) {
			t.Errorf("deploy/docker/docker-compose.yml missing %q", want)
		}
	}
	for _, forbidden := range []string{"/var/run/docker.sock", ":/proc"} {
		if strings.Contains(compose, forbidden) {
			t.Errorf("deploy/docker/docker-compose.yml violates red line: contains %q", forbidden)
		}
	}
}

// -----------------------------------------------------------------------------
// 2. OpenAPI 3.1 exact live Gin route alignment & Go DTO field alignment
// -----------------------------------------------------------------------------

func TestOpenAPIControlV1LiveGinRouteAlignment(t *testing.T) {
	spec := readRepoFile(t, "api/openapi/control-v1.yaml")
	if !strings.HasPrefix(spec, "openapi: 3.1.0") {
		t.Fatalf("control-v1.yaml must declare openapi: 3.1.0")
	}

	ctx := context.Background()
	db, err := store.Open(ctx, store.DBConfig{Driver: store.DriverSQLite, DSN: ":memory:", QuietLog: true})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	authSvc, _ := auth.NewService(auth.Config{DB: db.GORM})
	iceSvc, _ := ice.NewService(db.GORM, nil, 0, nil)
	signer, _ := policy.NewTicketSigner(nil, nil, nil)
	polEngine := policy.NewEngine(db.GORM, policy.NewRegistry(), signer, nil)
	hub, _ := ctlsignal.NewHub("/v1/signal/ws", nil, nil)
	meshSvc := mesh.NewService(db.GORM, lease.NewMemoryPresence(nil), polEngine, hub, nil)

	srv := ctlapi.NewServer(ctlapi.Deps{
		Auth:           authSvc,
		Mesh:           meshSvc,
		ICE:            iceSvc,
		Policy:         polEngine,
		Signal:         hub,
		CompatPrefixes: []string{"/client"},
	})

	// Convert Gin `:param` / `*param` syntax to OpenAPI `{param}` syntax.
	paramRe := regexp.MustCompile(`[:*]([A-Za-z0-9_]+)`)

	// 1. Core-only server (compute OFF) must NOT expose /v1/instances or /v1/hosts.
	corePaths := make(map[string]bool)
	for _, ri := range srv.Engine().Routes() {
		oaPath := paramRe.ReplaceAllString(ri.Path, `{$1}`)
		corePaths[oaPath] = true
		if strings.HasPrefix(oaPath, "/v1/instances") || strings.HasPrefix(oaPath, "/v1/hosts") {
			t.Errorf("core server with compute disabled must not register %q", oaPath)
		}
	}

	// 2. Full server (compute ON) must match control-v1.yaml 100% bijectively!
	fullCfg := server.DefaultConfig()
	fullCfg.Modules.Compute.Enabled = true
	fullSrv, err := server.New(ctx, fullCfg)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer fullSrv.Close()
	if _, err := compute.Register(ctx, fullSrv, compute.OptionsFromConfig(fullCfg)); err != nil {
		t.Fatalf("compute.Register: %v", err)
	}

	ginPaths := make(map[string]bool)
	for _, ri := range fullSrv.Engine().Routes() {
		oaPath := paramRe.ReplaceAllString(ri.Path, `{$1}`)
		ginPaths[oaPath] = true
	}

	openAPIPaths := extractYAMLTopLevelMapKeys(spec, "paths:")

	for route := range ginPaths {
		if !openAPIPaths[route] {
			t.Errorf("control-v1.yaml missing live Gin route %q", route)
		}
	}
	for route := range openAPIPaths {
		if !ginPaths[route] {
			t.Errorf("control-v1.yaml contains stale/unregistered route %q not present in Gin router", route)
		}
	}

	verifyInternalRefs(t, "control-v1.yaml", spec)

	dtoTypes := map[string]reflect.Type{
		"Error":                    reflect.TypeOf(controlv1.Error{}),
		"UserView":                 reflect.TypeOf(controlv1.UserView{}),
		"AuthTokenResponse":        reflect.TypeOf(controlv1.AuthTokenResponse{}),
		"DeviceAuthStartResponse":  reflect.TypeOf(controlv1.DeviceAuthStartResponse{}),
		"PreAuthKeyView":           reflect.TypeOf(controlv1.PreAuthKeyView{}),
		"NodeView":                 reflect.TypeOf(controlv1.NodeView{}),
		"RelayView":                reflect.TypeOf(controlv1.RelayView{}),
		"RelayProbeResponse":       reflect.TypeOf(controlv1.RelayProbeResponse{}),
		"ConnectionSummaryView":    reflect.TypeOf(controlv1.ConnectionSummaryView{}),
		"PolicyPublicKeyResponse":  reflect.TypeOf(controlv1.PolicyPublicKeyResponse{}),
		"DERPVerifyRequest":        reflect.TypeOf(controlv1.DERPVerifyRequest{}),
		"DERPVerifyResponse":       reflect.TypeOf(controlv1.DERPVerifyResponse{}),
		"ConnectionRecordView":     reflect.TypeOf(controlv1.ConnectionRecordView{}),
		"PolicyRuleView":           reflect.TypeOf(controlv1.PolicyRuleView{}),
		"PolicyConditions":         reflect.TypeOf(controlv1.PolicyConditions{}),
		"PolicyTicketActionRule":   reflect.TypeOf(controlv1.PolicyTicketActionRule{}),
		"PolicyTicketClaims":       reflect.TypeOf(controlv1.PolicyTicketClaims{}),
		"ConsoleModuleNav":         reflect.TypeOf(controlv1.ConsoleModuleNav{}),
		"WebhookEvent":             reflect.TypeOf(controlv1.WebhookEvent{}),
		"WebhookSubscriptionView":  reflect.TypeOf(controlv1.WebhookSubscriptionView{}),
		"WebhookDeliveryView":      reflect.TypeOf(controlv1.WebhookDeliveryView{}),
		"InstanceLimits":           reflect.TypeOf(controlv1.InstanceLimits{}),
		"InstanceMount":            reflect.TypeOf(controlv1.InstanceMount{}),
		"InstanceSpec":             reflect.TypeOf(controlv1.InstanceSpec{}),
		"InstanceView":             reflect.TypeOf(controlv1.InstanceView{}),
		"HostCapacity":             reflect.TypeOf(controlv1.HostCapacity{}),
		"HostView":                 reflect.TypeOf(controlv1.HostView{}),
		"MeshChallengeRequest":     reflect.TypeOf(meshv1.ChallengeRequest{}),
		"MeshChallengeResponse":    reflect.TypeOf(meshv1.ChallengeResponse{}),
		"MeshRegisterRequest":      reflect.TypeOf(meshv1.RegisterRequest{}),
		"MeshControlPlane":         reflect.TypeOf(meshv1.ControlPlane{}),
		"MeshICEServer":            reflect.TypeOf(meshv1.ICEServer{}),
		"MeshRelayService":         reflect.TypeOf(meshv1.RelayService{}),
		"MeshRegisterResponse":     reflect.TypeOf(meshv1.RegisterResponse{}),
		"MeshEndpointsRequest":     reflect.TypeOf(meshv1.EndpointsRequest{}),
		"MeshReadyRequest":         reflect.TypeOf(meshv1.ReadyRequest{}),
		"MeshTokenResponse":        reflect.TypeOf(meshv1.TokenResponse{}),
		"MeshICEServersResponse":   reflect.TypeOf(meshv1.ICEServersResponse{}),
		"MeshGrantedPolicySummary": reflect.TypeOf(meshv1.GrantedPolicySummary{}),
		"MeshDevice":               reflect.TypeOf(meshv1.Device{}),
		"MeshDevicesResponse":      reflect.TypeOf(meshv1.DevicesResponse{}),
		"MeshSignalRequest":        reflect.TypeOf(meshv1.SignalRequest{}),
		"MeshSignalResponse":       reflect.TypeOf(meshv1.SignalResponse{}),
		"MeshCloseRequest":         reflect.TypeOf(meshv1.CloseRequest{}),
		"MeshAuditReport":          reflect.TypeOf(meshv1.AuditReport{}),
	}
	verifyGoDTOFieldsInOpenAPI(t, "control-v1.yaml", spec, dtoTypes)
}

func TestOpenAPISouthboundV1Alignment(t *testing.T) {
	spec := readRepoFile(t, "api/openapi/southbound-v1.yaml")
	if !strings.HasPrefix(spec, "openapi: 3.1.0") {
		t.Fatalf("southbound-v1.yaml must declare openapi: 3.1.0")
	}
	paths := extractYAMLTopLevelMapKeys(spec, "paths:")
	expectedRoutes := []string{
		southboundv1.RouteHealthz,
		southboundv1.RouteReadyz,
		southboundv1.RouteSlots,
		southboundv1.RouteSlot,
		southboundv1.RouteSlotDrain,
		southboundv1.RouteSlotCtrl,
		southboundv1.RouteCapacity,
		southboundv1.RouteMetrics,
		"/v1/slots/{id}/proxy",
		"/v1/slots/{id}/proxy/{path}",
	}
	for _, route := range expectedRoutes {
		if !paths[route] {
			t.Errorf("southbound-v1.yaml missing route %q", route)
		}
	}
	verifyInternalRefs(t, "southbound-v1.yaml", spec)
	verifyGoDTOFieldsInOpenAPI(t, "southbound-v1.yaml", spec, map[string]reflect.Type{
		"Mount":           reflect.TypeOf(southboundv1.Mount{}),
		"Limits":          reflect.TypeOf(southboundv1.Limits{}),
		"Lease":           reflect.TypeOf(southboundv1.Lease{}),
		"IdlePolicy":      reflect.TypeOf(southboundv1.IdlePolicy{}),
		"AuthInjection":   reflect.TypeOf(southboundv1.AuthInjection{}),
		"EnsureRequest":   reflect.TypeOf(southboundv1.EnsureRequest{}),
		"EnsureResponse":  reflect.TypeOf(southboundv1.EnsureResponse{}),
		"Usage":           reflect.TypeOf(southboundv1.Usage{}),
		"RuntimeSnapshot": reflect.TypeOf(southboundv1.RuntimeSnapshot{}),
		"SlotStatus":      reflect.TypeOf(southboundv1.SlotStatus{}),
		"DrainRequest":    reflect.TypeOf(southboundv1.DrainRequest{}),
		"Capacity":        reflect.TypeOf(southboundv1.Capacity{}),
		"Error":           reflect.TypeOf(southboundv1.Error{}),
	})
}

func extractYAMLTopLevelMapKeys(doc, sectionHeader string) map[string]bool {
	out := make(map[string]bool)
	lines := strings.Split(doc, "\n")
	inSection := false
	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(raw, " ") {
			inSection = (trimmed == sectionHeader)
			continue
		}
		if !inSection {
			continue
		}
		if strings.HasPrefix(raw, "  ") && !strings.HasPrefix(raw, "   ") {
			if idx := strings.IndexByte(trimmed, ':'); idx > 0 {
				key := strings.Trim(trimmed[:idx], `"'`)
				out[key] = true
			}
		}
	}
	return out
}

func verifyInternalRefs(t *testing.T, name, doc string) {
	t.Helper()
	defined := make(map[string]bool)
	lines := strings.Split(doc, "\n")
	inComponents := false
	currentGroup := ""
	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(raw, " ") {
			inComponents = (trimmed == "components:")
			currentGroup = ""
			continue
		}
		if !inComponents {
			continue
		}
		if strings.HasPrefix(raw, "  ") && !strings.HasPrefix(raw, "   ") {
			currentGroup = strings.TrimSuffix(trimmed, ":")
			continue
		}
		if currentGroup != "" && strings.HasPrefix(raw, "    ") && !strings.HasPrefix(raw, "     ") {
			if idx := strings.IndexByte(trimmed, ':'); idx > 0 {
				item := strings.Trim(trimmed[:idx], `"'`)
				defined["#/components/"+currentGroup+"/"+item] = true
			}
		}
	}

	refRe := regexp.MustCompile(`\$ref:\s*"(#/components/[^"]+)"`)
	for _, m := range refRe.FindAllStringSubmatch(doc, -1) {
		target := m[1]
		parts := strings.Split(target, "/")
		if len(parts) < 4 {
			t.Errorf("%s: malformed $ref %q", name, target)
			continue
		}
		base := strings.Join(parts[:4], "/")
		if !defined[base] {
			t.Errorf("%s: dangling $ref %q (component %q not defined)", name, target, base)
		}
	}
}

func verifyGoDTOFieldsInOpenAPI(t *testing.T, name, doc string, dtoTypes map[string]reflect.Type) {
	t.Helper()
	schemas := make(map[string]string)
	lines := strings.Split(doc, "\n")
	inComponents := false
	inSchemas := false
	curName := ""
	var curBuf strings.Builder
	flush := func() {
		if curName != "" {
			schemas[curName] = curBuf.String()
			curBuf.Reset()
		}
	}
	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed != "" && !strings.HasPrefix(raw, " ") {
			flush()
			inComponents = (trimmed == "components:")
			inSchemas = false
			curName = ""
			continue
		}
		if inComponents && strings.HasPrefix(raw, "  ") && !strings.HasPrefix(raw, "   ") {
			flush()
			inSchemas = (trimmed == "schemas:")
			curName = ""
			continue
		}
		if !inSchemas {
			continue
		}
		if strings.HasPrefix(raw, "    ") && !strings.HasPrefix(raw, "     ") && !strings.HasPrefix(trimmed, "#") {
			flush()
			if idx := strings.IndexByte(trimmed, ':'); idx > 0 {
				curName = strings.Trim(trimmed[:idx], `"'`)
			}
			continue
		}
		if curName != "" {
			curBuf.WriteString(raw)
			curBuf.WriteByte('\n')
		}
	}
	flush()

	for schemaName, rt := range dtoTypes {
		block, ok := schemas[schemaName]
		if !ok {
			t.Errorf("%s: missing schema %q", name, schemaName)
			continue
		}
		for i := 0; i < rt.NumField(); i++ {
			f := rt.Field(i)
			if !f.IsExported() {
				continue
			}
			tag := f.Tag.Get("json")
			if tag == "-" {
				continue
			}
			fieldName := f.Name
			if tag != "" {
				if cut, _, _ := strings.Cut(tag, ","); cut != "" {
					fieldName = cut
				}
			}
			needle := "        " + fieldName + ":"
			if !strings.Contains(block, needle) {
				t.Errorf("%s: schema %q missing field %q (from Go type %s)", name, schemaName, fieldName, rt.Name())
			}
		}
	}
}

// -----------------------------------------------------------------------------
// 3. Full-repository open-source & layer-purity sanitization gate
// -----------------------------------------------------------------------------

func TestRepositorySanitizationClean(t *testing.T) {
	root := repoRoot(t)
	secretKeyRe := regexp.MustCompile(`(?i)(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----)`)
	emailRe := regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	privateTermRe := regexp.MustCompile(`(?i)\b(baocode|deepseek-internal|internal\.corp|corp\.local|feishu|larksuite|bytedance|alibaba|tencent|huawei)\b`)
	higherLayerRe := regexp.MustCompile(`(?i)\b(sandbox|dsh)\b`)
	forbiddenOldNameRe := regexp.MustCompile(`(?i)` + "har" + "ness")
	cjkRe := regexp.MustCompile(`[\p{Han}\x{3000}-\x{303F}\x{FF00}-\x{FFEF}]`)

	allowedEmails := map[string]bool{
		"fusyn.top@gmail.com": true,
	}

	// Official Chinese i18n locale catalogs and explicit i18n localization unit tests
	// are the ONLY files permitted to contain CJK characters.
	allowedCJKFiles := map[string]bool{
		filepath.Join("internal", "control", "i18n", "locales", "zh-CN.json"):    true,
		filepath.Join("internal", "modules", "compute", "locales", "zh-CN.json"): true,
		filepath.Join("web", "console", "src", "locales", "zh-CN.json"):          true,
		filepath.Join("examples", "embedded-module", "locales", "zh-CN.json"):    true,
		filepath.Join("internal", "control", "i18n", "i18n_test.go"):             true,
		filepath.Join("internal", "control", "api", "i18n_test.go"):              true,
	}

	isCodeOrSpec := func(rel string) bool {
		// Higher-layer tokens ("sandbox", "dsh") are strictly forbidden in all code,
		// SQL migrations, OpenAPI, SDKs, console sources, i18n catalogs, and Docker/CI files.
		// Narrative docs (README, ARCHITECTURE, AGENTS, docs/adr, docs/history) may mention
		// sibling repos in the matrix Relationships / History sections.
		if strings.HasPrefix(rel, "docs"+string(os.PathSeparator)) {
			return false
		}
		base := filepath.Base(rel)
		if base == "README.md" || base == "ARCHITECTURE.md" || base == "AGENTS.md" {
			return false
		}
		if strings.HasPrefix(rel, filepath.Join("internal", "control", "console", "dist")+string(os.PathSeparator)) {
			return false
		}
		return true
	}

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", ".venv", "__pycache__", ".pytest_cache":
				return filepath.SkipDir
			}
			if strings.HasSuffix(d.Name(), ".egg-info") {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if rel == filepath.Join("test", "contract", "control_contract_test.go") ||
			rel == "go.sum" ||
			strings.HasSuffix(rel, "package-lock.json") ||
			strings.HasPrefix(rel, filepath.Join("sdks", "node", "dist")+string(os.PathSeparator)) ||
			strings.HasPrefix(rel, filepath.Join("sdks", "gatekeeper", "dist")+string(os.PathSeparator)) ||
			strings.HasPrefix(rel, filepath.Join("sdks", "tunnel", "dist")+string(os.PathSeparator)) {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(raw)
		if m := secretKeyRe.FindString(text); m != "" {
			t.Errorf("sanitization failure (secret pattern) in %s: %q", rel, m)
		}
		scanText := text
		if rel == "go.mod" {
			// Gin pulls in upstream open-source github.com/bytedance/sonic as an indirect dependency.
			scanText = strings.ReplaceAll(scanText, "github.com/bytedance/sonic", "")
		}
		if m := privateTermRe.FindString(scanText); m != "" {
			t.Errorf("sanitization failure (private term) in %s: %q", rel, m)
		}
		if m := forbiddenOldNameRe.FindString(scanText); m != "" {
			t.Errorf("sanitization failure (forbidden old name) in %s: %q", rel, m)
		}
		if isCodeOrSpec(rel) {
			if m := higherLayerRe.FindString(scanText); m != "" {
				t.Errorf("layer-purity failure (forbidden higher-layer token) in %s: %q", rel, m)
			}
		}
		if !allowedCJKFiles[rel] {
			if m := cjkRe.FindString(text); m != "" {
				t.Errorf("sanitization failure (non-English CJK character) in %s: %q", rel, m)
			}
		}
		for _, em := range emailRe.FindAllString(text, -1) {
			if allowedEmails[em] || strings.HasSuffix(em, "@example.com") || strings.HasSuffix(em, "@example.org") {
				continue
			}
			t.Errorf("sanitization failure (unexpected email) in %s: %q", rel, em)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}
}
