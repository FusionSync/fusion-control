package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"testing"
	"time"

	"gorm.io/datatypes"
)

func openTestDB(t *testing.T) *DB {
	t.Helper()
	ctx := context.Background()
	if pgDSN := os.Getenv("TEST_POSTGRES_DSN"); pgDSN != "" {
		db, err := Open(ctx, DBConfig{Driver: DriverPostgres, DSN: pgDSN, QuietLog: true})
		if err != nil {
			t.Fatalf("open test postgres: %v", err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	db, err := Open(ctx, DBConfig{Driver: DriverSQLite, DSN: ":memory:", QuietLog: true})
	if err != nil {
		t.Fatalf("open test sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestGooseMigrationsAnd5TableConstraints(t *testing.T) {
	db := openTestDB(t)
	g := db.GORM

	// 1. users: local user with password succeeds; external user with password MUST fail CHECK constraint!
	uname := "admin_" + NewUUIDv7().String()[:8]
	pw := "$2a$10$dummyhashvalue"
	localUser := User{
		AuthProvider: AuthProviderLocal,
		AuthSubject:  uname,
		Username:     &uname,
		PasswordHash: &pw,
		PlatformRole: PlatformRoleAdmin,
		DisplayName:  "Admin",
		Status:       UserStatusActive,
	}
	if err := g.Create(&localUser).Error; err != nil {
		t.Fatalf("create local user: %v", err)
	}

	badExtUser := User{
		AuthProvider: "oidc",
		AuthSubject:  "sub-" + NewUUIDv7().String(),
		PasswordHash: &pw, // forbidden by CHECK (auth_provider = 'local' OR password_hash IS NULL)
		PlatformRole: PlatformRoleMember,
		Status:       UserStatusActive,
	}
	if err := g.Create(&badExtUser).Error; err == nil {
		t.Fatal("expected CHECK constraint failure when external user sets password_hash")
	}

	goodExtUser := User{
		AuthProvider: "oidc",
		AuthSubject:  "sub-" + NewUUIDv7().String(),
		PlatformRole: PlatformRoleMember,
		DisplayName:  "OIDC User",
		Status:       UserStatusActive,
	}
	if err := g.Create(&goodExtUser).Error; err != nil {
		t.Fatalf("create external user: %v", err)
	}

	// 2. nodes: 32-byte Ed25519 key succeeds; wrong key length fails; archive keeps row.
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	node := Node{
		DeviceNetID:  "dn_" + NewUUIDv7().String()[:16],
		PublicKey:    pub,
		OwnerID:      localUser.ID,
		DisplayName:  "Test Node",
		Capabilities: datatypes.JSON([]byte(`["mesh-v1"]`)),
		Status:       NodeStatusActive,
	}
	if err := g.Create(&node).Error; err != nil {
		t.Fatalf("create node: %v", err)
	}
	badNode := Node{
		DeviceNetID: "dn_bad_" + NewUUIDv7().String()[:8],
		PublicKey:   []byte("too-short"),
		OwnerID:     localUser.ID,
		Status:      NodeStatusActive,
	}
	if err := g.Create(&badNode).Error; err == nil {
		t.Fatal("expected CHECK constraint failure for non-32-byte public_key")
	}
	if err := g.Model(&node).Update("status", NodeStatusArchived).Error; err != nil {
		t.Fatalf("archive node: %v", err)
	}

	// 3. relay_endpoints: DERP primary kind + TURN encrypted auth_config roundtrip + invalid kind fails
	derpRelay := RelayEndpoint{
		Name:     "Primary DERP",
		Kind:     RelayKindDERP,
		Endpoint: "http://10.0.0.5/derp-" + NewUUIDv7().String()[:8],
		Region:   "dc-1",
		Weight:   200,
		Enabled:  true,
	}
	if err := g.Create(&derpRelay).Error; err != nil {
		t.Fatalf("create derp relay: %v", err)
	}

	cipher, err := NewAuthConfigCipher([]byte("test-key"))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := cipher.Encrypt([]byte(`{"secret":"turn-secret"}`))
	if err != nil {
		t.Fatal(err)
	}
	relay := RelayEndpoint{
		Name:       "Secondary TURN",
		Kind:       RelayKindTURN,
		Endpoint:   "turn:turn-" + NewUUIDv7().String()[:8] + ".example.com:3478",
		Region:     "us-east",
		AuthConfig: enc,
		Weight:     100,
		Enabled:    true,
	}
	if err := g.Create(&relay).Error; err != nil {
		t.Fatalf("create turn relay: %v", err)
	}
	dec, err := cipher.Decrypt(relay.AuthConfig)
	if err != nil || string(dec) != `{"secret":"turn-secret"}` {
		t.Fatalf("decrypt auth_config failed: %q err=%v", string(dec), err)
	}

	badRelay := RelayEndpoint{
		Name:     "Invalid Kind",
		Kind:     "invalid_kind",
		Endpoint: "http://10.0.0.5/bad-" + NewUUIDv7().String()[:8],
	}
	if err := g.Create(&badRelay).Error; err == nil {
		t.Fatal("expected CHECK constraint failure for unsupported relay kind")
	}

	// 4. connection_records: partitioned insert & query (supports derp, p2p, lan, turn, relay)
	rtt := 12
	connRec := ConnectionRecord{
		StartedAt:     time.Now().UTC(),
		ConnectionID:  "conn-" + NewUUIDv7().String(),
		SrcNodeID:     node.ID,
		SrcOwnerID:    localUser.ID,
		DstNodeID:     node.ID,
		DstOwnerID:    localUser.ID,
		Capability:    "mesh-v1",
		PathKind:      PathKindDERP,
		RelayEndpoint: derpRelay.Endpoint,
		RTTMs:         &rtt,
		Status:        ConnStatusActive,
	}
	if err := g.Create(&connRec).Error; err != nil {
		t.Fatalf("create connection record: %v", err)
	}

	// 5. policy_rules: open domain/action strings + 7-col unique index.
	rule := PolicyRule{
		Source:       PolicySourceAdmin,
		Domain:       "custom_app",
		SubjectType:  PolicySubjectUser,
		SubjectID:    goodExtUser.ID.String(),
		ResourceType: PolicyResourceNode,
		ResourceID:   node.ID.String(),
		Action:       "route:shell/*",
		Effect:       PolicyEffectDeny,
		Conditions:   datatypes.JSON([]byte(`{"readonly":true}`)),
	}
	if err := g.Create(&rule).Error; err != nil {
		t.Fatalf("create policy rule: %v", err)
	}
	// Same 7-column key from different source ('owner') MUST succeed (cross-source isolated)!
	ownerRule := rule
	ownerRule.BaseModel = BaseModel{}
	ownerRule.Source = PolicySourceOwner
	ownerRule.Effect = PolicyEffectAllow
	if err := g.Create(&ownerRule).Error; err != nil {
		t.Fatalf("expected cross-source policy rule to succeed: %v", err)
	}
}
