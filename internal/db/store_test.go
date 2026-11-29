package db

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ecs-cdt-panel/internal/aliyun"
	"ecs-cdt-panel/internal/crypto"
)

func TestStoreAccountsInstancesAndCDT(t *testing.T) {
	dir := t.TempDir()
	cipher := crypto.NewCipher("test-master-secret-123456")
	store, err := Open(dir, cipher)
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	defer store.Close()

	// Create saved account
	acc, err := store.CreateAccount(AccountInput{
		Name:            "主账号",
		AccessKeyID:     "LTAI5tMainAccountKey123",
		AccessKeySecret: "SecretMain123456",
		DomesticQuotaGB: 20,
		OverseasQuotaGB: 180,
		Enabled:         true,
	})
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	if acc.AccessKeyMasked == acc.AccessKeyID {
		t.Fatalf("expected masked key, got %q", acc.AccessKeyMasked)
	}

	// Instance 1 linked to saved account
	inst1, err := store.CreateInstance(InstanceInput{
		Name:               "香港节点",
		AccountID:          &acc.ID,
		RegionID:           "cn-hongkong",
		InstanceID:         "i-hk001",
		TrafficThresholdGB: 190,
		AutomationMode:     "full",
		ScheduleStart:      "08:00",
		ScheduleStop:       "00:00",
		Enabled:            true,
	})
	if err != nil {
		t.Fatalf("CreateInstance (account): %v", err)
	}
	if inst1.StoppedMode != "StopCharging" {
		t.Fatalf("expected default StoppedMode StopCharging, got %q", inst1.StoppedMode)
	}
	creds1, err := store.ResolveInstanceCredentials(inst1)
	if err != nil || creds1.AccessKeySecret != "SecretMain123456" {
		t.Fatalf("ResolveInstanceCredentials(inst1) = (%+v, %v)", creds1, err)
	}

	// Second saved account & instance
	acc2, err := store.CreateAccount(AccountInput{
		Name:            "新加坡账号",
		AccessKeyID:     "LTAI5tOtherAccountKey99",
		AccessKeySecret: "SecretOther9999",
		Enabled:         true,
	})
	if err != nil {
		t.Fatalf("CreateAccount 2: %v", err)
	}
	inst2, err := store.CreateInstance(InstanceInput{
		Name:               "新加坡节点",
		AccountID:          &acc2.ID,
		RegionID:           "ap-southeast-1",
		InstanceID:         "i-sg002",
		TrafficThresholdGB: 150,
		AutomationMode:     "fuse_only",
		StoppedMode:        "KeepCharging",
		Enabled:            true,
	})
	if err != nil {
		t.Fatalf("CreateInstance (account 2): %v", err)
	}
	if inst2.KeyFingerprint == inst1.KeyFingerprint {
		t.Fatalf("expected separate account key fingerprint, got %+v", inst2)
	}
	creds2, err := store.ResolveInstanceCredentials(inst2)
	if err != nil || creds2.AccessKeyID != "LTAI5tOtherAccountKey99" || creds2.AccessKeySecret != "SecretOther9999" {
		t.Fatalf("ResolveInstanceCredentials(inst2) = (%+v, %v)", creds2, err)
	}

	// Creating instance without account_id should be rejected
	if _, err := store.CreateInstance(InstanceInput{
		RegionID:   "cn-hongkong",
		InstanceID: "i-noacc",
	}); err == nil {
		t.Fatal("expected CreateInstance without account_id to fail")
	}

	// Account delete should fail while inst1 references it
	if err := store.DeleteAccount(acc.ID); err == nil {
		t.Fatal("expected DeleteAccount to reject while referenced by inst1")
	}

	// CDT latest + snapshots
	now := time.Now()
	if err := store.UpsertCDTLatest(CDTLatest{
		KeyFingerprint:  inst2.KeyFingerprint,
		AccessKeyMasked: inst2.AccessKeyMasked,
		Label:           "独立凭证 · 新加坡",
		OverseasGB:      12.34,
		Details:         []aliyun.RegionTraffic{{BusinessRegionID: "ap-southeast-1", TrafficGB: 12.34}},
		UpdatedAt:       now.Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("UpsertCDTLatest: %v", err)
	}
	if err := store.InsertTrafficSnapshotIfNeeded(inst2.KeyFingerprint, 0, 12.34, now, 5*time.Minute); err != nil {
		t.Fatalf("InsertTrafficSnapshotIfNeeded: %v", err)
	}
	pts, err := store.QueryTrafficSnapshots(inst2.KeyFingerprint, now.Add(-time.Hour), 50)
	if err != nil || len(pts) != 1 {
		t.Fatalf("QueryTrafficSnapshots = (%d, %v)", len(pts), err)
	}

	// Notification settings secret preservation
	if err := store.SaveNotificationSettings(NotificationSettings{
		BarkEnabled:  true,
		BarkEndpoint: "https://api.day.app/SecretToken123456",
		BarkGroup:    "CDT",
		NotifyOnFuse: true,
	}); err != nil {
		t.Fatalf("SaveNotificationSettings: %v", err)
	}
	maskedCfg, err := store.GetNotificationSettings(false)
	if err != nil || !maskedCfg.HasBark || maskedCfg.BarkEndpoint != "" {
		t.Fatalf("expected masked notification config, got %+v, err=%v", maskedCfg, err)
	}
	// Save again without re-entering endpoint preserves secret
	if err := store.SaveNotificationSettings(NotificationSettings{
		BarkEnabled:  true,
		HasBark:      true,
		BarkGroup:    "CDT-Updated",
		NotifyOnFuse: true,
	}); err != nil {
		t.Fatalf("SaveNotificationSettings preserve: %v", err)
	}
	fullCfg, err := store.GetNotificationSettings(true)
	if err != nil || fullCfg.BarkEndpoint != "https://api.day.app/SecretToken123456" || fullCfg.BarkGroup != "CDT-Updated" {
		t.Fatalf("expected preserved bark endpoint, got %+v, err=%v", fullCfg, err)
	}

	// Audit log clearing (scoped by instance, level, and global)
	for _, entry := range []AuditLog{
		{InstanceIDRef: inst1.ID, AliyunInstanceID: inst1.InstanceID, RegionID: inst1.RegionID, Level: "info", Event: "test", Message: "inst1 info"},
		{InstanceIDRef: inst1.ID, AliyunInstanceID: inst1.InstanceID, RegionID: inst1.RegionID, Level: "error", Event: "test", Message: "inst1 error"},
		{InstanceIDRef: inst2.ID, AliyunInstanceID: inst2.InstanceID, RegionID: inst2.RegionID, Level: "error", Event: "test", Message: "inst2 error"},
		{InstanceIDRef: 0, Level: "info", Event: "config", Message: "global info"},
	} {
		if err := store.AddAuditLog(entry); err != nil {
			t.Fatalf("AddAuditLog: %v", err)
		}
	}
	deletedInst1Err, err := store.ClearAuditLogs(inst1.ID, "error")
	if err != nil || deletedInst1Err != 1 {
		t.Fatalf("ClearAuditLogs(inst1, error) = (%d, %v), want (1, nil)", deletedInst1Err, err)
	}
	inst1Logs, err := store.ListAuditLogs(inst1.ID, "all", 50)
	if err != nil || len(inst1Logs) != 1 || inst1Logs[0].Level != "info" {
		t.Fatalf("expected only inst1 info log remaining, got %+v, err=%v", inst1Logs, err)
	}
	deletedInst1All, err := store.ClearAuditLogs(inst1.ID, "all")
	if err != nil || deletedInst1All != 1 {
		t.Fatalf("ClearAuditLogs(inst1, all) = (%d, %v), want (1, nil)", deletedInst1All, err)
	}
	remainingAll, err := store.ListAuditLogs(0, "all", 50)
	if err != nil || len(remainingAll) != 2 {
		t.Fatalf("expected 2 remaining audit logs, got %d, err=%v", len(remainingAll), err)
	}
	deletedAll, err := store.ClearAuditLogs(0, "all")
	if err != nil || deletedAll != 2 {
		t.Fatalf("ClearAuditLogs(0, all) = (%d, %v), want (2, nil)", deletedAll, err)
	}
	afterGlobalClear, err := store.ListAuditLogs(0, "all", 50)
	if err != nil || len(afterGlobalClear) != 0 {
		t.Fatalf("expected 0 audit logs after global clear, got %d, err=%v", len(afterGlobalClear), err)
	}
}

func makeTestServiceAccountJSON(t *testing.T, projectID, clientEmail, privateKeyID string, pkcs1 bool) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	var block *pem.Block
	if pkcs1 {
		block = &pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(priv),
		}
	} else {
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
		}
		block = &pem.Block{
			Type:  "PRIVATE KEY",
			Bytes: der,
		}
	}
	payload := map[string]string{
		"type":           "service_account",
		"project_id":     projectID,
		"private_key_id": privateKeyID,
		"private_key":    string(pem.EncodeToMemory(block)),
		"client_email":   clientEmail,
		"token_uri":      "https://oauth2.googleapis.com/token",
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return string(raw)
}

func TestLegacySchemaMigration(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "panel.db")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open legacy db: %v", err)
	}

	legacySQL := `
	CREATE TABLE accounts (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		access_key_id TEXT NOT NULL,
		access_key_secret_enc TEXT NOT NULL,
		key_fingerprint TEXT NOT NULL,
		domestic_quota_gb REAL NOT NULL DEFAULT 20,
		overseas_quota_gb REAL NOT NULL DEFAULT 180,
		enabled INTEGER NOT NULL DEFAULT 1,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);
	CREATE TABLE instances (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL DEFAULT '',
		account_id INTEGER REFERENCES accounts(id) ON DELETE SET NULL,
		access_key_id TEXT NOT NULL DEFAULT '',
		access_key_secret_enc TEXT NOT NULL DEFAULT '',
		key_fingerprint TEXT NOT NULL DEFAULT '',
		region_id TEXT NOT NULL,
		instance_id TEXT NOT NULL,
		traffic_threshold_gb REAL NOT NULL DEFAULT 190,
		warn_percent INTEGER NOT NULL DEFAULT 0,
		automation_mode TEXT NOT NULL DEFAULT 'full',
		enable_schedule_control INTEGER NOT NULL DEFAULT 0,
		schedule_start TEXT NOT NULL DEFAULT '08:00',
		schedule_stop TEXT NOT NULL DEFAULT '00:00',
		force_stop INTEGER NOT NULL DEFAULT 0,
		stopped_mode TEXT NOT NULL DEFAULT 'StopCharging',
		enabled INTEGER NOT NULL DEFAULT 1,
		last_status TEXT NOT NULL DEFAULT 'Unknown',
		last_public_ip TEXT NOT NULL DEFAULT '',
		last_private_ip TEXT NOT NULL DEFAULT '',
		last_spec TEXT NOT NULL DEFAULT '',
		last_os TEXT NOT NULL DEFAULT '',
		last_charge_type TEXT NOT NULL DEFAULT '',
		last_traffic_gb REAL NOT NULL DEFAULT 0,
		last_flow_type TEXT NOT NULL DEFAULT '',
		last_checked_at TEXT NOT NULL DEFAULT '',
		last_error TEXT NOT NULL DEFAULT '',
		warned_month TEXT NOT NULL DEFAULT '',
		fused_month TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL,
		UNIQUE(region_id, instance_id, key_fingerprint)
	);
	CREATE TABLE cdt_latest (
		key_fingerprint TEXT PRIMARY KEY,
		access_key_masked TEXT NOT NULL,
		label TEXT NOT NULL DEFAULT '',
		domestic_bytes INTEGER NOT NULL DEFAULT 0,
		overseas_bytes INTEGER NOT NULL DEFAULT 0,
		domestic_gb REAL NOT NULL DEFAULT 0,
		overseas_gb REAL NOT NULL DEFAULT 0,
		domestic_quota_gb REAL NOT NULL DEFAULT 20,
		overseas_quota_gb REAL NOT NULL DEFAULT 180,
		details_json TEXT NOT NULL DEFAULT '[]',
		last_error TEXT NOT NULL DEFAULT '',
		updated_at TEXT NOT NULL
	);`
	if _, err := rawDB.Exec(legacySQL); err != nil {
		rawDB.Close()
		t.Fatalf("exec legacy schema: %v", err)
	}

	cipher := crypto.NewCipher("test-master-secret-123456")
	encSec, _ := cipher.Encrypt("LegacySecret123")
	fp := crypto.KeyFingerprint("LTAI5tLegacyKey123")
	now := time.Now().Format(time.RFC3339)

	if _, err := rawDB.Exec(`
		INSERT INTO accounts (name, access_key_id, access_key_secret_enc, key_fingerprint, domestic_quota_gb, overseas_quota_gb, enabled, created_at, updated_at)
		VALUES ('LegacyAliyun', 'LTAI5tLegacyKey123', ?, ?, 20, 180, 1, ?, ?)
	`, encSec, fp, now, now); err != nil {
		rawDB.Close()
		t.Fatalf("insert legacy account: %v", err)
	}
	if _, err := rawDB.Exec(`
		INSERT INTO instances (name, account_id, key_fingerprint, region_id, instance_id, created_at, updated_at)
		VALUES ('LegacyECS', 1, ?, 'cn-hongkong', 'i-legacy01', ?, ?)
	`, fp, now, now); err != nil {
		rawDB.Close()
		t.Fatalf("insert legacy instance: %v", err)
	}
	if _, err := rawDB.Exec(`
		INSERT INTO cdt_latest (key_fingerprint, access_key_masked, label, overseas_gb, updated_at)
		VALUES (?, 'LTAI****y123', 'LegacyAliyun', 10.5, ?)
	`, fp, now); err != nil {
		rawDB.Close()
		t.Fatalf("insert legacy cdt_latest: %v", err)
	}
	rawDB.Close()

	// Opening with Store runs idempotent column migrations
	store, err := Open(dir, cipher)
	if err != nil {
		t.Fatalf("Open migrated store: %v", err)
	}
	defer store.Close()

	// Re-running migrate must stay idempotent
	if err := store.migrate(); err != nil {
		t.Fatalf("second migrate() failed: %v", err)
	}

	accs, err := store.ListAccounts()
	if err != nil || len(accs) != 1 {
		t.Fatalf("ListAccounts = (%d, %v)", len(accs), err)
	}
	if accs[0].Provider != ProviderAliyun || accs[0].GCPQuotaGB != 200 || !accs[0].HasCredentials {
		t.Fatalf("unexpected migrated account: %+v", accs[0])
	}

	insts, err := store.ListInstances()
	if err != nil || len(insts) != 1 {
		t.Fatalf("ListInstances = (%d, %v)", len(insts), err)
	}
	if insts[0].Provider != ProviderAliyun || insts[0].TrafficScope != "region" {
		t.Fatalf("unexpected migrated instance: %+v", insts[0])
	}

	cards, err := store.ListCDTLatest()
	if err != nil || len(cards) != 1 {
		t.Fatalf("ListCDTLatest = (%d, %v)", len(cards), err)
	}
	if cards[0].Provider != ProviderAliyun {
		t.Fatalf("expected migrated cdt_latest provider=aliyun, got %q", cards[0].Provider)
	}
}

func TestGCPAccountLifecycleAndCredentials(t *testing.T) {
	dir := t.TempDir()
	cipher := crypto.NewCipher("test-master-secret-123456")
	store, err := Open(dir, cipher)
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	defer store.Close()

	// Reject invalid Service Account JSON
	if _, err := store.CreateAccount(AccountInput{
		Provider:           ProviderGCP,
		Name:               "BadGCP",
		ServiceAccountJSON: `{"type":"authorized_user","project_id":"p1","client_email":"a@b.com","private_key":"not-pem"}`,
		Enabled:            true,
	}); err == nil {
		t.Fatal("expected invalid GCP SA type/key to fail")
	}
	if _, err := store.CreateAccount(AccountInput{
		Provider:           ProviderGCP,
		Name:               "BadKey",
		ServiceAccountJSON: `{"type":"service_account","project_id":"p1","client_email":"a@b.com","private_key":"not-a-pem"}`,
		Enabled:            true,
	}); err == nil {
		t.Fatal("expected invalid PEM key to fail")
	}

	sa1 := makeTestServiceAccountJSON(t, "my-gcp-proj-1", "bot@my-gcp-proj-1.iam.gserviceaccount.com", "key-id-1", false)
	acc, err := store.CreateAccount(AccountInput{
		Provider:           ProviderGCP,
		Name:               "GCP 主项目",
		ServiceAccountJSON: sa1,
		Enabled:            true,
	})
	if err != nil {
		t.Fatalf("CreateAccount(GCP): %v", err)
	}
	if acc.Provider != ProviderGCP || acc.ProjectID != "my-gcp-proj-1" || acc.ClientEmail != "bot@my-gcp-proj-1.iam.gserviceaccount.com" {
		t.Fatalf("unexpected GCP account fields: %+v", acc)
	}
	if acc.AccessKeyMasked != "my-gcp-proj-1" || !acc.HasSecret || !acc.HasCredentials || acc.GCPQuotaGB != 200 {
		t.Fatalf("unexpected GCP masked/quota/secret flags: %+v", acc)
	}
	wantFP := crypto.KeyFingerprint("gcp:my-gcp-proj-1:bot@my-gcp-proj-1.iam.gserviceaccount.com")
	if acc.KeyFingerprint != wantFP {
		t.Fatalf("KeyFingerprint = %q, want %q", acc.KeyFingerprint, wantFP)
	}

	// Decrypt GCP credentials
	creds, gotAcc, err := store.GetAccountGCPCredentials(acc.ID)
	if err != nil {
		t.Fatalf("GetAccountGCPCredentials: %v", err)
	}
	if gotAcc.ID != acc.ID || creds.ProjectID != "my-gcp-proj-1" || creds.PrivateKeyID != "key-id-1" || creds.RawJSON != sa1 {
		t.Fatalf("unexpected decrypted GCP credentials: %+v", creds)
	}

	// GetAccountCredentials (Aliyun) must fail cleanly on GCP account
	if _, _, err := store.GetAccountCredentials(acc.ID); err == nil {
		t.Fatal("expected GetAccountCredentials to reject GCP account")
	}

	// Create a linked GCP instance to verify fingerprint refresh on SA rotation
	inst, err := store.CreateInstance(InstanceInput{
		Name:       "tokyo-vm",
		AccountID:  &acc.ID,
		Zone:       "asia-northeast1-b",
		InstanceID: "tokyo-vm",
		Enabled:    true,
	})
	if err != nil {
		t.Fatalf("CreateInstance(GCP): %v", err)
	}

	// Update account without ServiceAccountJSON preserves existing secret & project/email
	updated, err := store.UpdateAccount(acc.ID, AccountInput{
		Provider:   ProviderGCP,
		Name:       "GCP 主项目-Renamed",
		GCPQuotaGB: 350,
		Enabled:    true,
	})
	if err != nil {
		t.Fatalf("UpdateAccount(GCP preserve): %v", err)
	}
	if updated.Name != "GCP 主项目-Renamed" || updated.GCPQuotaGB != 350 || !updated.HasCredentials || updated.ProjectID != "my-gcp-proj-1" {
		t.Fatalf("unexpected updated GCP account: %+v", updated)
	}
	credsPreserved, _, err := store.GetAccountGCPCredentials(acc.ID)
	if err != nil || credsPreserved.RawJSON != sa1 {
		t.Fatalf("expected preserved GCP JSON after blank update, err=%v", err)
	}

	// Update account with new PKCS1 SA JSON updates fingerprint and linked instance fingerprint
	sa2 := makeTestServiceAccountJSON(t, "my-gcp-proj-2", "bot2@my-gcp-proj-2.iam.gserviceaccount.com", "key-id-2", true)
	rotated, err := store.UpdateAccount(acc.ID, AccountInput{
		Provider:           ProviderGCP,
		Name:               "GCP 新项目",
		ServiceAccountJSON: sa2,
		GCPQuotaGB:         250,
		Enabled:            true,
	})
	if err != nil {
		t.Fatalf("UpdateAccount(GCP rotate): %v", err)
	}
	if rotated.ProjectID != "my-gcp-proj-2" || rotated.KeyFingerprint == wantFP {
		t.Fatalf("expected updated project & fingerprint, got %+v", rotated)
	}
	refreshedInst, err := store.GetInstance(inst.ID)
	if err != nil {
		t.Fatalf("GetInstance after account rotate: %v", err)
	}
	if refreshedInst.KeyFingerprint != rotated.KeyFingerprint {
		t.Fatalf("instance fingerprint = %q, want %q", refreshedInst.KeyFingerprint, rotated.KeyFingerprint)
	}

	// Terminal-wrapped SA JSON with raw \n inside string literals must be sanitized before storage
	wrappedSA := "\uFEFF" + strings.Replace(sa1, "bot@", "bot\n@", 1)
	if idx := strings.Index(wrappedSA, "PRIVATE KEY-----\\n"); idx > 0 {
		pos := idx + len("PRIVATE KEY-----\\n") + 12
		if pos < len(wrappedSA) {
			wrappedSA = wrappedSA[:pos] + "\r\n" + wrappedSA[pos:]
		}
	}
	accWrapped, err := store.CreateAccount(AccountInput{
		Provider:           ProviderGCP,
		Name:               "GCP Wrapped",
		ServiceAccountJSON: wrappedSA,
		Enabled:            true,
	})
	if err != nil {
		t.Fatalf("CreateAccount(GCP wrapped): %v", err)
	}
	credsWrapped, _, err := store.GetAccountGCPCredentials(accWrapped.ID)
	if err != nil {
		t.Fatalf("GetAccountGCPCredentials(wrapped): %v", err)
	}
	if credsWrapped.ClientEmail != "bot@my-gcp-proj-1.iam.gserviceaccount.com" || credsWrapped.RawJSON != sa1 {
		t.Fatalf("expected sanitized RawJSON stored cleanly, got email=%q", credsWrapped.ClientEmail)
	}
}

func TestGCPInstancesAndCDTLatest(t *testing.T) {
	dir := t.TempDir()
	cipher := crypto.NewCipher("test-master-secret-123456")
	store, err := Open(dir, cipher)
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	defer store.Close()

	sa := makeTestServiceAccountJSON(t, "gcp-net-proj", "sa@gcp-net-proj.iam.gserviceaccount.com", "k1", false)
	acc, err := store.CreateAccount(AccountInput{
		Provider:           ProviderGCP,
		Name:               "GCP Net",
		ServiceAccountJSON: sa,
		Enabled:            true,
	})
	if err != nil {
		t.Fatalf("CreateAccount(GCP): %v", err)
	}

	// Create instance with explicit zone and defaults
	inst1, err := store.CreateInstance(InstanceInput{
		Name:               "tw-edge",
		AccountID:          &acc.ID,
		Zone:               "asia-east1-b",
		InstanceID:         "tw-edge-vm",
		NetworkTier:        "STANDARD",
		CloudNumericID:     "1234567890123",
		TrafficThresholdGB: 190,
		Enabled:            true,
	})
	if err != nil {
		t.Fatalf("CreateInstance(GCP): %v", err)
	}
	if inst1.Provider != ProviderGCP || inst1.Zone != "asia-east1-b" || inst1.RegionID != "asia-east1" {
		t.Fatalf("unexpected GCP zone/region: %+v", inst1)
	}
	if inst1.TrafficScope != "region" || inst1.NetworkTier != "STANDARD" || inst1.CloudNumericID != "1234567890123" || !inst1.HasSecret {
		t.Fatalf("unexpected GCP metadata: %+v", inst1)
	}

	// ResolveInstanceGCPCredentials works, ResolveInstanceCredentials fails clearly
	gcpCreds, err := store.ResolveInstanceGCPCredentials(inst1)
	if err != nil || gcpCreds.ProjectID != "gcp-net-proj" {
		t.Fatalf("ResolveInstanceGCPCredentials = (%+v, %v)", gcpCreds, err)
	}
	if _, err := store.ResolveInstanceCredentials(inst1); err == nil {
		t.Fatal("expected ResolveInstanceCredentials to reject GCP instance")
	}

	// Fallback when zone == "" and region_id looks like a zone (>= 2 dashes)
	inst2, err := store.CreateInstance(InstanceInput{
		AccountID:    &acc.ID,
		RegionID:     "us-west1-a",
		InstanceID:   "us-vm",
		TrafficScope: "instance",
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("CreateInstance(GCP region fallback): %v", err)
	}
	if inst2.Zone != "us-west1-a" || inst2.RegionID != "us-west1" || inst2.TrafficScope != "instance" {
		t.Fatalf("unexpected fallback zone/region/scope: %+v", inst2)
	}

	// Reject invalid traffic_scope
	if _, err := store.CreateInstance(InstanceInput{
		AccountID:    &acc.ID,
		Zone:         "asia-east1-c",
		InstanceID:   "bad-scope",
		TrafficScope: "global",
	}); err == nil {
		t.Fatal("expected invalid traffic_scope to fail")
	}

	// Telemetry update preserves NetworkTier and CloudNumericID when empty
	if err := store.UpdateInstanceTelemetry(inst1.ID, InstanceTelemetryUpdate{
		Status:     "Running",
		PublicIP:   "34.80.1.2",
		TrafficGB:  42.5,
		CheckedAt:  time.Now().Format(time.RFC3339),
		NetworkTier: "",
		CloudNumericID: "",
	}); err != nil {
		t.Fatalf("UpdateInstanceTelemetry preserve: %v", err)
	}
	got1, err := store.GetInstance(inst1.ID)
	if err != nil {
		t.Fatalf("GetInstance: %v", err)
	}
	if got1.NetworkTier != "STANDARD" || got1.CloudNumericID != "1234567890123" || got1.LastTrafficGB != 42.5 {
		t.Fatalf("expected preserved tier/id and updated traffic, got %+v", got1)
	}

	// Telemetry update overwrites when non-empty
	if err := store.UpdateInstanceTelemetry(inst1.ID, InstanceTelemetryUpdate{
		Status:         "Stopped",
		NetworkTier:    "PREMIUM",
		CloudNumericID: "99999999",
		CheckedAt:      time.Now().Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("UpdateInstanceTelemetry overwrite: %v", err)
	}
	got1, _ = store.GetInstance(inst1.ID)
	if got1.NetworkTier != "PREMIUM" || got1.CloudNumericID != "99999999" {
		t.Fatalf("expected updated tier/id, got %+v", got1)
	}

	// UpdateInstance updates zone, derived region_id, and traffic_scope
	updatedInst, err := store.UpdateInstance(inst1.ID, InstanceInput{
		Name:         "tw-edge-updated",
		AccountID:    &acc.ID,
		Zone:         "asia-east2-a",
		InstanceID:   "tw-edge-vm",
		TrafficScope: "instance",
		NetworkTier:  "STANDARD",
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("UpdateInstance(GCP): %v", err)
	}
	if updatedInst.Zone != "asia-east2-a" || updatedInst.RegionID != "asia-east2" || updatedInst.TrafficScope != "instance" {
		t.Fatalf("unexpected updated GCP instance: %+v", updatedInst)
	}

	// CDTLatest upsert/list with GCP provider and default Aliyun provider
	now := time.Now().Format(time.RFC3339)
	if err := store.UpsertCDTLatest(CDTLatest{
		KeyFingerprint:  acc.KeyFingerprint,
		Provider:        ProviderGCP,
		AccessKeyMasked: acc.ProjectID,
		Label:           acc.Name,
		OverseasGB:      88.5,
		OverseasQuotaGB: 200,
		Details:         []aliyun.RegionTraffic{{BusinessRegionID: "asia-east1", TrafficGB: 88.5}},
		UpdatedAt:       now,
	}); err != nil {
		t.Fatalf("UpsertCDTLatest(GCP): %v", err)
	}
	if err := store.UpsertCDTLatest(CDTLatest{
		KeyFingerprint:  acc.KeyFingerprint + "-ali",
		AccessKeyMasked: "LTAI****1234",
		Label:           "Ali",
		UpdatedAt:       now,
	}); err != nil {
		t.Fatalf("UpsertCDTLatest(default): %v", err)
	}
	cards, err := store.ListCDTLatest()
	if err != nil || len(cards) != 2 {
		t.Fatalf("ListCDTLatest = (%d, %v)", len(cards), err)
	}
	foundGCP, foundAli := false, false
	for _, c := range cards {
		if c.KeyFingerprint == acc.KeyFingerprint && c.Provider == ProviderGCP && c.OverseasGB == 88.5 {
			foundGCP = true
		}
		if c.KeyFingerprint == acc.KeyFingerprint+"-ali" && c.Provider == ProviderAliyun {
			foundAli = true
		}
	}
	if !foundGCP || !foundAli {
		t.Fatalf("missing expected CDTLatest cards: %+v", cards)
	}
}
