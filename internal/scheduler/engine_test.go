package scheduler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"ecs-cdt-panel/internal/crypto"
	"ecs-cdt-panel/internal/db"
	"ecs-cdt-panel/internal/gcp"
	"ecs-cdt-panel/internal/notify"
)

func TestParseTimeMinutes(t *testing.T) {
	if m, err := ParseTimeMinutes("8:05"); err != nil || m != 485 {
		t.Fatalf("ParseTimeMinutes('8:05') = (%d, %v)", m, err)
	}
	if m, err := ParseTimeMinutes("00:00"); err != nil || m != 0 {
		t.Fatalf("ParseTimeMinutes('00:00') = (%d, %v)", m, err)
	}
	for _, bad := range []string{"24:00", "12:60", "-1:00", "abc", "12"} {
		if _, err := ParseTimeMinutes(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestIsWithinSchedule(t *testing.T) {
	mkTime := func(h, m int) time.Time {
		return time.Date(2026, 11, 18, h, m, 0, 0, time.Local)
	}

	cases := []struct {
		name    string
		now     time.Time
		enabled bool
		start   string
		stop    string
		want    bool
	}{
		{"disabled", mkTime(3, 0), false, "08:00", "20:00", true},
		{"equal start stop", mkTime(3, 0), true, "08:00", "08:00", true},
		{"daytime inside", mkTime(12, 0), true, "08:00", "20:00", true},
		{"daytime start boundary", mkTime(8, 0), true, "08:00", "20:00", true},
		{"daytime stop boundary", mkTime(20, 0), true, "08:00", "20:00", false},
		{"overnight 08-00 at 23:59", mkTime(23, 59), true, "08:00", "00:00", true},
		{"overnight 08-00 at 00:00", mkTime(0, 0), true, "08:00", "00:00", false},
		{"overnight 22-06 at 01:30", mkTime(1, 30), true, "22:00", "06:00", true},
		{"overnight 22-06 at 12:00", mkTime(12, 0), true, "22:00", "06:00", false},
	}

	for _, tc := range cases {
		got, err := IsWithinSchedule(tc.now, tc.enabled, tc.start, tc.stop)
		if err != nil {
			t.Fatalf("%s unexpected err: %v", tc.name, err)
		}
		if got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestNextAlignedTick(t *testing.T) {
	base := time.Date(2026, 11, 18, 12, 0, 15, 0, time.UTC)
	next := nextAlignedTick(base, 60)
	want := time.Date(2026, 11, 18, 12, 1, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("expected %s, got %s", want, next)
	}
}

func TestClearRecentLogs(t *testing.T) {
	e := NewEngine(nil, nil, nil, nil, 60)
	e.pushRingLog(1, "i-one", "cn-hongkong", "info", "check", "msg 1a")
	e.pushRingLog(2, "i-two", "ap-southeast-1", "warn", "check", "msg 2a")
	e.pushRingLog(1, "i-one", "cn-hongkong", "warn", "check", "msg 1b")
	e.pushRingLog(0, "", "", "info", "config", "global msg")

	if removed := e.ClearRecentLogs(1, "warn"); removed != 1 {
		t.Fatalf("ClearRecentLogs(1, warn) removed %d, want 1", removed)
	}
	if got := e.GetRecentLogs(1, 50); len(got) != 1 || got[0].Level != "info" {
		t.Fatalf("expected instance 1 info log preserved, got %+v", got)
	}
	if got := e.GetRecentLogs(2, 50); len(got) != 1 || got[0].Level != "warn" {
		t.Fatalf("expected instance 2 warn log preserved, got %+v", got)
	}

	if removed := e.ClearRecentLogs(1, "all"); removed != 1 {
		t.Fatalf("ClearRecentLogs(1, all) removed %d, want 1", removed)
	}
	if got := e.GetRecentLogs(1, 50); len(got) != 0 {
		t.Fatalf("expected 0 logs for instance 1, got %d", len(got))
	}

	if removed := e.ClearRecentLogs(0, "warn"); removed != 1 {
		t.Fatalf("ClearRecentLogs(0, warn) removed %d, want 1", removed)
	}
	if got := e.GetRecentLogs(0, 50); len(got) != 1 || got[0].Message != "global msg" {
		t.Fatalf("expected only global info log preserved, got %+v", got)
	}

	if removed := e.ClearRecentLogs(0, "all"); removed != 1 {
		t.Fatalf("ClearRecentLogs(0, all) removed %d, want 1", removed)
	}
	if got := e.GetRecentLogs(0, 50); len(got) != 0 {
		t.Fatalf("expected 0 logs after global clear, got %d", len(got))
	}
}

func makeTestGCPServiceAccountJSON(t *testing.T, projectID, clientEmail, tokenURI string) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	payload := map[string]string{
		"type":           "service_account",
		"project_id":     projectID,
		"private_key_id": "key-id-1",
		"private_key":    string(pemBytes),
		"client_email":   clientEmail,
		"token_uri":      tokenURI,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal service account json: %v", err)
	}
	return string(b)
}

func TestGCPExecuteCycleTelemetryScopeFuseAndSchedule(t *testing.T) {
	var (
		mu             sync.Mutex
		actions        []string
		aggregatedHits int
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/token":
			_, _ = w.Write([]byte(`{"access_token":"tok-sched","token_type":"Bearer","expires_in":3600}`))

		case r.Method == http.MethodGet && r.URL.Path == "/compute/v1/projects/proj-sched/aggregated/instances":
			mu.Lock()
			aggregatedHits++
			mu.Unlock()
			_, _ = w.Write([]byte(`{
				"items": {
					"zones/asia-east1-b": {
						"instances": [
							{
								"id": "1001",
								"name": "vm-region",
								"zone": "https://www.googleapis.com/compute/v1/projects/proj-sched/zones/asia-east1-b",
								"machineType": "https://www.googleapis.com/compute/v1/projects/proj-sched/zones/asia-east1-b/machineTypes/e2-medium",
								"status": "RUNNING",
								"networkInterfaces": [{"networkIP":"10.140.0.2","accessConfigs":[{"natIP":"34.80.1.1","networkTier":"STANDARD"}]}],
								"disks": [{"boot":true,"licenses":["https://www.googleapis.com/compute/v1/projects/debian-cloud/global/licenses/debian-12"]}]
							},
							{
								"id": "1002",
								"name": "vm-instance",
								"zone": "https://www.googleapis.com/compute/v1/projects/proj-sched/zones/asia-east1-b",
								"machineType": "https://www.googleapis.com/compute/v1/projects/proj-sched/zones/asia-east1-b/machineTypes/n2-standard-2",
								"status": "RUNNING",
								"networkInterfaces": [{"networkIP":"10.140.0.3","accessConfigs":[{"natIP":"34.80.1.2","networkTier":"PREMIUM"}]}],
								"disks": [{"boot":true,"licenses":["https://www.googleapis.com/compute/v1/projects/ubuntu-os-cloud/global/licenses/ubuntu-2204-lts"]}]
							}
						]
					},
					"zones/us-central1-a": {
						"instances": [
							{
								"id": "1003",
								"name": "vm-stopped",
								"zone": "https://www.googleapis.com/compute/v1/projects/proj-sched/zones/us-central1-a",
								"machineType": "https://www.googleapis.com/compute/v1/projects/proj-sched/zones/us-central1-a/machineTypes/e2-micro",
								"status": "TERMINATED",
								"networkInterfaces": [{"networkIP":"10.128.0.4","accessConfigs":[{"natIP":"35.192.0.1","networkTier":"STANDARD"}]}]
							},
							{
								"id": "1004",
								"name": "vm-repairing",
								"zone": "https://www.googleapis.com/compute/v1/projects/proj-sched/zones/us-central1-a",
								"machineType": "https://www.googleapis.com/compute/v1/projects/proj-sched/zones/us-central1-a/machineTypes/e2-micro",
								"status": "REPAIRING",
								"networkInterfaces": [{"networkIP":"10.128.0.5","accessConfigs":[{"networkTier":"PREMIUM"}]}]
							}
						]
					}
				}
			}`))

		case r.Method == http.MethodGet && r.URL.Path == "/monitoring/v3/projects/proj-sched/timeSeries":
			// 60 GiB for 1001 (asia-east1-b), 10 GiB for 1002 (asia-east1-b), 5 GiB for 1003 (us-central1-a).
			_, _ = w.Write([]byte(`{
				"timeSeries": [
					{
						"resource": {"type":"gce_instance","labels":{"instance_id":"1001","zone":"asia-east1-b"}},
						"points": [{"value":{"int64Value":"64424509440"}}]
					},
					{
						"resource": {"type":"gce_instance","labels":{"instance_id":"1002","zone":"asia-east1-b"}},
						"points": [{"value":{"int64Value":"10737418240"}}]
					},
					{
						"resource": {"type":"gce_instance","labels":{"instance_id":"1003","zone":"us-central1-a"}},
						"points": [{"value":{"int64Value":"5368709120"}}]
					}
				]
			}`))

		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/compute/v1/projects/proj-sched/zones/"):
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/compute/v1/projects/proj-sched/zones/"), "/")
			if len(parts) == 4 && parts[1] == "instances" && (parts[3] == "start" || parts[3] == "stop") {
				mu.Lock()
				actions = append(actions, parts[3]+":"+parts[0]+"/"+parts[2])
				mu.Unlock()
				_, _ = w.Write([]byte(`{"name":"op-1","status":"RUNNING"}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	cipher := crypto.NewCipher("test-scheduler-enc-key-0123456789")
	store, err := db.Open(dir, cipher)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	saJSON := makeTestGCPServiceAccountJSON(t, "proj-sched", "bot@proj-sched.iam.gserviceaccount.com", srv.URL+"/token")
	acc, err := store.CreateAccount(db.AccountInput{
		Provider:           db.ProviderGCP,
		Name:               "GCP主力项目",
		ServiceAccountJSON: saJSON,
		GCPQuotaGB:         200,
		Enabled:            true,
	})
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}

	// 1. Regional scope -> gets 70 GiB (60+10), threshold 65 -> fused stop
	instRegion, err := store.CreateInstance(db.InstanceInput{
		Name:               "TW-Region",
		AccountID:          &acc.ID,
		Zone:               "asia-east1-b",
		InstanceID:         "vm-region",
		TrafficScope:       "region",
		TrafficThresholdGB: 65,
		AutomationMode:     "full",
		Enabled:            true,
	})
	if err != nil {
		t.Fatalf("CreateInstance vm-region: %v", err)
	}

	// 2. Instance scope -> gets 10 GiB (only 1002), threshold 50 -> stays running
	instSingle, err := store.CreateInstance(db.InstanceInput{
		Name:               "TW-Single",
		AccountID:          &acc.ID,
		Zone:               "asia-east1-b",
		InstanceID:         "vm-instance",
		TrafficScope:       "instance",
		TrafficThresholdGB: 50,
		AutomationMode:     "full",
		Enabled:            true,
	})
	if err != nil {
		t.Fatalf("CreateInstance vm-instance: %v", err)
	}

	// 3. Stopped instance within schedule (schedule control disabled => always within) -> auto start
	instStopped, err := store.CreateInstance(db.InstanceInput{
		Name:                  "US-Stopped",
		AccountID:             &acc.ID,
		Zone:                  "us-central1-a",
		InstanceID:            "vm-stopped",
		TrafficScope:          "region",
		TrafficThresholdGB:    100,
		AutomationMode:        "full",
		EnableScheduleControl: false,
		Enabled:               true,
	})
	if err != nil {
		t.Fatalf("CreateInstance vm-stopped: %v", err)
	}

	// 4. Transitional Repairing instance above threshold -> skipped
	_, err = store.CreateInstance(db.InstanceInput{
		Name:               "US-Repairing",
		AccountID:          &acc.ID,
		Zone:               "us-central1-a",
		InstanceID:         "vm-repairing",
		TrafficScope:       "region",
		TrafficThresholdGB: 1,
		AutomationMode:     "full",
		Enabled:            true,
	})
	if err != nil {
		t.Fatalf("CreateInstance vm-repairing: %v", err)
	}

	// 5. Missing instance -> NotFound, preserving NetworkTier & CloudNumericID
	instMissing, err := store.CreateInstance(db.InstanceInput{
		Name:               "US-Missing",
		AccountID:          &acc.ID,
		Zone:               "us-central1-a",
		InstanceID:         "vm-missing",
		NetworkTier:        "STANDARD",
		TrafficScope:       "instance",
		CloudNumericID:     "9999",
		TrafficThresholdGB: 100,
		AutomationMode:     "full",
		Enabled:            true,
	})
	if err != nil {
		t.Fatalf("CreateInstance vm-missing: %v", err)
	}

	gcpClient := gcp.NewClient()
	gcpClient.SetBaseURLs(srv.URL+"/compute/v1", srv.URL+"/monitoring/v3")
	notifier := notify.NewSender(store)
	engine := NewEngine(store, nil, gcpClient, notifier, 60)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	engine.RunNowSync(ctx)

	mu.Lock()
	gotAggHits := aggregatedHits
	gotActions := append([]string(nil), actions...)
	mu.Unlock()

	if gotAggHits != 1 {
		t.Fatalf("expected 1 batched AggregatedListInstances call for GCP project, got %d", gotAggHits)
	}

	// Verify CDT card & snapshot
	cards, err := store.ListCDTLatest()
	if err != nil || len(cards) != 1 {
		t.Fatalf("expected 1 cdt_latest card, got %+v (err=%v)", cards, err)
	}
	card := cards[0]
	if card.Provider != db.ProviderGCP || card.AccessKeyMasked != "proj-sched" || card.OverseasGB != 75 || card.OverseasQuotaGB != 200 {
		t.Fatalf("unexpected GCP cdt_latest card: %+v", card)
	}
	if len(card.Details) != 2 {
		t.Fatalf("expected 2 region traffic details, got %+v", card.Details)
	}

	snaps, err := store.QueryTrafficSnapshots(acc.KeyFingerprint, time.Now().Add(-time.Hour), 10)
	if err != nil || len(snaps) != 1 || snaps[0].OverseasGB != 75 || snaps[0].DomesticGB != 0 {
		t.Fatalf("unexpected traffic snapshots: %+v (err=%v)", snaps, err)
	}

	// Verify instance telemetry & CloudNumericID persistence
	gotRegion, err := store.GetInstance(instRegion.ID)
	if err != nil {
		t.Fatal(err)
	}
	wantFusedMonth := gcp.PacificMonthStart(time.Now()).Format("2006-01")
	if gotRegion.LastStatus != "Running" || gotRegion.LastTrafficGB != 70 ||
		gotRegion.LastFlowType != "标准层·区域" ||
		gotRegion.CloudNumericID != "1001" || gotRegion.NetworkTier != "STANDARD" ||
		gotRegion.LastSpec != "2C4.0G · e2-medium" || gotRegion.FusedMonth != wantFusedMonth {
		t.Fatalf("unexpected vm-region state: %+v", gotRegion)
	}

	gotSingle, err := store.GetInstance(instSingle.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotSingle.LastStatus != "Running" || gotSingle.LastTrafficGB != 10 ||
		gotSingle.LastFlowType != "单机出站" ||
		gotSingle.CloudNumericID != "1002" || gotSingle.NetworkTier != "PREMIUM" ||
		gotSingle.LastSpec != "2C8.0G · n2-standard-2" {
		t.Fatalf("unexpected vm-instance state: %+v", gotSingle)
	}

	gotStopped, err := store.GetInstance(instStopped.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotStopped.LastStatus != "Stopped" || gotStopped.LastTrafficGB != 5 || gotStopped.CloudNumericID != "1003" {
		t.Fatalf("unexpected vm-stopped state: %+v", gotStopped)
	}

	gotMissing, err := store.GetInstance(instMissing.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotMissing.LastStatus != "NotFound" || gotMissing.NetworkTier != "STANDARD" || gotMissing.CloudNumericID != "9999" {
		t.Fatalf("unexpected vm-missing state: %+v", gotMissing)
	}

	// Verify exact start/stop API actions triggered
	actionSet := make(map[string]bool, len(gotActions))
	for _, a := range gotActions {
		actionSet[a] = true
	}
	if len(gotActions) != 2 || !actionSet["stop:asia-east1-b/vm-region"] || !actionSet["start:us-central1-a/vm-stopped"] {
		t.Fatalf("expected exactly stop vm-region and start vm-stopped, got %v", gotActions)
	}

	logs, err := store.ListAuditLogs(0, "all", 50)
	if err != nil {
		t.Fatal(err)
	}
	var sawFuse, sawStart, sawNotFound bool
	for _, l := range logs {
		if l.InstanceIDRef == instRegion.ID && l.Event == "fuse" {
			sawFuse = true
		}
		if l.InstanceIDRef == instStopped.ID && l.Event == "start" {
			sawStart = true
		}
		if l.InstanceIDRef == instMissing.ID && l.Level == "error" {
			sawNotFound = true
		}
	}
	if !sawFuse || !sawStart || !sawNotFound {
		t.Fatalf("expected fuse/start/notfound audit logs, got sawFuse=%v sawStart=%v sawNotFound=%v", sawFuse, sawStart, sawNotFound)
	}
}

func TestGCPExecuteCycleExcludesDeletedRegions(t *testing.T) {
	var (
		mu             sync.Mutex
		aggregatedHits int
		failAggregated bool
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/token":
			_, _ = w.Write([]byte(`{"access_token":"tok-filter","token_type":"Bearer","expires_in":3600}`))

		case r.Method == http.MethodGet && r.URL.Path == "/compute/v1/projects/proj-filter/aggregated/instances":
			mu.Lock()
			aggregatedHits++
			shouldFail := failAggregated
			mu.Unlock()
			if shouldFail {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":{"code":500,"message":"compute unavailable"}}`))
				return
			}
			_, _ = w.Write([]byte(`{
				"items": {
					"zones/asia-east1-b": {
						"instances": [{
							"id": "2001",
							"name": "vm-tw",
							"zone": "https://www.googleapis.com/compute/v1/projects/proj-filter/zones/asia-east1-b",
							"machineType": "https://www.googleapis.com/compute/v1/projects/proj-filter/zones/asia-east1-b/machineTypes/e2-micro",
							"status": "RUNNING",
							"networkInterfaces": [{"networkIP":"10.140.0.2","accessConfigs":[{"natIP":"34.80.1.10","networkTier":"STANDARD"}]}]
						}]
					},
					"zones/europe-west1-b": {
						"instances": [{
							"id": "2002",
							"name": "vm-eu",
							"zone": "https://www.googleapis.com/compute/v1/projects/proj-filter/zones/europe-west1-b",
							"machineType": "https://www.googleapis.com/compute/v1/projects/proj-filter/zones/europe-west1-b/machineTypes/e2-micro",
							"status": "TERMINATED",
							"networkInterfaces": [{"networkIP":"10.132.0.2","accessConfigs":[{"natIP":"34.76.1.10","networkTier":"STANDARD"}]}]
						}]
					},
					"zones/asia-northeast1-a": {
						"instances": [{
							"id": "2003",
							"name": "vm-jp-zero",
							"zone": "https://www.googleapis.com/compute/v1/projects/proj-filter/zones/asia-northeast1-a",
							"machineType": "https://www.googleapis.com/compute/v1/projects/proj-filter/zones/asia-northeast1-a/machineTypes/e2-micro",
							"status": "RUNNING",
							"networkInterfaces": [{"networkIP":"10.146.0.2","accessConfigs":[{"natIP":"34.84.1.10","networkTier":"STANDARD"}]}]
						}]
					}
				}
			}`))

		case r.Method == http.MethodGet && r.URL.Path == "/monitoring/v3/projects/proj-filter/timeSeries":
			// 80 GiB in us-west1 (deleted), 20 GiB in asia-east1, 5 GiB in europe-west1.
			_, _ = w.Write([]byte(`{
				"timeSeries": [
					{
						"resource": {"type":"gce_instance","labels":{"instance_id":"1999","zone":"us-west1-a"}},
						"points": [{"value":{"int64Value":"85899345920"}}]
					},
					{
						"resource": {"type":"gce_instance","labels":{"instance_id":"2001","zone":"asia-east1-b"}},
						"points": [{"value":{"int64Value":"21474836480"}}]
					},
					{
						"resource": {"type":"gce_instance","labels":{"instance_id":"2002","zone":"europe-west1-b"}},
						"points": [{"value":{"int64Value":"5368709120"}}]
					}
				]
			}`))

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	cipher := crypto.NewCipher("test-filter-regions-enc-key-0123456")
	store, err := db.Open(dir, cipher)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	saJSON := makeTestGCPServiceAccountJSON(t, "proj-filter", "bot@proj-filter.iam.gserviceaccount.com", srv.URL+"/token")
	acc, err := store.CreateAccount(db.AccountInput{
		Provider:           db.ProviderGCP,
		Name:               "GCP过滤测试",
		ServiceAccountJSON: saJSON,
		GCPQuotaGB:         200,
		Enabled:            true,
	})
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}

	_, err = store.CreateInstance(db.InstanceInput{
		Name:               "TW",
		AccountID:          &acc.ID,
		Zone:               "asia-east1-b",
		InstanceID:         "vm-tw",
		TrafficScope:       "region",
		TrafficThresholdGB: 180,
		AutomationMode:     "paused",
		Enabled:            true,
	})
	if err != nil {
		t.Fatalf("CreateInstance: %v", err)
	}

	gcpClient := gcp.NewClient()
	gcpClient.SetBaseURLs(srv.URL+"/compute/v1", srv.URL+"/monitoring/v3")
	engine := NewEngine(store, nil, gcpClient, notify.NewSender(store), 60)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Case A: normal run excludes deleted us-west1 and includes active 0-GiB asia-northeast1.
	engine.RunNowSync(ctx)

	mu.Lock()
	gotHits := aggregatedHits
	mu.Unlock()
	if gotHits != 1 {
		t.Fatalf("expected 1 AggregatedListInstances call, got %d", gotHits)
	}

	cards, err := store.ListCDTLatest()
	if err != nil || len(cards) != 1 {
		t.Fatalf("expected 1 cdt_latest card, got %+v (err=%v)", cards, err)
	}
	details := cards[0].Details
	if len(details) != 3 {
		t.Fatalf("expected 3 active regions in details, got %+v", details)
	}
	wantOrder := []struct {
		region string
		gb     float64
	}{
		{"asia-east1", 20},
		{"europe-west1", 5},
		{"asia-northeast1", 0},
	}
	for i, w := range wantOrder {
		if details[i].BusinessRegionID != w.region || details[i].TrafficGB != w.gb {
			t.Fatalf("details[%d] = %+v, want region=%s gb=%v", i, details[i], w.region, w.gb)
		}
	}

	// Case B: Compute API failure falls back to summary.Regions (including us-west1).
	mu.Lock()
	failAggregated = true
	mu.Unlock()
	engine.RunNowSync(ctx)

	cards, err = store.ListCDTLatest()
	if err != nil || len(cards) != 1 {
		t.Fatalf("expected 1 cdt_latest card after fallback, got %+v (err=%v)", cards, err)
	}
	if len(cards[0].Details) != 3 || cards[0].Details[0].BusinessRegionID != "us-west1" {
		t.Fatalf("expected fallback details with us-west1 first, got %+v", cards[0].Details)
	}
}
