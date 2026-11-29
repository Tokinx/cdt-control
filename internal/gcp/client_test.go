package gcp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func generateTestRSAKey(t *testing.T) (*rsa.PrivateKey, string, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	pkcs8Bytes, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	pkcs8PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Bytes}))
	pkcs1PEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}))
	return priv, pkcs8PEM, pkcs1PEM
}

func verifyJWTAssertion(t *testing.T, assertion string, pub *rsa.PublicKey, wantIss, wantAud, wantKid string) {
	t.Helper()
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT parts, got %d", len(parts))
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode JWT header: %v", err)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		t.Fatalf("unmarshal JWT header: %v", err)
	}
	if hdr.Alg != "RS256" || hdr.Typ != "JWT" || hdr.Kid != wantKid {
		t.Fatalf("unexpected JWT header: %+v", hdr)
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode JWT claims: %v", err)
	}
	var claims jwtClaims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		t.Fatalf("unmarshal JWT claims: %v", err)
	}
	if claims.Iss != wantIss {
		t.Fatalf("claims.Iss = %q, want %q", claims.Iss, wantIss)
	}
	if claims.Aud != wantAud {
		t.Fatalf("claims.Aud = %q, want %q", claims.Aud, wantAud)
	}
	if claims.Scope != oauthScope {
		t.Fatalf("claims.Scope = %q, want %q", claims.Scope, oauthScope)
	}
	if claims.Exp-claims.Iat != 3600 {
		t.Fatalf("expected exp-iat == 3600, got %d", claims.Exp-claims.Iat)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode JWT signature: %v", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sigBytes); err != nil {
		t.Fatalf("JWT signature verification failed: %v", err)
	}
}

func TestParseServiceAccountJSON(t *testing.T) {
	_, pkcs8PEM, pkcs1PEM := generateTestRSAKey(t)

	rawJSON, _ := json.Marshal(map[string]string{
		"type":           "service_account",
		"project_id":     "proj-123",
		"private_key_id": "key-id-1",
		"private_key":    pkcs8PEM,
		"client_email":   "svc@proj-123.iam.gserviceaccount.com",
	})

	key, err := ParseServiceAccountJSON(string(rawJSON))
	if err != nil {
		t.Fatalf("ParseServiceAccountJSON PKCS8 unexpected error: %v", err)
	}
	if key.TokenURI != defaultTokenURI {
		t.Fatalf("expected default TokenURI %q, got %q", defaultTokenURI, key.TokenURI)
	}
	if key.ProjectID != "proj-123" || key.ClientEmail != "svc@proj-123.iam.gserviceaccount.com" {
		t.Fatalf("unexpected parsed key: %+v", key)
	}

	// Fallback to PKCS#1 PEM
	rawPKCS1, _ := json.Marshal(map[string]string{
		"type":         "service_account",
		"project_id":   "proj-pkcs1",
		"private_key":  pkcs1PEM,
		"client_email": "svc@proj-pkcs1.iam.gserviceaccount.com",
		"token_uri":    "https://custom.oauth.local/token",
	})
	key1, err := ParseServiceAccountJSON(string(rawPKCS1))
	if err != nil {
		t.Fatalf("ParseServiceAccountJSON PKCS1 unexpected error: %v", err)
	}
	if key1.TokenURI != "https://custom.oauth.local/token" {
		t.Fatalf("expected custom TokenURI, got %q", key1.TokenURI)
	}

	// Non-RSA ECDSA key must be rejected
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecBytes, _ := x509.MarshalPKCS8PrivateKey(ecKey)
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecBytes}))
	badCases := []string{
		`{}`,
		`{"type":"authorized_user","project_id":"p","client_email":"a@b","private_key":"k"}`,
		`{"type":"service_account","project_id":"","client_email":"a@b","private_key":"k"}`,
		`{"type":"service_account","project_id":"p","client_email":"","private_key":"k"}`,
		`{"type":"service_account","project_id":"p","client_email":"a@b","private_key":"not-a-pem"}`,
	}
	badEC, _ := json.Marshal(map[string]string{
		"type":         "service_account",
		"project_id":   "p",
		"client_email": "a@b",
		"private_key":  ecPEM,
	})
	badCases = append(badCases, string(badEC))
	for i, bad := range badCases {
		if _, err := ParseServiceAccountJSON(bad); err == nil {
			t.Errorf("case %d: expected error for invalid JSON %s", i, bad)
		}
	}

	// Terminal-wrapped JSON with raw \n and \r\n injected mid-base64 & mid-email, plus UTF-8 BOM
	wrapped := "\uFEFF" + strings.Replace(string(rawJSON), "-----BEGIN PRIVATE KEY-----\\n", "-----BEGIN PRIVATE KEY-----\\n\n", 1)
	wrapped = strings.Replace(wrapped, "svc@", "svc\r\n@", 1)
	// Inject another mid-line newline inside the base64 body
	if idx := strings.Index(wrapped, "MIIE"); idx >= 0 && idx+30 < len(wrapped) {
		wrapped = wrapped[:idx+20] + "\n" + wrapped[idx+20:]
	}
	if parsedWrapped, err := ParseServiceAccountJSON(wrapped); err != nil {
		t.Fatalf("ParseServiceAccountJSON terminal-wrapped unexpected error: %v", err)
	} else if parsedWrapped.ClientEmail != "svc@proj-123.iam.gserviceaccount.com" {
		t.Fatalf("unexpected wrapped ClientEmail: %q", parsedWrapped.ClientEmail)
	}

	// Literal multi-line PEM block pasted without \n escapes
	literalMultiline := `{
  "type": "service_account",
  "project_id": "proj-literal",
  "client_email": "svc@proj-literal.iam.gserviceaccount.com",
  "private_key": "` + pkcs8PEM + `"
}`
	if parsedLit, err := ParseServiceAccountJSON(literalMultiline); err != nil {
		t.Fatalf("ParseServiceAccountJSON literal-multiline unexpected error: %v", err)
	} else if parsedLit.ProjectID != "proj-literal" {
		t.Fatalf("unexpected literal ProjectID: %q", parsedLit.ProjectID)
	}
}

func TestNewClientConfiguresProxyHTTP2AndTimeout(t *testing.T) {
	c := NewClient()
	if c.httpClient.Timeout != 20*time.Second {
		t.Fatalf("expected 20s timeout, got %v", c.httpClient.Timeout)
	}
	tr, ok := c.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", c.httpClient.Transport)
	}
	if reflect.ValueOf(tr.Proxy).Pointer() != reflect.ValueOf(http.ProxyFromEnvironment).Pointer() {
		t.Fatal("expected Transport.Proxy to use http.ProxyFromEnvironment")
	}
	if !tr.ForceAttemptHTTP2 {
		t.Fatal("expected ForceAttemptHTTP2 == true")
	}
	custom := &http.Client{Timeout: 5 * time.Second}
	c.SetHTTPClient(custom)
	if c.getHTTPClient() != custom {
		t.Fatal("SetHTTPClient did not update client")
	}
}

func TestNormalizeStatusAndRegionFromZone(t *testing.T) {
	zoneCases := []struct {
		zone string
		want string
	}{
		{"asia-east1-b", "asia-east1"},
		{"us-central1-a", "us-central1"},
		{"https://www.googleapis.com/compute/v1/projects/p/zones/europe-west1-d", "europe-west1"},
		{"single", "single"},
		{"", ""},
	}
	for _, tc := range zoneCases {
		if got := RegionFromZone(tc.zone); got != tc.want {
			t.Errorf("RegionFromZone(%q) = %q, want %q", tc.zone, got, tc.want)
		}
	}

	statusCases := []struct {
		raw  string
		want string
	}{
		{"RUNNING", "Running"},
		{"running", "Running"},
		{"TERMINATED", "Stopped"},
		{"STOPPED", "Stopped"},
		{"SUSPENDED", "Stopped"},
		{"PROVISIONING", "Starting"},
		{"STAGING", "Starting"},
		{"STOPPING", "Stopping"},
		{"SUSPENDING", "Stopping"},
		{"REPAIRING", "Repairing"},
		{"CUSTOM_STATE", "CUSTOM_STATE"},
		{"", "Unknown"},
		{"   ", "Unknown"},
	}
	for _, tc := range statusCases {
		if got := NormalizeStatus(tc.raw); got != tc.want {
			t.Errorf("NormalizeStatus(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestPacificMonthStartAndDSTBoundaries(t *testing.T) {
	locLA, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Fatalf("America/Los_Angeles tzdata required for comparison test: %v", err)
	}

	// Test key timestamps across 2026 DST boundaries (March 8 2026 10:00 UTC and Nov 1 2026 09:00 UTC)
	testTimes := []time.Time{
		time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC),
		time.Date(2026, 3, 1, 7, 59, 59, 0, time.UTC),  // Still Feb 28 23:59:59 PST
		time.Date(2026, 3, 1, 8, 0, 0, 0, time.UTC),   // Mar 1 00:00:00 PST
		time.Date(2026, 3, 8, 9, 59, 59, 0, time.UTC),  // Just before spring forward
		time.Date(2026, 3, 8, 10, 0, 0, 0, time.UTC),  // Spring forward to PDT
		time.Date(2026, 4, 1, 6, 59, 59, 0, time.UTC), // Still Mar 31 23:59:59 PDT
		time.Date(2026, 4, 1, 7, 0, 0, 0, time.UTC),  // Apr 1 00:00:00 PDT
		time.Date(2026, 7, 15, 18, 0, 0, 0, time.UTC),
		time.Date(2026, 11, 1, 6, 59, 59, 0, time.UTC), // Still Oct 31 23:59:59 PDT
		time.Date(2026, 11, 1, 7, 0, 0, 0, time.UTC),  // Nov 1 00:00:00 PDT
		time.Date(2026, 11, 1, 8, 30, 0, 0, time.UTC), // Nov 1 01:30:00 PDT (before fallback)
		time.Date(2026, 11, 1, 9, 30, 0, 0, time.UTC), // Nov 1 01:30:00 PST (after fallback)
		time.Date(2026, 12, 1, 7, 59, 59, 0, time.UTC), // Still Nov 30 23:59:59 PST
		time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC),  // Dec 1 00:00:00 PST
	}

	for _, now := range testTimes {
		got := PacificMonthStart(now)
		gotFallback := pacificMonthStartFallback(now)

		local := now.In(locLA)
		want := time.Date(local.Year(), local.Month(), 1, 0, 0, 0, 0, locLA)

		if !got.Equal(want) {
			t.Errorf("PacificMonthStart(%s) = %s, want %s", now.UTC(), got.UTC(), want.UTC())
		}
		if !gotFallback.Equal(want) {
			t.Errorf("pacificMonthStartFallback(%s) = %s (offset %s), want %s (offset %s)",
				now.UTC(), gotFallback.UTC(), gotFallback.Format("-07:00"), want.UTC(), want.Format("-07:00"))
		}
	}
}

func TestComputeAndMonitoringEndToEnd(t *testing.T) {
	priv, pkcs8PEM, _ := generateTestRSAKey(t)

	var tokenCalls atomic.Int32
	var machineTypeCalls atomic.Int32
	var monitoringCalls atomic.Int32
	var startedVM atomic.Bool
	var stoppedVM atomic.Bool

	var srvURL string
	mux := http.NewServeMux()

	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("token endpoint expected POST, got %s", r.Method)
		}
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if r.PostForm.Get("grant_type") != jwtGrantType {
			t.Fatalf("unexpected grant_type: %q", r.PostForm.Get("grant_type"))
		}
		verifyJWTAssertion(t, r.PostForm.Get("assertion"), &priv.PublicKey,
			"svc@demo-proj.iam.gserviceaccount.com", srvURL+"/token", "kid-1")

		n := tokenCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-" + string(rune('0'+n)),
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	})

	mux.HandleFunc("/compute/v1/projects/demo-proj/zones", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer tok-") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		pt := r.URL.Query().Get("pageToken")
		w.Header().Set("Content-Type", "application/json")
		if pt == "" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{"name": "asia-east1-b", "region": "https://www.googleapis.com/compute/v1/projects/demo-proj/regions/asia-east1", "status": "UP"},
				},
				"nextPageToken": "z-page-2",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{"name": "us-west1-a", "region": "https://www.googleapis.com/compute/v1/projects/demo-proj/regions/us-west1", "status": "UP"},
			},
		})
	})

	mux.HandleFunc("/compute/v1/projects/demo-proj/aggregated/instances", func(w http.ResponseWriter, r *http.Request) {
		pt := r.URL.Query().Get("pageToken")
		w.Header().Set("Content-Type", "application/json")
		if pt == "" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": map[string]any{
					"zones/asia-east1-b": map[string]any{
						"instances": []map[string]any{
							{
								"id":          "10001",
								"name":        "vm-tw",
								"zone":        "https://www.googleapis.com/compute/v1/projects/demo-proj/zones/asia-east1-b",
								"machineType": "https://www.googleapis.com/compute/v1/projects/demo-proj/zones/asia-east1-b/machineTypes/e2-micro",
								"status":      "RUNNING",
								"networkInterfaces": []map[string]any{
									{
										"networkIP": "10.140.0.2",
										"accessConfigs": []map[string]any{
											{"natIP": "34.80.1.2", "networkTier": "STANDARD"},
										},
									},
								},
								"disks": []map[string]any{
									{
										"boot":     true,
										"licenses": []string{"https://www.googleapis.com/compute/v1/projects/debian-cloud/global/licenses/debian-12-bookworm"},
									},
								},
							},
						},
					},
					"zones/empty-zone": map[string]any{
						"warning": map[string]any{"code": "NO_RESULTS_ON_PAGE"},
					},
				},
				"nextPageToken": "inst-page-2",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": map[string]any{
				"zones/us-west1-a": map[string]any{
					"instances": []map[string]any{
						{
							"id":          "20002",
							"name":        "vm-us-custom",
							"zone":        "https://www.googleapis.com/compute/v1/projects/demo-proj/zones/us-west1-a",
							"machineType": "https://www.googleapis.com/compute/v1/projects/demo-proj/zones/us-west1-a/machineTypes/m1-ultramem-40",
							"status":      "TERMINATED",
							"networkInterfaces": []map[string]any{
								{
									"networkIP": "10.138.0.5",
									"accessConfigs": []map[string]any{
										{"natIP": "35.230.10.11", "networkTier": "PREMIUM"},
									},
								},
							},
							"disks": []map[string]any{
								{
									"boot":   true,
									"source": "https://www.googleapis.com/compute/v1/projects/demo-proj/zones/us-west1-a/disks/vm-us-disk",
								},
							},
						},
					},
				},
			},
		})
	})

	mux.HandleFunc("/compute/v1/projects/demo-proj/zones/us-west1-a/machineTypes/m1-ultramem-40", func(w http.ResponseWriter, r *http.Request) {
		machineTypeCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"guestCpus": 40,
			"memoryMb":  984064,
		})
	})

	mux.HandleFunc("/compute/v1/projects/demo-proj/zones/asia-east1-b/instances/vm-tw", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":          "10001",
			"name":        "vm-tw",
			"zone":        "asia-east1-b",
			"machineType": "custom-4-8192",
			"status":      "STAGING",
		})
	})

	mux.HandleFunc("/compute/v1/projects/demo-proj/zones/asia-east1-b/instances/missing-vm", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]any{
				"code":    404,
				"message": "The resource 'projects/demo-proj/zones/asia-east1-b/instances/missing-vm' was not found",
				"status":  "NOT_FOUND",
			},
		})
	})

	mux.HandleFunc("/compute/v1/projects/demo-proj/zones/asia-east1-b/instances/vm-tw/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("expected POST for start, got %s", r.Method)
		}
		startedVM.Store(true)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "RUNNING"})
	})

	mux.HandleFunc("/compute/v1/projects/demo-proj/zones/asia-east1-b/instances/vm-tw/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("expected POST for stop, got %s", r.Method)
		}
		stoppedVM.Store(true)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "RUNNING"})
	})

	mux.HandleFunc("/monitoring/v3/projects/demo-proj/timeSeries", func(w http.ResponseWriter, r *http.Request) {
		monitoringCalls.Add(1)
		q := r.URL.Query()
		if q.Get("filter") != egressMetricFilter {
			t.Fatalf("unexpected filter: %q", q.Get("filter"))
		}
		if q.Get("aggregation.alignmentPeriod") != "86400s" ||
			q.Get("aggregation.perSeriesAligner") != "ALIGN_SUM" ||
			q.Get("aggregation.crossSeriesReducer") != "REDUCE_SUM" {
			t.Fatalf("unexpected aggregation params: %v", q)
		}
		groups := q["aggregation.groupByFields"]
		wantGroups := []string{"resource.label.instance_id", "resource.label.zone"}
		if !reflect.DeepEqual(groups, wantGroups) {
			t.Fatalf("groupByFields = %v, want %v", groups, wantGroups)
		}

		pt := q.Get("pageToken")
		w.Header().Set("Content-Type", "application/json")
		if pt == "" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"timeSeries": []map[string]any{
					{
						"resource": map[string]any{
							"type":   "gce_instance",
							"labels": map[string]string{"instance_id": "10001", "zone": "asia-east1-b"},
						},
						"points": []map[string]any{
							{"value": map[string]any{"int64Value": "1073741824"}},
							{"value": map[string]any{"int64Value": "536870912"}},
						},
					},
				},
				"nextPageToken": "mon-page-2",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"timeSeries": []map[string]any{
				{
					"resource": map[string]any{
						"type":   "gce_instance",
						"labels": map[string]string{"instance_id": "20002", "zone": "us-west1-a"},
					},
					"points": []map[string]any{
						{"value": map[string]any{"doubleValue": 2147483648.0}},
					},
				},
			},
		})
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	rawKey, _ := json.Marshal(map[string]string{
		"type":           "service_account",
		"project_id":     "demo-proj",
		"private_key_id": "kid-1",
		"private_key":    pkcs8PEM,
		"client_email":   "svc@demo-proj.iam.gserviceaccount.com",
		"token_uri":      srv.URL + "/token",
	})
	key, err := ParseServiceAccountJSON(string(rawKey))
	if err != nil {
		t.Fatalf("ParseServiceAccountJSON: %v", err)
	}

	client := NewClient()
	client.SetBaseURLs(srv.URL+"/compute/v1", srv.URL+"/monitoring/v3")
	ctx := context.Background()

	// 1. ListZones (paginated)
	zones, err := client.ListZones(ctx, key)
	if err != nil {
		t.Fatalf("ListZones: %v", err)
	}
	if len(zones) != 2 || zones[0].Name != "asia-east1-b" || zones[0].Region != "asia-east1" || zones[1].Name != "us-west1-a" {
		t.Fatalf("unexpected zones: %+v", zones)
	}

	// 2. AggregatedListInstances (paginated + machineType fallback + builtin)
	instances, err := client.AggregatedListInstances(ctx, key)
	if err != nil {
		t.Fatalf("AggregatedListInstances: %v", err)
	}
	if len(instances) != 2 {
		t.Fatalf("expected 2 instances, got %d", len(instances))
	}
	if instances[0].Name != "vm-tw" || instances[0].NumericID != "10001" ||
		instances[0].Zone != "asia-east1-b" || instances[0].Region != "asia-east1" ||
		instances[0].Status != "Running" || instances[0].CPU != 2 || instances[0].MemoryMB != 1024 ||
		instances[0].OSName != "debian-12-bookworm" || instances[0].NetworkTier != "STANDARD" ||
		!reflect.DeepEqual(instances[0].PublicIPs, []string{"34.80.1.2"}) ||
		!reflect.DeepEqual(instances[0].PrivateIPs, []string{"10.140.0.2"}) {
		t.Fatalf("unexpected instance[0]: %+v", instances[0])
	}
	if instances[1].Name != "vm-us-custom" || instances[1].Status != "Stopped" ||
		instances[1].CPU != 40 || instances[1].MemoryMB != 984064 ||
		instances[1].OSName != "vm-us-disk" || instances[1].NetworkTier != "PREMIUM" {
		t.Fatalf("unexpected instance[1]: %+v", instances[1])
	}

	// Second call should hit machineTypeCache and tokenCache
	if _, err := client.AggregatedListInstances(ctx, key); err != nil {
		t.Fatalf("second AggregatedListInstances: %v", err)
	}
	if machineTypeCalls.Load() != 1 {
		t.Fatalf("expected 1 machineType API call due to cache, got %d", machineTypeCalls.Load())
	}

	// 3. GetInstance success + custom machine type parsing + 404 ErrNotFound
	inst, err := client.GetInstance(ctx, key, "asia-east1-b", "vm-tw")
	if err != nil {
		t.Fatalf("GetInstance: %v", err)
	}
	if inst.Status != "Starting" || inst.CPU != 4 || inst.MemoryMB != 8192 {
		t.Fatalf("unexpected GetInstance result: %+v", inst)
	}

	_, err = client.GetInstance(ctx, key, "asia-east1-b", "missing-vm")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != 404 || apiErr.Status != "NOT_FOUND" {
		t.Fatalf("expected *APIError with 404, got %v", err)
	}

	// 4. Start & Stop
	if err := client.StartInstance(ctx, key, "asia-east1-b", "vm-tw"); err != nil {
		t.Fatalf("StartInstance: %v", err)
	}
	if err := client.StopInstance(ctx, key, "asia-east1-b", "vm-tw"); err != nil {
		t.Fatalf("StopInstance: %v", err)
	}
	if !startedVM.Load() || !stoppedVM.Load() {
		t.Fatal("expected start and stop endpoints to be called")
	}

	// Token should still have been fetched only once across all Compute calls!
	if tokenCalls.Load() != 1 {
		t.Fatalf("expected 1 OAuth token call due to token cache, got %d", tokenCalls.Load())
	}

	// 5. FetchMonthlyEgress: pagination, int64Value string + doubleValue, sorting, cache & bypass
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	summary, err := client.FetchMonthlyEgress(ctx, key, now, false)
	if err != nil {
		t.Fatalf("FetchMonthlyEgress: %v", err)
	}
	wantTotal := int64(1073741824 + 536870912 + 2147483648) // 3.5 GiB
	if summary.TotalBytes != wantTotal {
		t.Fatalf("TotalBytes = %d, want %d", summary.TotalBytes, wantTotal)
	}
	if summary.TotalGB != 3.5 {
		t.Fatalf("TotalGB = %v, want 3.5", summary.TotalGB)
	}
	if summary.ByInstanceBytes["10001"] != 1610612736 || summary.ByInstanceBytes["20002"] != 2147483648 {
		t.Fatalf("unexpected ByInstanceBytes: %+v", summary.ByInstanceBytes)
	}
	if len(summary.Regions) != 2 || summary.Regions[0].Region != "us-west1" || summary.Regions[1].Region != "asia-east1" {
		t.Fatalf("expected Regions sorted descending by TrafficBytes, got %+v", summary.Regions)
	}
	if monitoringCalls.Load() != 2 {
		t.Fatalf("expected 2 monitoring page calls, got %d", monitoringCalls.Load())
	}

	// Cache hit
	if _, err := client.FetchMonthlyEgress(ctx, key, now, false); err != nil {
		t.Fatalf("cached FetchMonthlyEgress: %v", err)
	}
	if monitoringCalls.Load() != 2 {
		t.Fatalf("expected monitoring cache hit (still 2 calls), got %d", monitoringCalls.Load())
	}

	// Cache bypass
	if _, err := client.FetchMonthlyEgress(ctx, key, now, true); err != nil {
		t.Fatalf("bypass FetchMonthlyEgress: %v", err)
	}
	if monitoringCalls.Load() != 4 {
		t.Fatalf("expected monitoring cache bypass (4 calls), got %d", monitoringCalls.Load())
	}

	// ClearCache resets token + monitoring + machineType caches
	client.ClearCache()
	if _, err := client.ListZones(ctx, key); err != nil {
		t.Fatalf("ListZones after ClearCache: %v", err)
	}
	if tokenCalls.Load() != 2 {
		t.Fatalf("expected new token call after ClearCache, got %d", tokenCalls.Load())
	}

	// Concurrency smoke test for -race
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = client.FetchMonthlyEgress(ctx, key, now, false)
			_, _ = client.ListZones(ctx, key)
		}()
	}
	wg.Wait()

	// Token within 5-minute refresh window should trigger refresh
	client.tokenMu.Lock()
	client.tokenCache[tokenCacheKey(key)] = cachedToken{
		accessToken: "tok-expiring",
		expiry:      time.Now().Add(4 * time.Minute),
	}
	client.tokenMu.Unlock()
	if _, err := client.ListZones(ctx, key); err != nil {
		t.Fatalf("ListZones with expiring token: %v", err)
	}
	if tokenCalls.Load() != 3 {
		t.Fatalf("expected token refresh within 5m window (3 calls), got %d", tokenCalls.Load())
	}
}
