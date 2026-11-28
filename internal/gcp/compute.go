package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// ZoneInfo describes a Compute Engine zone.
type ZoneInfo struct {
	Name   string `json:"name"`
	Region string `json:"region"`
	Status string `json:"status"`
}

// InstanceInfo holds normalized metadata for a Compute Engine VM instance.
type InstanceInfo struct {
	NumericID   string   `json:"numeric_id"`
	Name        string   `json:"name"`
	ProjectID   string   `json:"project_id"`
	Zone        string   `json:"zone"`
	Region      string   `json:"region"`
	Status      string   `json:"status"`
	RawStatus   string   `json:"raw_status"`
	MachineType string   `json:"machine_type"`
	CPU         int      `json:"cpu"`
	MemoryMB    int      `json:"memory_mb"`
	OSName      string   `json:"os_name"`
	NetworkTier string   `json:"network_tier"`
	PublicIPs   []string `json:"public_ips"`
	PrivateIPs  []string `json:"private_ips"`
}

type machineTypeSpec struct {
	cpu      int
	memoryMB int
}

// RegionFromZone strips the trailing -<suffix> segment from a GCP zone (e.g. asia-east1-b -> asia-east1).
func RegionFromZone(zone string) string {
	z := lastPathSegment(strings.TrimSpace(zone))
	if idx := strings.LastIndex(z, "-"); idx > 0 {
		return z[:idx]
	}
	return z
}

// NormalizeStatus maps Compute Engine instance statuses into unified UI statuses.
func NormalizeStatus(raw string) string {
	trimmed := strings.TrimSpace(raw)
	switch strings.ToUpper(trimmed) {
	case "RUNNING":
		return "Running"
	case "TERMINATED", "STOPPED", "SUSPENDED":
		return "Stopped"
	case "PROVISIONING", "STAGING":
		return "Starting"
	case "STOPPING", "SUSPENDING":
		return "Stopping"
	case "REPAIRING":
		return "Repairing"
	default:
		if trimmed != "" {
			return trimmed
		}
		return "Unknown"
	}
}

func lastPathSegment(raw string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if idx := strings.LastIndex(trimmed, "/"); idx >= 0 {
		return trimmed[idx+1:]
	}
	return trimmed
}

type listZonesResponse struct {
	Items []struct {
		Name   string `json:"name"`
		Region string `json:"region"`
		Status string `json:"status"`
	} `json:"items"`
	NextPageToken string `json:"nextPageToken"`
}

// ListZones lists all Compute Engine zones visible to the project, handling pagination.
func (c *Client) ListZones(ctx context.Context, key ServiceAccountKey) ([]ZoneInfo, error) {
	if strings.TrimSpace(key.ProjectID) == "" {
		return nil, errors.New("gcp project_id is required")
	}
	computeBase, _ := c.getBaseURLs()
	baseURL := fmt.Sprintf("%s/projects/%s/zones", computeBase, url.PathEscape(key.ProjectID))

	var zones []ZoneInfo
	pageToken := ""
	for {
		reqURL := baseURL
		if pageToken != "" {
			q := url.Values{}
			q.Set("pageToken", pageToken)
			reqURL += "?" + q.Encode()
		}

		var resp listZonesResponse
		if err := c.doJSON(ctx, key, http.MethodGet, reqURL, nil, &resp); err != nil {
			return nil, err
		}

		for _, item := range resp.Items {
			region := lastPathSegment(item.Region)
			if region == "" {
				region = RegionFromZone(item.Name)
			}
			zones = append(zones, ZoneInfo{
				Name:   item.Name,
				Region: region,
				Status: item.Status,
			})
		}

		if resp.NextPageToken == "" {
			break
		}
		pageToken = resp.NextPageToken
	}

	return zones, nil
}

type rawInstance struct {
	ID                json.RawMessage `json:"id"`
	Name              string          `json:"name"`
	Zone              string          `json:"zone"`
	MachineType       string          `json:"machineType"`
	Status            string          `json:"status"`
	NetworkInterfaces []struct {
		NetworkIP     string `json:"networkIP"`
		AccessConfigs []struct {
			NatIP       string `json:"natIP"`
			NetworkTier string `json:"networkTier"`
		} `json:"accessConfigs"`
	} `json:"networkInterfaces"`
	Disks []struct {
		Boot     bool     `json:"boot"`
		Source   string   `json:"source"`
		Licenses []string `json:"licenses"`
	} `json:"disks"`
}

type aggregatedInstancesResponse struct {
	Items map[string]struct {
		Instances []rawInstance `json:"instances"`
	} `json:"items"`
	NextPageToken string `json:"nextPageToken"`
}

// AggregatedListInstances lists all VM instances across all zones for the project.
func (c *Client) AggregatedListInstances(ctx context.Context, key ServiceAccountKey) ([]InstanceInfo, error) {
	if strings.TrimSpace(key.ProjectID) == "" {
		return nil, errors.New("gcp project_id is required")
	}
	computeBase, _ := c.getBaseURLs()
	baseURL := fmt.Sprintf("%s/projects/%s/aggregated/instances", computeBase, url.PathEscape(key.ProjectID))

	var out []InstanceInfo
	pageToken := ""
	for {
		reqURL := baseURL
		if pageToken != "" {
			q := url.Values{}
			q.Set("pageToken", pageToken)
			reqURL += "?" + q.Encode()
		}

		var resp aggregatedInstancesResponse
		if err := c.doJSON(ctx, key, http.MethodGet, reqURL, nil, &resp); err != nil {
			return nil, err
		}

		for _, scoped := range resp.Items {
			for _, raw := range scoped.Instances {
				info := c.buildInstanceInfo(ctx, key, raw)
				out = append(out, info)
			}
		}

		if resp.NextPageToken == "" {
			break
		}
		pageToken = resp.NextPageToken
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Zone != out[j].Zone {
			return out[i].Zone < out[j].Zone
		}
		return out[i].Name < out[j].Name
	})

	return out, nil
}

// GetInstance fetches a single Compute Engine instance by zone and name.
func (c *Client) GetInstance(ctx context.Context, key ServiceAccountKey, zone, name string) (*InstanceInfo, error) {
	if strings.TrimSpace(key.ProjectID) == "" {
		return nil, errors.New("gcp project_id is required")
	}
	z := lastPathSegment(zone)
	n := strings.TrimSpace(name)
	if z == "" || n == "" {
		return nil, errors.New("zone and instance name are required")
	}

	computeBase, _ := c.getBaseURLs()
	reqURL := fmt.Sprintf(
		"%s/projects/%s/zones/%s/instances/%s",
		computeBase,
		url.PathEscape(key.ProjectID),
		url.PathEscape(z),
		url.PathEscape(n),
	)

	var raw rawInstance
	if err := c.doJSON(ctx, key, http.MethodGet, reqURL, nil, &raw); err != nil {
		return nil, err
	}

	info := c.buildInstanceInfo(ctx, key, raw)
	if info.Zone == "" {
		info.Zone = z
		info.Region = RegionFromZone(z)
	}
	return &info, nil
}

// StartInstance starts a stopped Compute Engine VM instance.
func (c *Client) StartInstance(ctx context.Context, key ServiceAccountKey, zone, name string) error {
	return c.instanceAction(ctx, key, zone, name, "start")
}

// StopInstance stops a running Compute Engine VM instance.
func (c *Client) StopInstance(ctx context.Context, key ServiceAccountKey, zone, name string) error {
	return c.instanceAction(ctx, key, zone, name, "stop")
}

func (c *Client) instanceAction(ctx context.Context, key ServiceAccountKey, zone, name, action string) error {
	if strings.TrimSpace(key.ProjectID) == "" {
		return errors.New("gcp project_id is required")
	}
	z := lastPathSegment(zone)
	n := strings.TrimSpace(name)
	if z == "" || n == "" {
		return errors.New("zone and instance name are required")
	}

	computeBase, _ := c.getBaseURLs()
	reqURL := fmt.Sprintf(
		"%s/projects/%s/zones/%s/instances/%s/%s",
		computeBase,
		url.PathEscape(key.ProjectID),
		url.PathEscape(z),
		url.PathEscape(n),
		action,
	)
	return c.doJSON(ctx, key, http.MethodPost, reqURL, nil, nil)
}

func (c *Client) buildInstanceInfo(ctx context.Context, key ServiceAccountKey, raw rawInstance) InstanceInfo {
	zone := lastPathSegment(raw.Zone)
	machineType := lastPathSegment(raw.MachineType)

	var privateIPs []string
	var publicIPs []string
	networkTier := ""

	for _, nic := range raw.NetworkInterfaces {
		if ip := strings.TrimSpace(nic.NetworkIP); ip != "" {
			privateIPs = append(privateIPs, ip)
		}
		for _, ac := range nic.AccessConfigs {
			if nat := strings.TrimSpace(ac.NatIP); nat != "" {
				publicIPs = append(publicIPs, nat)
			}
			if networkTier == "" && strings.TrimSpace(ac.NetworkTier) != "" {
				networkTier = strings.TrimSpace(ac.NetworkTier)
			}
		}
	}

	osName := extractOSName(raw)
	cpu, memMB := c.resolveMachineType(ctx, key, zone, machineType)

	return InstanceInfo{
		NumericID:   parseFlexID(raw.ID),
		Name:        raw.Name,
		ProjectID:   key.ProjectID,
		Zone:        zone,
		Region:      RegionFromZone(zone),
		Status:      NormalizeStatus(raw.Status),
		RawStatus:   raw.Status,
		MachineType: machineType,
		CPU:         cpu,
		MemoryMB:    memMB,
		OSName:      osName,
		NetworkTier: networkTier,
		PublicIPs:   publicIPs,
		PrivateIPs:  privateIPs,
	}
}

func parseFlexID(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	return trimmed
}

func extractOSName(raw rawInstance) string {
	if len(raw.Disks) == 0 {
		return ""
	}
	disk := raw.Disks[0]
	if len(disk.Licenses) > 0 {
		if seg := lastPathSegment(disk.Licenses[0]); seg != "" {
			return seg
		}
	}
	if disk.Source != "" {
		return lastPathSegment(disk.Source)
	}
	return ""
}

type machineTypeResponse struct {
	GuestCPUs int `json:"guestCpus"`
	MemoryMB  int `json:"memoryMb"`
}

func (c *Client) resolveMachineType(ctx context.Context, key ServiceAccountKey, zone, machineType string) (int, int) {
	if machineType == "" {
		return 0, 0
	}
	if spec, ok := lookupBuiltinMachineType(machineType); ok {
		return spec.cpu, spec.memoryMB
	}
	if zone == "" {
		return 0, 0
	}

	cacheKey := key.ProjectID + "|" + zone + "|" + machineType
	c.mtMu.RLock()
	if spec, ok := c.machineTypeCache[cacheKey]; ok {
		c.mtMu.RUnlock()
		return spec.cpu, spec.memoryMB
	}
	c.mtMu.RUnlock()

	computeBase, _ := c.getBaseURLs()
	reqURL := fmt.Sprintf(
		"%s/projects/%s/zones/%s/machineTypes/%s",
		computeBase,
		url.PathEscape(key.ProjectID),
		url.PathEscape(zone),
		url.PathEscape(machineType),
	)

	var resp machineTypeResponse
	if err := c.doJSON(ctx, key, http.MethodGet, reqURL, nil, &resp); err != nil {
		return 0, 0
	}

	spec := machineTypeSpec{
		cpu:      resp.GuestCPUs,
		memoryMB: resp.MemoryMB,
	}
	c.mtMu.Lock()
	c.machineTypeCache[cacheKey] = spec
	c.mtMu.Unlock()

	return spec.cpu, spec.memoryMB
}

func lookupBuiltinMachineType(machineType string) (machineTypeSpec, bool) {
	mt := strings.ToLower(strings.TrimSpace(machineType))
	switch mt {
	case "f1-micro":
		return machineTypeSpec{cpu: 1, memoryMB: 614}, true
	case "g1-small":
		return machineTypeSpec{cpu: 1, memoryMB: 1740}, true
	case "e2-micro":
		return machineTypeSpec{cpu: 2, memoryMB: 1024}, true
	case "e2-small":
		return machineTypeSpec{cpu: 2, memoryMB: 2048}, true
	case "e2-medium":
		return machineTypeSpec{cpu: 2, memoryMB: 4096}, true
	case "n1-megamem-96":
		return machineTypeSpec{cpu: 96, memoryMB: 1468006}, true
	case "n1-ultramem-40":
		return machineTypeSpec{cpu: 40, memoryMB: 984064}, true
	case "n1-ultramem-80":
		return machineTypeSpec{cpu: 80, memoryMB: 1968128}, true
	case "n1-ultramem-160":
		return machineTypeSpec{cpu: 160, memoryMB: 3936256}, true
	}

	// Custom machine types: custom-VCPU-MEM, e2-custom-VCPU-MEM, n2-custom-VCPU-MEM, etc.
	// Also supports optional -ext suffix (e.g. custom-4-16384-ext) and e2-custom-{micro,small,medium}-MEM.
	if spec, ok := parseCustomMachineType(mt); ok {
		return spec, true
	}

	parts := strings.Split(mt, "-")
	if len(parts) != 3 {
		return machineTypeSpec{}, false
	}
	family, series, countStr := parts[0], parts[1], parts[2]
	vcpu, err := strconv.Atoi(countStr)
	if err != nil || vcpu <= 0 {
		return machineTypeSpec{}, false
	}

	switch family {
	case "e2", "n2", "n2d":
		switch series {
		case "standard":
			return machineTypeSpec{cpu: vcpu, memoryMB: vcpu * 4096}, true
		case "highmem":
			return machineTypeSpec{cpu: vcpu, memoryMB: vcpu * 8192}, true
		case "highcpu":
			return machineTypeSpec{cpu: vcpu, memoryMB: vcpu * 1024}, true
		}
	case "n1":
		switch series {
		case "standard":
			return machineTypeSpec{cpu: vcpu, memoryMB: vcpu * 3840}, true
		case "highmem":
			return machineTypeSpec{cpu: vcpu, memoryMB: vcpu * 6656}, true
		case "highcpu":
			return machineTypeSpec{cpu: vcpu, memoryMB: int(math.Round(float64(vcpu) * 0.9 * 1024))}, true
		}
	case "c2", "t2d":
		if series == "standard" {
			return machineTypeSpec{cpu: vcpu, memoryMB: vcpu * 4096}, true
		}
	case "c3":
		switch series {
		case "standard":
			return machineTypeSpec{cpu: vcpu, memoryMB: vcpu * 4096}, true
		case "highmem":
			return machineTypeSpec{cpu: vcpu, memoryMB: vcpu * 8192}, true
		case "highcpu":
			return machineTypeSpec{cpu: vcpu, memoryMB: vcpu * 2048}, true
		}
	}

	return machineTypeSpec{}, false
}

func parseCustomMachineType(mt string) (machineTypeSpec, bool) {
	trimmed := strings.TrimSuffix(mt, "-ext")
	idx := strings.Index(trimmed, "custom-")
	if idx < 0 {
		return machineTypeSpec{}, false
	}
	if idx > 0 && trimmed[idx-1] != '-' {
		return machineTypeSpec{}, false
	}
	rest := trimmed[idx+len("custom-"):]
	parts := strings.Split(rest, "-")
	if len(parts) != 2 {
		return machineTypeSpec{}, false
	}

	memMB, err := strconv.Atoi(parts[1])
	if err != nil || memMB <= 0 {
		return machineTypeSpec{}, false
	}

	var vcpu int
	switch parts[0] {
	case "micro", "small", "medium":
		vcpu = 2
	default:
		vcpu, err = strconv.Atoi(parts[0])
		if err != nil || vcpu <= 0 {
			return machineTypeSpec{}, false
		}
	}
	return machineTypeSpec{cpu: vcpu, memoryMB: memMB}, true
}
