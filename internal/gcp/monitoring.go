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
	"time"
)

const (
	bytesPerGiB        = 1024 * 1024 * 1024
	monitoringCacheTTL = 2 * time.Minute
	egressMetricFilter = `metric.type = "compute.googleapis.com/instance/network/sent_bytes_count" AND resource.type = "gce_instance"`
)

// RegionTraffic summarizes outbound network traffic for one GCP region.
type RegionTraffic struct {
	Region       string  `json:"region"`
	TrafficBytes int64   `json:"traffic_bytes"`
	TrafficGB    float64 `json:"traffic_gb"`
}

// EgressSummary holds monthly VM egress traffic aggregated by region and instance.
type EgressSummary struct {
	ProjectID       string           `json:"project_id"`
	TotalBytes      int64            `json:"total_bytes"`
	TotalGB         float64          `json:"total_gb"`
	Regions         []RegionTraffic  `json:"regions"`
	ByRegionBytes   map[string]int64 `json:"by_region_bytes"`
	ByInstanceBytes map[string]int64 `json:"by_instance_bytes"`
	MonthStart      time.Time        `json:"month_start"`
	FetchedAt       time.Time        `json:"fetched_at"`
}

type cachedEgress struct {
	summary    *EgressSummary
	monthStart time.Time
	cachedAt   time.Time
}

// PacificMonthStart returns the start of the current billing month (00:00:00 on the 1st)
// in US Pacific time (America/Los_Angeles). Falls back to exact US Pacific DST rules
// when tzdata is unavailable.
func PacificMonthStart(now time.Time) time.Time {
	if loc, err := time.LoadLocation("America/Los_Angeles"); err == nil {
		local := now.In(loc)
		return time.Date(local.Year(), local.Month(), 1, 0, 0, 0, 0, loc)
	}
	return pacificMonthStartFallback(now)
}

func pacificMonthStartFallback(now time.Time) time.Time {
	nowName, nowOffset := pacificOffsetAtUTC(now)
	nowLoc := time.FixedZone(nowName, nowOffset)
	localNow := now.In(nowLoc)

	// Determine the Pacific offset at the 1st of that month at 00:00:00 local time.
	// Using 08:00 UTC on the 1st reliably falls before 09:00 UTC on the 1st Sunday in November
	// (DST end) and well before the 2nd Sunday in March (DST start).
	probeUTC := time.Date(localNow.Year(), localNow.Month(), 1, 8, 0, 0, 0, time.UTC)
	startName, startOffset := pacificOffsetAtUTC(probeUTC)
	startLoc := time.FixedZone(startName, startOffset)
	return time.Date(localNow.Year(), localNow.Month(), 1, 0, 0, 0, 0, startLoc)
}

func pacificOffsetAtUTC(t time.Time) (string, int) {
	utc := t.UTC()
	year := utc.Year()
	dstStartUTC := nthWeekdayOfMonthUTC(year, time.March, time.Sunday, 2, 10)  // 02:00 PST = 10:00 UTC
	dstEndUTC := nthWeekdayOfMonthUTC(year, time.November, time.Sunday, 1, 9) // 02:00 PDT = 09:00 UTC

	if !utc.Before(dstStartUTC) && utc.Before(dstEndUTC) {
		return "PDT", -7 * 3600
	}
	return "PST", -8 * 3600
}

func nthWeekdayOfMonthUTC(year int, month time.Month, weekday time.Weekday, nth int, hourUTC int) time.Time {
	first := time.Date(year, month, 1, hourUTC, 0, 0, 0, time.UTC)
	offsetDays := (int(weekday) - int(first.Weekday()) + 7) % 7
	day := 1 + offsetDays + (nth-1)*7
	return time.Date(year, month, day, hourUTC, 0, 0, 0, time.UTC)
}

type listTimeSeriesResponse struct {
	TimeSeries []struct {
		Resource struct {
			Type   string            `json:"type"`
			Labels map[string]string `json:"labels"`
		} `json:"resource"`
		Points []struct {
			Value struct {
				Int64Value  json.RawMessage `json:"int64Value"`
				DoubleValue *float64        `json:"doubleValue"`
			} `json:"value"`
		} `json:"points"`
	} `json:"timeSeries"`
	NextPageToken string `json:"nextPageToken"`
}

// FetchMonthlyEgress queries Cloud Monitoring for month-to-date GCE VM egress traffic,
// caching results for 2 minutes unless bypassCache is true.
func (c *Client) FetchMonthlyEgress(ctx context.Context, key ServiceAccountKey, now time.Time, bypassCache bool) (*EgressSummary, error) {
	if strings.TrimSpace(key.ProjectID) == "" {
		return nil, errors.New("gcp project_id is required")
	}
	if now.IsZero() {
		now = time.Now()
	}

	monthStart := PacificMonthStart(now)
	cacheKey := strings.TrimSpace(key.ProjectID) + "|" + strings.TrimSpace(key.ClientEmail)

	if !bypassCache {
		c.egressMu.RLock()
		if entry, ok := c.egressCache[cacheKey]; ok &&
			entry.monthStart.Equal(monthStart) &&
			time.Since(entry.cachedAt) < monitoringCacheTTL {
			cloned := cloneEgressSummary(entry.summary)
			c.egressMu.RUnlock()
			return cloned, nil
		}
		c.egressMu.RUnlock()
	}

	_, monitoringBase := c.getBaseURLs()
	baseURL := fmt.Sprintf("%s/projects/%s/timeSeries", monitoringBase, url.PathEscape(key.ProjectID))

	byInstance := make(map[string]int64)
	byRegion := make(map[string]int64)
	var totalBytes int64

	pageToken := ""
	for {
		q := url.Values{}
		q.Set("filter", egressMetricFilter)
		q.Set("interval.startTime", monthStart.UTC().Format(time.RFC3339))
		q.Set("interval.endTime", now.UTC().Format(time.RFC3339))
		q.Set("aggregation.alignmentPeriod", "86400s")
		q.Set("aggregation.perSeriesAligner", "ALIGN_SUM")
		q.Set("aggregation.crossSeriesReducer", "REDUCE_SUM")
		q.Add("aggregation.groupByFields", "resource.label.instance_id")
		q.Add("aggregation.groupByFields", "resource.label.zone")
		if pageToken != "" {
			q.Set("pageToken", pageToken)
		}

		reqURL := baseURL + "?" + q.Encode()
		var resp listTimeSeriesResponse
		if err := c.doJSON(ctx, key, http.MethodGet, reqURL, nil, &resp); err != nil {
			return nil, err
		}

		for _, ts := range resp.TimeSeries {
			var seriesBytes int64
			for _, pt := range ts.Points {
				val, err := parsePointBytes(pt.Value.Int64Value, pt.Value.DoubleValue)
				if err != nil {
					return nil, err
				}
				seriesBytes += val
			}

			instanceID := strings.TrimSpace(ts.Resource.Labels["instance_id"])
			zone := strings.TrimSpace(ts.Resource.Labels["zone"])
			region := RegionFromZone(zone)

			if instanceID != "" {
				byInstance[instanceID] += seriesBytes
			}
			if region != "" {
				byRegion[region] += seriesBytes
			}
			totalBytes += seriesBytes
		}

		if resp.NextPageToken == "" {
			break
		}
		pageToken = resp.NextPageToken
	}

	regions := make([]RegionTraffic, 0, len(byRegion))
	for region, b := range byRegion {
		regions = append(regions, RegionTraffic{
			Region:       region,
			TrafficBytes: b,
			TrafficGB:    bytesToGiB(b),
		})
	}
	sort.Slice(regions, func(i, j int) bool {
		if regions[i].TrafficBytes != regions[j].TrafficBytes {
			return regions[i].TrafficBytes > regions[j].TrafficBytes
		}
		return regions[i].Region < regions[j].Region
	})

	summary := &EgressSummary{
		ProjectID:       key.ProjectID,
		TotalBytes:      totalBytes,
		TotalGB:         bytesToGiB(totalBytes),
		Regions:         regions,
		ByRegionBytes:   byRegion,
		ByInstanceBytes: byInstance,
		MonthStart:      monthStart,
		FetchedAt:       time.Now(),
	}

	c.egressMu.Lock()
	c.egressCache[cacheKey] = cachedEgress{
		summary:    cloneEgressSummary(summary),
		monthStart: monthStart,
		cachedAt:   time.Now(),
	}
	c.egressMu.Unlock()

	return summary, nil
}

func parsePointBytes(int64Raw json.RawMessage, doubleVal *float64) (int64, error) {
	trimmed := strings.TrimSpace(string(int64Raw))
	if trimmed != "" && trimmed != "null" {
		var strVal string
		if err := json.Unmarshal(int64Raw, &strVal); err == nil {
			strVal = strings.TrimSpace(strVal)
			if strVal != "" {
				if v, err := strconv.ParseInt(strVal, 10, 64); err == nil {
					return v, nil
				}
				if f, err := strconv.ParseFloat(strVal, 64); err == nil {
					return int64(math.Round(f)), nil
				}
				return 0, fmt.Errorf("invalid monitoring int64Value %q", strVal)
			}
		} else {
			var numVal int64
			if err := json.Unmarshal(int64Raw, &numVal); err == nil {
				return numVal, nil
			}
			var floatVal float64
			if err := json.Unmarshal(int64Raw, &floatVal); err == nil {
				return int64(math.Round(floatVal)), nil
			}
			return 0, fmt.Errorf("invalid monitoring int64Value %s", trimmed)
		}
	}

	if doubleVal != nil {
		return int64(math.Round(*doubleVal)), nil
	}
	return 0, nil
}

func bytesToGiB(b int64) float64 {
	return float64(b) / float64(bytesPerGiB)
}

func cloneEgressSummary(src *EgressSummary) *EgressSummary {
	if src == nil {
		return nil
	}
	regions := make([]RegionTraffic, len(src.Regions))
	copy(regions, src.Regions)

	byRegion := make(map[string]int64, len(src.ByRegionBytes))
	for k, v := range src.ByRegionBytes {
		byRegion[k] = v
	}

	byInstance := make(map[string]int64, len(src.ByInstanceBytes))
	for k, v := range src.ByInstanceBytes {
		byInstance[k] = v
	}

	return &EgressSummary{
		ProjectID:       src.ProjectID,
		TotalBytes:      src.TotalBytes,
		TotalGB:         src.TotalGB,
		Regions:         regions,
		ByRegionBytes:   byRegion,
		ByInstanceBytes: byInstance,
		MonthStart:      src.MonthStart,
		FetchedAt:       src.FetchedAt,
	}
}
