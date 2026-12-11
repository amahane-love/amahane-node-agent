package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
)

const (
	AgentVersion       = "1.2.0"
	defaultInterval    = 60 * time.Second
	defaultDockerSock  = "/var/run/docker.sock"
	maxStoragePaths    = 16
	dockerQueryTimeout = 2 * time.Second
)

var defaultExtraStoragePaths = []string{
	"/var/lib/pterodactyl",
	"/var/lib/pterodactyl/volumes",
	"/srv",
}

type agentConfig struct {
	BackendURL   string
	NodeCode     string
	Token        string
	Interval     time.Duration
	StoragePaths []string
	DockerSocket string
}

type storageMetric struct {
	Path           string  `json:"path"`
	FilesystemID   string  `json:"filesystemId,omitempty"`
	UsedBytes      int64   `json:"usedBytes"`
	TotalBytes     int64   `json:"totalBytes"`
	AvailableBytes int64   `json:"availableBytes"`
	InodesUsed     int64   `json:"inodesUsed,omitempty"`
	InodesTotal    int64   `json:"inodesTotal,omitempty"`
	InodePercent   float64 `json:"inodePercent,omitempty"`
}

type agentSnapshot struct {
	AgentVersion          string          `json:"agentVersion"`
	UptimeSec             int64           `json:"uptimeSec"`
	CPUPercent            float64         `json:"cpuPercent"`
	RAMUsedBytes          int64           `json:"ramUsedBytes"`
	RAMTotalBytes         int64           `json:"ramTotalBytes"`
	DiskUsedBytes         int64           `json:"diskUsedBytes"`
	DiskTotalBytes        int64           `json:"diskTotalBytes"`
	Load1                 float64         `json:"load1"`
	IntervalSec           int             `json:"intervalSec,omitempty"`
	RAMAvailableBytes     int64           `json:"ramAvailableBytes,omitempty"`
	SwapUsedBytes         int64           `json:"swapUsedBytes,omitempty"`
	SwapTotalBytes        int64           `json:"swapTotalBytes,omitempty"`
	CPUIOwaitPercent      float64         `json:"cpuIowaitPercent,omitempty"`
	RootInodesUsed        int64           `json:"rootInodesUsed,omitempty"`
	RootInodesTotal       int64           `json:"rootInodesTotal,omitempty"`
	ContainerCount        *int            `json:"containerCount,omitempty"`
	ContainerRunningCount *int            `json:"containerRunningCount,omitempty"`
	StorageMetrics        []storageMetric `json:"storageMetrics,omitempty"`
}

func loadAgentConfig() (agentConfig, error) {
	config := agentConfig{
		BackendURL:   strings.TrimRight(strings.TrimSpace(os.Getenv("AMAHANE_AGENT_BACKEND_URL")), "/"),
		NodeCode:     strings.TrimSpace(os.Getenv("AMAHANE_AGENT_NODE_CODE")),
		Token:        strings.TrimSpace(os.Getenv("AMAHANE_AGENT_TOKEN")),
		Interval:     defaultInterval,
		StoragePaths: parseStoragePaths(os.Getenv("AMAHANE_AGENT_STORAGE_PATHS")),
		DockerSocket: defaultDockerSock,
	}
	if raw := strings.TrimSpace(os.Getenv("AMAHANE_AGENT_DOCKER_SOCKET")); raw != "" {
		switch strings.ToLower(raw) {
		case "none", "off", "disabled":
			config.DockerSocket = ""
		default:
			config.DockerSocket = raw
		}
	}
	if raw := strings.TrimSpace(os.Getenv("AMAHANE_AGENT_INTERVAL")); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil || parsed < 30*time.Second || parsed > time.Hour {
			return config, fmt.Errorf("AMAHANE_AGENT_INTERVAL must be between 30s and 1h")
		}
		config.Interval = parsed
	}
	if config.BackendURL == "" || !strings.HasPrefix(config.BackendURL, "https://") {
		return config, fmt.Errorf("AMAHANE_AGENT_BACKEND_URL must be an https:// backend address")
	}
	if config.NodeCode == "" || config.Token == "" {
		return config, fmt.Errorf("AMAHANE_AGENT_NODE_CODE and AMAHANE_AGENT_TOKEN are required")
	}
	return config, nil
}

func parseStoragePaths(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	seen := make(map[string]bool)
	var paths []string
	for _, item := range strings.Split(raw, ",") {
		cleaned := strings.TrimSpace(item)
		if cleaned == "" {
			continue
		}
		cleaned = filepath.Clean(cleaned)
		if seen[cleaned] {
			continue
		}
		seen[cleaned] = true
		paths = append(paths, cleaned)
		if len(paths) == maxStoragePaths {
			break
		}
	}
	return paths
}

func collectSnapshot(config agentConfig) (agentSnapshot, error) {
	snapshot := agentSnapshot{
		AgentVersion: AgentVersion,
		IntervalSec:  int(config.Interval.Seconds()),
	}
	if info, err := host.Info(); err == nil {
		snapshot.UptimeSec = int64(info.Uptime)
	}
	if averages, err := load.Avg(); err == nil {
		snapshot.Load1 = averages.Load1
	}
	if cpuPct, iowaitPct, ok := sampleCPU(time.Second); ok {
		snapshot.CPUPercent = cpuPct
		snapshot.CPUIOwaitPercent = iowaitPct
	}
	if memory, err := mem.VirtualMemory(); err == nil {
		snapshot.RAMUsedBytes = int64(memory.Used)
		snapshot.RAMTotalBytes = int64(memory.Total)
		snapshot.RAMAvailableBytes = int64(memory.Available)
	}
	if swap, err := mem.SwapMemory(); err == nil {
		snapshot.SwapUsedBytes = int64(swap.Used)
		snapshot.SwapTotalBytes = int64(swap.Total)
	}
	if usage, err := disk.Usage("/"); err == nil {
		snapshot.DiskUsedBytes = int64(usage.Used)
		snapshot.DiskTotalBytes = int64(usage.Total)
		snapshot.RootInodesUsed = int64(usage.InodesUsed)
		snapshot.RootInodesTotal = int64(usage.InodesTotal)
	}
	snapshot.StorageMetrics = collectStorageMetrics(config.StoragePaths, os.Stat, disk.Usage)
	if total, running, ok := collectDockerCounts(config.DockerSocket); ok {
		snapshot.ContainerCount = &total
		snapshot.ContainerRunningCount = &running
	}
	return snapshot, nil
}

func sampleCPU(window time.Duration) (cpuPct, iowaitPct float64, ok bool) {
	before, err := cpu.Times(false)
	if err != nil || len(before) == 0 {
		return 0, 0, false
	}
	time.Sleep(window)
	after, err := cpu.Times(false)
	if err != nil || len(after) == 0 {
		return 0, 0, false
	}
	return cpuTimesPercent(before[0], after[0])
}

func cpuTimesPercent(t1, t2 cpu.TimesStat) (cpuPct, iowaitPct float64, ok bool) {
	total1 := linuxCPUTotal(t1)
	total2 := linuxCPUTotal(t2)
	deltaTotal := total2 - total1
	if deltaTotal <= 0 {
		return 0, 0, false
	}
	deltaIdle := (t2.Idle - t1.Idle) + (t2.Iowait - t1.Iowait)
	if deltaIdle < 0 {
		deltaIdle = 0
	}
	deltaIOwait := t2.Iowait - t1.Iowait
	if deltaIOwait < 0 {
		deltaIOwait = 0
	}
	return roundPercent((deltaTotal - deltaIdle) / deltaTotal * 100),
		roundPercent(deltaIOwait / deltaTotal * 100),
		true
}

func linuxCPUTotal(t cpu.TimesStat) float64 {
	return t.User + t.Nice + t.System + t.Idle + t.Iowait + t.Irq + t.Softirq + t.Steal
}

type statFunc func(string) (os.FileInfo, error)
type diskUsageFunc func(string) (*disk.UsageStat, error)

func collectStorageMetrics(configured []string, statFn statFunc, usageFn diskUsageFunc) []storageMetric {
	if len(configured) > 0 {
		var metrics []storageMetric
		for _, path := range configured {
			if _, err := statFn(path); err != nil {
				continue
			}
			usage, err := usageFn(path)
			if err != nil || usage == nil || usage.Total == 0 {
				continue
			}
			info, _ := statFn(path)
			metrics = append(metrics, buildStorageMetric(path, filesystemIDFromInfo(info), usage))
			if len(metrics) == maxStoragePaths {
				break
			}
		}
		return metrics
	}

	var metrics []storageMetric
	seenFS := make(map[string]bool)
	candidates := append([]string{"/"}, defaultExtraStoragePaths...)
	for _, path := range candidates {
		info, err := statFn(path)
		if err != nil {
			continue
		}
		fsID := filesystemIDFromInfo(info)
		if fsID != "" && seenFS[fsID] {
			continue
		}
		usage, err := usageFn(path)
		if err != nil || usage == nil || usage.Total == 0 {
			continue
		}
		if fsID != "" {
			seenFS[fsID] = true
		}
		metrics = append(metrics, buildStorageMetric(path, fsID, usage))
		if len(metrics) == maxStoragePaths {
			break
		}
	}
	return metrics
}

func buildStorageMetric(path, fsID string, usage *disk.UsageStat) storageMetric {
	total := int64(usage.Total)
	used := int64(usage.Used)
	if used < 0 {
		used = 0
	}
	if used > total {
		used = total
	}
	avail := int64(usage.Free)
	if avail < 0 {
		avail = 0
	}
	if avail > total {
		avail = total
	}
	inodesTotal := int64(usage.InodesTotal)
	inodesUsed := int64(usage.InodesUsed)
	if inodesUsed < 0 {
		inodesUsed = 0
	}
	if inodesTotal > 0 && inodesUsed > inodesTotal {
		inodesUsed = inodesTotal
	}
	return storageMetric{
		Path:           path,
		FilesystemID:   fsID,
		UsedBytes:      used,
		TotalBytes:     total,
		AvailableBytes: avail,
		InodesUsed:     inodesUsed,
		InodesTotal:    inodesTotal,
		InodePercent:   roundPercent(usage.InodesUsedPercent),
	}
}

func filesystemIDFromInfo(info os.FileInfo) string {
	if info == nil {
		return ""
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return "dev:" + strconv.FormatUint(uint64(st.Dev), 10)
	}
	return ""
}

func collectDockerCounts(socketPath string) (total, running int, ok bool) {
	if socketPath == "" {
		return 0, 0, false
	}
	if _, err := os.Stat(socketPath); err != nil {
		return 0, 0, false
	}
	client := &http.Client{
		Timeout: dockerQueryTimeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var dialer net.Dialer
				return dialer.DialContext(ctx, "unix", socketPath)
			},
		},
	}
	return fetchDockerInfoCounts(client, "http://docker/info")
}

func fetchDockerInfoCounts(client *http.Client, endpoint string) (total, running int, ok bool) {
	ctx, cancel := context.WithTimeout(context.Background(), dockerQueryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, 0, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, 0, false
	}
	var info struct {
		Containers        *int `json:"Containers"`
		ContainersRunning *int `json:"ContainersRunning"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&info); err != nil {
		return 0, 0, false
	}
	if info.Containers == nil || info.ContainersRunning == nil {
		return 0, 0, false
	}
	t := *info.Containers
	r := *info.ContainersRunning
	if t < 0 {
		t = 0
	}
	if r < 0 {
		r = 0
	}
	if r > t {
		r = t
	}
	return t, r, true
}

func roundPercent(value float64) float64 {
	if value < 0 {
		return 0
	}
	if value > 100 {
		return 100
	}
	return float64(int(value*10+0.5)) / 10
}

type agentClient struct {
	config agentConfig
	http   *http.Client
}

func (c agentClient) post(path, sessionToken string, payload []byte) (int, []byte, error) {
	request, err := http.NewRequest(http.MethodPost, c.config.BackendURL+path, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	if sessionToken != "" {
		request.Header.Set("Authorization", "Bearer "+sessionToken)
		stamp := strconv.FormatInt(time.Now().Unix(), 10)
		mac := hmac.New(sha256.New, []byte(sessionToken))
		mac.Write([]byte(stamp + "."))
		mac.Write(payload)
		request.Header.Set("X-Amahane-Timestamp", stamp)
		request.Header.Set("X-Amahane-Signature", hex.EncodeToString(mac.Sum(nil)))
	}
	response, err := c.http.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 16<<10))
	return response.StatusCode, body, err
}

func (c agentClient) handshake() (string, error) {
	payload, err := json.Marshal(map[string]string{
		"nodeId":       c.config.NodeCode,
		"token":        c.config.Token,
		"agentVersion": AgentVersion,
	})
	if err != nil {
		return "", err
	}
	status, body, err := c.post("/api/node-agent/hello", "", payload)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("handshake failed: HTTP %d", status)
	}
	var session struct {
		SessionToken string `json:"sessionToken"`
	}
	if err := json.Unmarshal(body, &session); err != nil || session.SessionToken == "" {
		return "", errors.New("handshake response invalid")
	}
	return session.SessionToken, nil
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	config, err := loadAgentConfig()
	if err != nil {
		log.Fatalf("agent config: %v", err)
	}
	client := agentClient{config: config, http: &http.Client{Timeout: 20 * time.Second}}
	log.Printf("agent %s starting for node %q, interval %s", AgentVersion, config.NodeCode, config.Interval)

	sessionToken := ""
	for {
		if sessionToken == "" {
			token, err := client.handshake()
			if err != nil {
				log.Printf("handshake: %v; retry in %s", err, config.Interval)
				time.Sleep(config.Interval)
				continue
			}
			sessionToken = token
			log.Printf("handshake ok")
		}
		snapshot, err := collectSnapshot(config)
		if err != nil {
			log.Printf("collect metrics: %v", err)
			time.Sleep(config.Interval)
			continue
		}
		payload, err := json.Marshal(snapshot)
		if err != nil {
			log.Printf("encode metrics: %v", err)
			time.Sleep(config.Interval)
			continue
		}
		status, _, err := client.post("/api/node-agent/heartbeat", sessionToken, payload)
		if err != nil {
			log.Printf("heartbeat: %v", err)
		} else if status == http.StatusUnauthorized {
			log.Printf("session expired, re-handshaking")
			sessionToken = ""
		} else if status != http.StatusOK {
			log.Printf("heartbeat rejected: HTTP %d", status)
		} else {
			log.Printf("heartbeat ok: cpu %.1f%% (iowait %.1f%%), ram %.1f%%, disk %.1f%%, mounts %d",
				snapshot.CPUPercent,
				snapshot.CPUIOwaitPercent,
				percentOf(snapshot.RAMUsedBytes, snapshot.RAMTotalBytes),
				percentOf(snapshot.DiskUsedBytes, snapshot.DiskTotalBytes),
				len(snapshot.StorageMetrics))
		}
		time.Sleep(config.Interval)
	}
}

func percentOf(used, total int64) float64 {
	if total <= 0 {
		return 0
	}
	return roundPercent(float64(used) / float64(total) * 100)
}
