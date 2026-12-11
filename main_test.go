package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
)

type fakeFileInfo struct {
	name string
	dev  uint64
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() os.FileMode  { return os.ModeDir | 0755 }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return true }
func (f fakeFileInfo) Sys() any           { return &syscall.Stat_t{Dev: f.dev} }

func TestLoadAgentConfigDefaultsAndOverrides(t *testing.T) {
	t.Setenv("AMAHANE_AGENT_BACKEND_URL", "https://staging.amahane.love/")
	t.Setenv("AMAHANE_AGENT_NODE_CODE", "node-1")
	t.Setenv("AMAHANE_AGENT_TOKEN", "amh_node_secret")
	t.Setenv("AMAHANE_AGENT_INTERVAL", "")
	t.Setenv("AMAHANE_AGENT_STORAGE_PATHS", "")
	t.Setenv("AMAHANE_AGENT_DOCKER_SOCKET", "")

	cfg, err := loadAgentConfig()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.BackendURL != "https://staging.amahane.love" {
		t.Fatalf("backend url = %q", cfg.BackendURL)
	}
	if cfg.Interval != 60*time.Second {
		t.Fatalf("default interval = %s, want 60s", cfg.Interval)
	}
	if cfg.DockerSocket != defaultDockerSock {
		t.Fatalf("docker socket = %q, want %q", cfg.DockerSocket, defaultDockerSock)
	}

	t.Setenv("AMAHANE_AGENT_INTERVAL", "2m")
	t.Setenv("AMAHANE_AGENT_STORAGE_PATHS", "/, /var/lib/pterodactyl/, /, /srv")
	t.Setenv("AMAHANE_AGENT_DOCKER_SOCKET", "off")
	cfg, err = loadAgentConfig()
	if err != nil {
		t.Fatalf("unexpected override error: %v", err)
	}
	if cfg.Interval != 2*time.Minute {
		t.Fatalf("override interval = %s, want 2m", cfg.Interval)
	}
	wantPaths := []string{"/", "/var/lib/pterodactyl", "/srv"}
	if !reflect.DeepEqual(cfg.StoragePaths, wantPaths) {
		t.Fatalf("storage paths = %v, want %v", cfg.StoragePaths, wantPaths)
	}
	if cfg.DockerSocket != "" {
		t.Fatalf("docker socket = %q, want empty", cfg.DockerSocket)
	}

	t.Setenv("AMAHANE_AGENT_INTERVAL", "10s")
	if _, err := loadAgentConfig(); err == nil {
		t.Fatal("expected error for sub-30s interval")
	}
}

func TestCPUTimesPercent(t *testing.T) {
	t1 := cpu.TimesStat{User: 100, System: 50, Idle: 800, Iowait: 50}
	t2 := cpu.TimesStat{User: 120, System: 60, Idle: 860, Iowait: 60}
	// delta total = 100, delta idle+iowait = 70, busy = 30%, iowait = 10%
	cpuPct, iowaitPct, ok := cpuTimesPercent(t1, t2)
	if !ok {
		t.Fatal("expected ok=true")
	}
	if cpuPct != 30.0 {
		t.Fatalf("cpuPct = %.1f, want 30.0", cpuPct)
	}
	if iowaitPct != 10.0 {
		t.Fatalf("iowaitPct = %.1f, want 10.0", iowaitPct)
	}
}

func TestCollectStorageMetricsDeduplicatesSameFilesystemByDefault(t *testing.T) {
	statFn := func(path string) (os.FileInfo, error) {
		switch path {
		case "/":
			return fakeFileInfo{name: "/", dev: 100}, nil
		case "/var/lib/pterodactyl":
			return fakeFileInfo{name: "pterodactyl", dev: 100}, nil
		case "/var/lib/pterodactyl/volumes":
			return fakeFileInfo{name: "volumes", dev: 200}, nil
		default:
			return nil, os.ErrNotExist
		}
	}
	usageFn := func(path string) (*disk.UsageStat, error) {
		if path == "/var/lib/pterodactyl/volumes" {
			return &disk.UsageStat{
				Path:              path,
				Total:             1000,
				Used:              400,
				Free:              600,
				InodesTotal:       100,
				InodesUsed:        25,
				InodesUsedPercent: 25.0,
			}, nil
		}
		return &disk.UsageStat{
			Path:              path,
			Total:             500,
			Used:              100,
			Free:              400,
			InodesTotal:       50,
			InodesUsed:        10,
			InodesUsedPercent: 20.0,
		}, nil
	}

	metrics := collectStorageMetrics(nil, statFn, usageFn)
	if len(metrics) != 2 {
		t.Fatalf("len(metrics) = %d, want 2: %+v", len(metrics), metrics)
	}
	if metrics[0].Path != "/" || metrics[0].FilesystemID != "dev:100" {
		t.Fatalf("metrics[0] = %+v", metrics[0])
	}
	if metrics[1].Path != "/var/lib/pterodactyl/volumes" || metrics[1].FilesystemID != "dev:200" {
		t.Fatalf("metrics[1] = %+v", metrics[1])
	}
	if metrics[1].InodePercent != 25.0 || metrics[1].AvailableBytes != 600 {
		t.Fatalf("metrics[1] values = %+v", metrics[1])
	}
}

func TestCollectStorageMetricsConfiguredPaths(t *testing.T) {
	statFn := func(path string) (os.FileInfo, error) {
		if path == "/missing" {
			return nil, os.ErrNotExist
		}
		return fakeFileInfo{name: path, dev: 100}, nil
	}
	usageFn := func(path string) (*disk.UsageStat, error) {
		if path == "/broken" {
			return nil, errors.New("io error")
		}
		return &disk.UsageStat{Path: path, Total: 2000, Used: 500, Free: 1500}, nil
	}
	metrics := collectStorageMetrics([]string{"/", "/missing", "/broken", "/srv"}, statFn, usageFn)
	if len(metrics) != 2 {
		t.Fatalf("len(metrics) = %d, want 2", len(metrics))
	}
	if metrics[0].Path != "/" || metrics[1].Path != "/srv" {
		t.Fatalf("paths = %q, %q", metrics[0].Path, metrics[1].Path)
	}
}

func TestFetchDockerInfoCounts(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"Containers":0,"ContainersRunning":0}`))
	}))
	defer server.Close()

	total, running, ok := fetchDockerInfoCounts(server.Client(), server.URL)
	if !ok || total != 0 || running != 0 {
		t.Fatalf("got (%d, %d, %v), want (0, 0, true)", total, running, ok)
	}

	unavailable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer unavailable.Close()

	if _, _, ok := fetchDockerInfoCounts(unavailable.Client(), unavailable.URL); ok {
		t.Fatal("expected ok=false on 500")
	}
}

func TestSnapshotJSONContract(t *testing.T) {
	total, running := 3, 2
	snap := agentSnapshot{
		AgentVersion:          AgentVersion,
		UptimeSec:             1234,
		CPUPercent:            12.5,
		RAMUsedBytes:          100,
		RAMTotalBytes:         200,
		DiskUsedBytes:         300,
		DiskTotalBytes:        400,
		Load1:                 0.5,
		IntervalSec:           60,
		RAMAvailableBytes:     100,
		SwapUsedBytes:         10,
		SwapTotalBytes:        100,
		CPUIOwaitPercent:      1.2,
		RootInodesUsed:        10,
		RootInodesTotal:       100,
		ContainerCount:        &total,
		ContainerRunningCount: &running,
		StorageMetrics: []storageMetric{{
			Path: "/", FilesystemID: "dev:1", UsedBytes: 300, TotalBytes: 400, AvailableBytes: 100,
		}},
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, key := range []string{
		"agentVersion", "uptimeSec", "cpuPercent", "ramUsedBytes", "ramTotalBytes",
		"diskUsedBytes", "diskTotalBytes", "load1", "intervalSec", "ramAvailableBytes",
		"swapUsedBytes", "swapTotalBytes", "cpuIowaitPercent", "rootInodesUsed",
		"rootInodesTotal", "containerCount", "containerRunningCount", "storageMetrics",
	} {
		if _, exists := decoded[key]; !exists {
			t.Fatalf("missing key %q in payload: %s", key, raw)
		}
	}
}
