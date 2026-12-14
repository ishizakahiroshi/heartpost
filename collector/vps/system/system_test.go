package system

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCollectSwap(t *testing.T) {
	dir := t.TempDir()
	meminfo := filepath.Join(dir, "meminfo")
	vmstat := filepath.Join(dir, "vmstat")
	mustWrite(t, meminfo, "MemTotal: 4096000 kB\nSwapTotal: 1024000 kB\nSwapFree: 768000 kB\n")
	mustWrite(t, vmstat, "pswpin 12\npswpout 34\n")

	oldMeminfo, oldVmstat := procMeminfoPath, procVmstatPath
	procMeminfoPath, procVmstatPath = meminfo, vmstat
	defer func() {
		procMeminfoPath, procVmstatPath = oldMeminfo, oldVmstat
	}()

	got, err := collectSwap()
	if err != nil {
		t.Fatalf("collectSwap() error = %v", err)
	}
	if got.TotalKB != 1024000 || got.FreeKB != 768000 || got.UsedKB != 256000 {
		t.Fatalf("unexpected swap sizes: %+v", got)
	}
	if got.UsagePercent != 25 || got.SwapInPages != 12 || got.SwapOutPages != 34 {
		t.Fatalf("unexpected swap counters: %+v", got)
	}
}

func TestCollectDiskIO(t *testing.T) {
	dir := t.TempDir()
	diskstats := filepath.Join(dir, "diskstats")
	mustWrite(t, diskstats, ""+
		"   7       0 loop0 1 0 8 1 0 0 0 0 0 1 1 0 0 0 0 0\n"+
		" 252       0 vda 10 0 20 3 30 0 40 5 0 6 7 0 0 0 0 0\n")

	old := procDiskstatsPath
	procDiskstatsPath = diskstats
	defer func() { procDiskstatsPath = old }()

	got, err := collectDiskIO()
	if err != nil {
		t.Fatalf("collectDiskIO() error = %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("len(collectDiskIO()) = %d, want 1: %+v", len(got), got)
	}
	if got[0].Device != "vda" || got[0].ReadBytes != 20*512 || got[0].WriteBytes != 40*512 {
		t.Fatalf("unexpected disk io: %+v", got[0])
	}
}

func TestCollectOpenFiles(t *testing.T) {
	dir := t.TempDir()
	fileNR := filepath.Join(dir, "file-nr")
	mustWrite(t, fileNR, "1000 250 9999\n")

	old := procFileNRPath
	procFileNRPath = fileNR
	defer func() { procFileNRPath = old }()

	got, err := collectOpenFiles()
	if err != nil {
		t.Fatalf("collectOpenFiles() error = %v", err)
	}
	if got.Allocated != 1000 || got.Unused != 250 || got.Used != 750 || got.Max != 9999 {
		t.Fatalf("unexpected open files: %+v", got)
	}
}

func TestCollectNetworkErrors(t *testing.T) {
	dir := t.TempDir()
	netdev := filepath.Join(dir, "dev")
	mustWrite(t, netdev, ""+
		"Inter-|   Receive                                                |  Transmit\n"+
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"+
		"    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n"+
		"  eth0: 200 2 3 4 0 0 0 0 300 3 5 6 0 0 0 0\n")

	old := procNetDevPath
	procNetDevPath = netdev
	defer func() { procNetDevPath = old }()

	got, err := collectNetworkErrors()
	if err != nil {
		t.Fatalf("collectNetworkErrors() error = %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("len(collectNetworkErrors()) = %d, want 1: %+v", len(got), got)
	}
	if got[0].Interface != "eth0" || got[0].RxErrors != 3 || got[0].RxDropped != 4 || got[0].TxErrors != 5 || got[0].TxDropped != 6 {
		t.Fatalf("unexpected network errors: %+v", got[0])
	}
}

func TestCollectThermal(t *testing.T) {
	dir := t.TempDir()
	for zone, files := range map[string]map[string]string{
		"thermal_zone0":   {"type": "BAT0\n", "temp": "31300\n"},
		"thermal_zone1":   {"type": "x86_pkg_temp\n", "temp": "77000\n"},
		"cooling_device0": {"type": "Processor\n"},
	} {
		zoneDir := filepath.Join(dir, zone)
		if err := os.MkdirAll(zoneDir, 0700); err != nil {
			t.Fatalf("mkdir %s: %v", zoneDir, err)
		}
		for name, body := range files {
			mustWrite(t, filepath.Join(zoneDir, name), body)
		}
	}

	old := thermalRoot
	thermalRoot = dir
	defer func() { thermalRoot = old }()

	got, err := collectThermal()
	if err != nil {
		t.Fatalf("collectThermal() error = %v", err)
	}
	if len(got.Zones) != 2 {
		t.Fatalf("len(zones) = %d, want 2: %+v", len(got.Zones), got.Zones)
	}
	if got.CPUPackageTempC == nil || *got.CPUPackageTempC != 77 {
		t.Fatalf("cpu_package_temp_c = %v, want 77", got.CPUPackageTempC)
	}
	found := false
	for _, z := range got.Zones {
		if z.Type == "BAT0" && z.TempC == 31.3 {
			found = true
		}
	}
	if !found {
		t.Fatalf("BAT0 zone 31.3 not found: %+v", got.Zones)
	}
}

func TestCollectThermalMissingDir(t *testing.T) {
	old := thermalRoot
	thermalRoot = filepath.Join(t.TempDir(), "no-such-dir")
	defer func() { thermalRoot = old }()

	if _, err := collectThermal(); err == nil {
		t.Fatal("collectThermal() with missing dir: want error, got nil")
	}
}

func TestCollectBattery(t *testing.T) {
	dir := t.TempDir()
	for name, files := range map[string]map[string]string{
		"ADP1": {"type": "Mains\n"},
		"BAT0": {
			"type": "Battery\n", "status": "Full\n", "capacity": "78\n",
			"cycle_count": "276\n",
			"charge_full": "5723000\n", "charge_full_design": "7150000\n",
		},
	} {
		devDir := filepath.Join(dir, name)
		if err := os.MkdirAll(devDir, 0700); err != nil {
			t.Fatalf("mkdir %s: %v", devDir, err)
		}
		for file, body := range files {
			mustWrite(t, filepath.Join(devDir, file), body)
		}
	}

	old := powerSupplyRoot
	powerSupplyRoot = dir
	defer func() { powerSupplyRoot = old }()

	got, err := collectBattery()
	if err != nil {
		t.Fatalf("collectBattery() error = %v", err)
	}
	if !got.Present || got.Status != "Full" {
		t.Fatalf("unexpected battery: %+v", got)
	}
	if got.CapacityPercent == nil || *got.CapacityPercent != 78 {
		t.Fatalf("capacity_percent = %v, want 78", got.CapacityPercent)
	}
	if got.CycleCount == nil || *got.CycleCount != 276 {
		t.Fatalf("cycle_count = %v, want 276", got.CycleCount)
	}
	if got.HealthPercent == nil || *got.HealthPercent != 80.0 {
		t.Fatalf("health_percent = %v, want 80.0", got.HealthPercent)
	}
}

func TestCollectBatteryNoBattery(t *testing.T) {
	dir := t.TempDir()
	devDir := filepath.Join(dir, "ADP1")
	if err := os.MkdirAll(devDir, 0700); err != nil {
		t.Fatalf("mkdir %s: %v", devDir, err)
	}
	mustWrite(t, filepath.Join(devDir, "type"), "Mains\n")

	old := powerSupplyRoot
	powerSupplyRoot = dir
	defer func() { powerSupplyRoot = old }()

	if _, err := collectBattery(); err == nil {
		t.Fatal("collectBattery() without battery: want error, got nil")
	}
}

func mustWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
