package failover

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestArvanCloudFailoverAndHysteresisFailback(t *testing.T) {
	var pushedIP atomic.Value
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var payload struct {
			Value []struct {
				IP string `json:"ip"`
			} `json:"value"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		if len(payload.Value) > 0 {
			pushedIP.Store(payload.Value[0].IP)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":{}}`))
	}))
	defer srv.Close()

	mgr := Open(filepath.Join(t.TempDir(), "dns.json"))
	mgr.arvanBaseURL = srv.URL

	var healthy atomic.Bool
	healthy.Store(false)
	mgr.probeFn = func(_ string, _ time.Duration) bool { return healthy.Load() }

	_, err := mgr.Upsert(Rule{
		ID:           "r1",
		Name:         "Iran Shelter -> Backup",
		Provider:     "arvancloud",
		ZoneOrDomain: "example.ir",
		RecordID:     "rec-123",
		RecordName:   "entry",
		APIToken:     "secret-arvan-key-9999",
		PrimaryIP:    "87.107.206.174",
		BackupIP:     "213.176.79.139",
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("upsert failed: %v", err)
	}

	// 1st failure: hysteresis holds on PrimaryIP
	res := mgr.EvaluateAll()
	if res[0].CurrentIP != "87.107.206.174" {
		t.Fatalf("expected hold on 1st failure, got %s", res[0].CurrentIP)
	}
	// 2nd failure: switches to BackupIP via ArvanCloud API!
	res = mgr.EvaluateAll()
	if res[0].CurrentIP != "213.176.79.139" || res[0].State != "failover_backup" {
		t.Fatalf("expected failover to backup IP, got %+v", res[0])
	}
	if got, _ := pushedIP.Load().(string); got != "213.176.79.139" {
		t.Fatalf("ArvanCloud mock did not receive backup IP: %v", got)
	}

	// Recovery requires 3 consecutive healthy probes before failback
	healthy.Store(true)
	mgr.EvaluateAll()
	mgr.EvaluateAll()
	if mgr.List()[0].CurrentIP != "213.176.79.139" {
		t.Fatal("expected hysteresis to wait for 3rd healthy check")
	}
	res = mgr.EvaluateAll()
	if res[0].CurrentIP != "87.107.206.174" || res[0].State != "primary" {
		t.Fatalf("expected failback to primary IP on 3rd check, got %+v", res[0])
	}
}
