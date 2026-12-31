package pasarguard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestPasarGuardOAuthLoginStatusAndHostSwitch(t *testing.T) {
	hostsState := map[string]any{
		"VLESS_XHTTP_IN": []any{
			map[string]any{"remark": "Iran-Entry-1", "address": "87.107.206.174", "port": 11111},
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/admin/token":
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "pg-jwt-token-xyz"})
		case "/api/system":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": "0.5.7", "total_user": 120, "users_active": 85})
		case "/api/nodes":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"name": "DE-Node", "status": "connected"}})
		case "/api/hosts":
			if r.Method == http.MethodGet {
				_ = json.NewEncoder(w).Encode(hostsState)
				return
			}
			if r.Method == http.MethodPut {
				_ = json.NewDecoder(r.Body).Decode(&hostsState)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"ok":true}`))
				return
			}
		}
	}))
	defer srv.Close()

	conn := Open(filepath.Join(t.TempDir(), "pg.json"))
	if _, err := conn.SaveConfig(Config{BaseURL: srv.URL, Username: "admin", Password: "secret"}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	st, err := conn.FetchStatus()
	if err != nil || !st.Connected || st.Version != "0.5.7" || st.UsersTotal != 120 || len(st.Nodes) != 1 {
		t.Fatalf("unexpected status: err=%v st=%+v", err, st)
	}

	n, err := conn.UpdateInboundHost("VLESS_XHTTP_IN", "Iran-Entry", "213.176.79.139", 22222)
	if err != nil || n != 1 {
		t.Fatalf("UpdateInboundHost failed: n=%d err=%v", n, err)
	}
	arr := hostsState["VLESS_XHTTP_IN"].([]any)
	hm := arr[0].(map[string]any)
	if hm["address"] != "213.176.79.139" {
		t.Fatalf("host address not updated: %+v", hm)
	}
}
