package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestExtractPassage(t *testing.T) {
	// A RefreshServiceResponse body shaped like the real one: a jobs array whose
	// vpn_passage block carries the discovery token.
	body := []byte(`{"action":"Process","data":[
		{"Data":{"productInstance":"..."},"Job":"APPLYPRODUCTINSTANCE"},
		{"Data":{"ConnectToken":"x"},"Job":"OXYGENBIND"},
		{"Data":{"vpn_passage":{"http_code":200,"response":{"status":{"code":0},"data":{
			"token":{"access_token":"the.jwt.value","refresh_token":"r"},
			"credentials":{"device_udid":"U1.x.nlk401.y","device_password":"p"}
		}}}}}
	],"status":0}`)
	p, err := extractPassage(body)
	if err != nil {
		t.Fatalf("extractPassage: %v", err)
	}
	if p.Token != "the.jwt.value" {
		t.Fatalf("got token %q, want %q", p.Token, "the.jwt.value")
	}
	if p.Username != "U1.x.nlk401.y" || p.Password != "p" {
		t.Fatalf("got credential %q / %q, want the device_udid / device_password", p.Username, p.Password)
	}
}

func TestExtractPassageMissing(t *testing.T) {
	// A response with no vpn_passage block must error, not return "".
	body := []byte(`{"action":"Process","data":[{"Data":{"ConnectToken":"x"},"Job":"OXYGENBIND"}]}`)
	if _, err := extractPassage(body); err == nil {
		t.Fatal("expected an error when vpn_passage is absent")
	}
}

func TestExtractPassageError(t *testing.T) {
	// The backend's error shape (data is a string) must not panic and must error.
	body := []byte(`{"action":"Error","data":"cde=-727,msg=JsonEncodingError","status":-727}`)
	if _, err := extractPassage(body); err == nil {
		t.Fatal("expected an error for an error-shaped response")
	}
}

func TestWriteCredential(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credential.json")
	if err := writeCredential(path, passage{Token: "t", Username: "U1.x.nlk401.y", Password: "p"}); err != nil {
		t.Fatalf("writeCredential: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", info.Mode().Perm())
	}
	raw, _ := os.ReadFile(path)
	var got map[string]string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["username"] != "U1.x.nlk401.y" || got["password"] != "p" || len(got) != 2 {
		t.Fatalf("got %v", got)
	}
}

func TestWriteCredentialMissing(t *testing.T) {
	// A refresh without a credential must not write an empty one.
	path := filepath.Join(t.TempDir(), "credential.json")
	if err := writeCredential(path, passage{Token: "t"}); err == nil {
		t.Fatal("expected an error without a credential")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("no file must be written")
	}
}
