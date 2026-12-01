package main

import (
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

// Saving an empty custom-rules form used to dereference a nil *ruleList and
// panic the handler. Empty lists are valid: they simply clear the rules.
func TestHandleCustomEmptyForm(t *testing.T) {
	dir := t.TempDir()
	a := &app{
		customDom: filepath.Join(dir, "custom-domains"),
		customIPs: filepath.Join(dir, "custom-ips"),
	}

	form := url.Values{"domains": {""}, "ips": {""}}
	req := httptest.NewRequest("POST", "/api/custom", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	a.handleCustom(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); !strings.Contains(body, `"ok":true`) {
		t.Fatalf("unexpected body: %s", body)
	}
}
