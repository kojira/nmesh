package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kojira/nmesh/core"
)

// fakeAlertNode は Node の通知の操作の代わり。
type fakeAlertNode struct {
	url    string
	tested int
}

func (f *fakeAlertNode) SetAlert(raw string) error {
	if raw != "" {
		if err := core.ValidateAlertURL(raw); err != nil {
			return err
		}
	}
	f.url = raw
	return nil
}

func (f *fakeAlertNode) AlertInfo() core.AlertStatus {
	if f.url == "" {
		return core.AlertStatus{}
	}
	return core.AlertStatus{On: true, Host: core.AlertHost(f.url)}
}

func (f *fakeAlertNode) TestAlert(context.Context) error { f.tested++; return nil }

// /alert は設定し、応答には URL のホストだけを出す。不正な URL は 400。
func TestHandleAlert(t *testing.T) {
	f := &fakeAlertNode{}
	mux := http.NewServeMux()
	handleAlert(mux, f)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	post := func(path, body string) (int, alertCtlResponse) {
		resp, err := http.Post(srv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out alertCtlResponse
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	code, out := post("/alert", `{"url":"https://hooks.example/SECRET"}`)
	if code != 200 || !out.Alert.On || out.Alert.Host != "hooks.example" {
		t.Fatal(code, out)
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), "SECRET") {
		t.Fatal(string(b))
	}
	if code, out := post("/alert", `{"url":"http://hooks.example/x"}`); code != 400 || out.Error == "" || f.url != "https://hooks.example/SECRET" {
		t.Fatal(code, out)
	}
	if code, _ := post("/alert/test", `{}`); code != 200 || f.tested != 1 {
		t.Fatal(code, f.tested)
	}
	if code, out := post("/alert", `{"url":""}`); code != 200 || out.Alert.On {
		t.Fatal(code, out)
	}
}
