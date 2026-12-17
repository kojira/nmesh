package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/kojira/nmesh/core"
)

// 接続が切れたときの通知の ctl.sock の口（DESIGN §26）：/alert（GET で状態、POST で設定）、/alert/test。
// URL は秘密なので、応答にはホストだけを出す。

// alertNode は ctl.sock から使う Node の通知の操作。
type alertNode interface {
	SetAlert(raw string) error
	AlertInfo() core.AlertStatus
	TestAlert(ctx context.Context) error
}

// alertCtlRequest は POST /alert の本文（url が空ならやめる）。
type alertCtlRequest struct {
	URL string `json:"url"`
}

// alertCtlResponse は /alert と /alert/test の応答。
type alertCtlResponse struct {
	Alert core.AlertStatus `json:"alert"`
	Error string           `json:"error,omitempty"`
}

func handleAlert(mux *http.ServeMux, n alertNode) {
	reply := func(w http.ResponseWriter, err error) {
		w.Header().Set("Content-Type", "application/json")
		out := alertCtlResponse{Alert: n.AlertInfo()}
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			out.Error = err.Error()
		}
		json.NewEncoder(w).Encode(out)
	}
	mux.HandleFunc("/alert", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			reply(w, nil)
		case http.MethodPost:
			var req alertCtlRequest
			if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
				reply(w, errors.New(core.T("本文が不正（{\"url\":…}）")))
				return
			}
			reply(w, n.SetAlert(req.URL))
		default:
			http.Error(w, "GET, POST", http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/alert/test", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST", http.StatusMethodNotAllowed)
			return
		}
		c, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		reply(w, n.TestAlert(c))
	})
}

// alertCmd は nmesh alert set <URL> | alert off | alert test | alert（状態）。起動中の nmesh に ctl.sock で頼む。
func alertCmd(dir string, args []string) error {
	usage := errors.New(core.T("nmesh alert set <https://…> | alert off | alert test"))
	var (
		path = "/alert"
		body []byte
	)
	switch {
	case len(args) == 0:
	case len(args) == 2 && args[0] == "set":
		if err := core.ValidateAlertURL(args[1]); err != nil {
			return err
		}
		body, _ = json.Marshal(alertCtlRequest{URL: args[1]})
	case len(args) == 1 && args[0] == "off":
		body, _ = json.Marshal(alertCtlRequest{})
	case len(args) == 1 && args[0] == "test":
		path, body = "/alert/test", []byte("{}")
	default:
		return usage
	}
	c := ctlClient(dir, 2*time.Minute)
	var resp *http.Response
	var err error
	if body == nil {
		resp, err = c.Get("http://nmesh" + path)
	} else {
		resp, err = c.Post("http://nmesh"+path, "application/json", strings.NewReader(string(body)))
	}
	if err != nil {
		return errors.New(core.T("起動中の nmesh がありません（nmesh up か nmesh service で起動してください）"))
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errors.New(core.T("起動中のデーモンは前の版です。再起動すると反映します。"))
	}
	var out alertCtlResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return fmt.Errorf(core.T("デーモンの応答が不正（%s）: %w"), resp.Status, err)
	}
	if out.Error != "" {
		return errors.New(out.Error)
	}
	switch {
	case len(args) == 1 && args[0] == "test":
		fmt.Printf(core.T("テストの通知を送りました（%s）。\n"), out.Alert.Host)
	case out.Alert.On:
		fmt.Printf(core.T("通知: オン（%s）\n"), out.Alert.Host)
	default:
		fmt.Println(core.T("通知: オフ"))
	}
	return nil
}
