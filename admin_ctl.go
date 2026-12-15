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

// admin の ctl.sock の口（DESIGN §20）。常駐の nmesh が、自分の状態ディレクトリで admin add|reach|remove|show を実行し、
// 名簿を変えたらメンバーへ合図を送る。使えるのは ctl.sock を開けるユーザーだけ（常駐なら root と admin グループ）。

// adminCtlRequest は POST /admin の本文。Args は nmesh admin のあとの引数（例 ["reach","friend","mac"]）。
type adminCtlRequest struct {
	Net  string   `json:"net,omitempty"` // ネットワーク（§21.6）。省いて1つならそれ
	Args []string `json:"args"`
}

// adminCtlResponse は /admin の応答。
type adminCtlResponse struct {
	Result *core.AdminResult `json:"result,omitempty"`
	Error  string            `json:"error,omitempty"`
}

// adminNode は ctl.sock から使う Node の admin の操作。
type adminNode interface {
	Admin(ctx context.Context, net string, args []string) (*core.AdminResult, error)
}

// adminViaCtl は ctl.sock で扱う admin のサブコマンド（create と cert は状態ディレクトリを直接書くので扱わない）。
func adminViaCtl(sub string) bool {
	return sub == "add" || sub == "reach" || sub == "relay" || sub == "exit" || sub == "remove" || sub == "promote" || sub == "demote" || sub == "show" || sub == "route"
}

func handleAdmin(mux *http.ServeMux, n adminNode) {
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		var req adminCtlRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil || len(req.Args) == 0 || !adminViaCtl(req.Args[0]) {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(adminCtlResponse{Error: core.T("本文が不正（args は add|reach|relay|exit|remove|promote|demote|show|route から）")})
			return
		}
		res, err := n.Admin(r.Context(), req.Net, req.Args)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(adminCtlResponse{Error: err.Error()})
			return
		}
		json.NewEncoder(w).Encode(adminCtlResponse{Result: res})
	})
}

// adminViaDaemon は起動中の nmesh の ctl.sock で admin を実行する。つながらなければ errNoDaemon。
func adminViaDaemon(dir, netSel string, args []string) (*core.AdminResult, error) {
	b, _ := json.Marshal(adminCtlRequest{Net: netSel, Args: args})
	resp, err := ctlClient(dir, 30*time.Second).Post("http://nmesh/admin", "application/json", strings.NewReader(string(b)))
	if err != nil {
		return nil, errNoDaemon
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNoDaemon // admin の口がない前の版のデーモン
	}
	var out adminCtlResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf(core.T("デーモンの応答が不正（%s）: %w"), resp.Status, err)
	}
	if out.Error != "" {
		return nil, errors.New(out.Error)
	}
	if out.Result == nil {
		return nil, fmt.Errorf(core.T("デーモンの応答が不正（%s）"), resp.Status)
	}
	return out.Result, nil
}

// adminCmd は nmesh admin …。add|reach|remove|show は、起動中の nmesh があれば ctl.sock で（sudo なしで、すぐ反映）、
// なければ、または create|cert は、状態ディレクトリを直接書く（今までどおり）。
func adminCmd(dir, netSel string, args []string) error {
	if len(args) > 0 && adminViaCtl(args[0]) {
		res, err := adminViaDaemon(dir, netSel, args)
		if err == nil {
			core.PrintAdminResult(args[0], res)
			if args[0] != "show" {
				fmt.Println(core.T("起動中のデーモンに反映し、メンバーへ更新の合図を送りました。"))
			}
			return nil
		}
		if !errors.Is(err, errNoDaemon) {
			return err
		}
	}
	e, err := core.SelectNetwork(dir, netSel)
	if err != nil {
		return err
	}
	if err := core.Admin(e.Dir, args); err != nil {
		return err
	}
	if len(args) > 0 && args[0] != "show" && args[0] != "cert" {
		notifyDaemon(dir, e.ID, args[0])
	}
	return nil
}
