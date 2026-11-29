package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestWAFBypassRunTool 端到端验证通用绕过引擎：目标 WAF 拦掉带引号/空格的明文，
// 但放行注释混淆变体；工具必须判出 bypassable 并给出带 /**/ 的 best.payload。
// 同时验证误报面：无 marker、纯状态码漂移不应被判 passed。
func TestWAFBypassRunTool(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("id")
		switch {
		case strings.Contains(v, " OR ") || strings.Contains(v, "' "):
			http.Error(w, "Request blocked: Access denied", http.StatusForbidden)
		case strings.Contains(v, "/**/"):
			fmt.Fprint(w, "ok BYPASSED")
		default:
			fmt.Fprint(w, "ok")
		}
	}))
	defer srv.Close()

	s := &Server{}
	in, _ := json.Marshal(map[string]any{
		"url": srv.URL + "/?id=1", "param": "id",
		"payload": "1' OR '1'='1", "kind": "sqli", "marker": "BYPASSED",
	})
	res, err := s.wafBypassRunTool().Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	out := resultText(res)
	var got struct {
		Verdict    string           `json:"verdict"`
		RawBlocked bool             `json:"raw_blocked"`
		Best       map[string]any   `json:"best"`
		Attempts   []map[string]any `json:"attempts"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode: %v (%s)", err, out)
	}
	if !got.RawBlocked {
		t.Fatalf("明文应被识别为拦截：%s", out)
	}
	if got.Verdict != "bypassable" {
		t.Fatalf("verdict=%s，期望 bypassable：%s", got.Verdict, out)
	}
	if p, _ := got.Best["payload"].(string); !strings.Contains(p, "/**/") {
		t.Fatalf("best.payload=%q 不是注释混淆变体", p)
	}
	if len(got.Attempts) == 0 {
		t.Fatal("缺少逐条证据")
	}
}

// TestWAFBypassJudgeNoFalsePositive 目标不解析参数、只回 500 漂移时，不能判绕过。
func TestWAFBypassJudgeNoFalsePositive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("id") != "1" {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	s := &Server{}
	in, _ := json.Marshal(map[string]any{
		"url": srv.URL + "/?id=1", "param": "id", "payload": "1' OR '1'='1", "kind": "sqli",
	})
	res, _ := s.wafBypassRunTool().Call(context.Background(), in, nil)
	var got struct {
		Verdict string `json:"verdict"`
	}
	if err := json.Unmarshal([]byte(resultText(res)), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Verdict == "bypassable" {
		t.Fatalf("状态码漂移被误判为绕过：%s", resultText(res))
	}
}
