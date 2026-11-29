package bypass

import (
	"strings"
	"testing"
	"time"
)

func TestVariantsPerKind(t *testing.T) {
	cases := []struct {
		kind  Kind
		input string
		want  string // 必须出现的变体名
	}{
		{SQLi, "1' OR '1'='1", "inline_comment"},
		{Cmd, "cat /etc/passwd", "ifs_space"},
		{Cmd, ";id", "semicolon_newline"},
		{SSTI, "${7*7}", "hash_brace"},
		{XSS, "<script>alert(1)</script>", "svg_event"},
		{Traversal, "../../etc/passwd", "double_dot"},
	}
	for _, c := range cases {
		vs := Variants(c.input, c.kind)
		if len(vs) < 4 {
			t.Fatalf("%s: 变体太少 %d", c.kind, len(vs))
		}
		seen := map[string]bool{}
		found := false
		for _, v := range vs {
			if v.Payload == c.input {
				t.Fatalf("%s: 变体不应等于原 payload（%s）", c.kind, v.Name)
			}
			if seen[v.Payload] {
				t.Fatalf("%s: 重复变体 %s", c.kind, v.Payload)
			}
			seen[v.Payload] = true
			if v.Name == c.want {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: 缺少期望变体 %s", c.kind, c.want)
		}
		// 确定性：同输入两次结果一致
		if a, b := Variants(c.input, c.kind), Variants(c.input, c.kind); len(a) != len(b) {
			t.Fatalf("%s: 非确定性", c.kind)
		}
	}
}

func TestBlockPage(t *testing.T) {
	if !BlockPage(Response{Status: 403}) {
		t.Fatal("403 应判拦截")
	}
	if !BlockPage(Response{Status: 200, Body: "Request blocked by Cloudflare"}) {
		t.Fatal("拦截页特征应判拦截")
	}
	if BlockPage(Response{Status: 200, Body: "hello world"}) {
		t.Fatal("正常页面不应判拦截")
	}
}

func TestJudge(t *testing.T) {
	base := Response{Status: 200, Body: "ok", Length: 2}
	blocked := Response{Status: 403, Body: "Access denied", Length: 13}

	t.Run("marker 命中即通过", func(t *testing.T) {
		v, _, score := Judge(base, blocked, Response{Status: 200, Body: "uid=0(root)", Length: 11}, "uid=0(root)")
		if v != Passed || score != 100 {
			t.Fatalf("v=%s score=%d", v, score)
		}
	})
	t.Run("变体仍被拦", func(t *testing.T) {
		if v, _, _ := Judge(base, blocked, blocked, "uid=0(root)"); v != Blocked {
			t.Fatalf("v=%s", v)
		}
	})
	t.Run("明文被拦变体放行", func(t *testing.T) {
		v, reason, _ := Judge(base, blocked, Response{Status: 200, Body: "ok", Length: 2}, "")
		if v != Passed || !strings.Contains(reason, "放行") {
			t.Fatalf("v=%s reason=%s", v, reason)
		}
	})
	t.Run("状态漂移但无证据不判绕过", func(t *testing.T) {
		// 旧实现会把这个当 bypassable；现在必须 unknown。
		v, _, score := Judge(base, Response{Status: 200, Body: "ok", Length: 2}, Response{Status: 500, Body: "boom", Length: 900}, "")
		if v != Unknown || score >= 50 {
			t.Fatalf("v=%s score=%d", v, score)
		}
	})
	t.Run("时间型", func(t *testing.T) {
		v, _, _ := Judge(base, Response{Status: 200, Body: "ok", Length: 2},
			Response{Status: 200, Body: "ok", Length: 2, Elapsed: 6 * time.Second}, "")
		if v != Passed {
			t.Fatalf("v=%s", v)
		}
	})
	t.Run("请求失败", func(t *testing.T) {
		if v, _, _ := Judge(base, blocked, Response{Err: "timeout"}, ""); v != Unknown {
			t.Fatalf("v=%s", v)
		}
	})
}
