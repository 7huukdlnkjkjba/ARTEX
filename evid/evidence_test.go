package evid

import (
	"strings"
	"testing"
)

func TestEvidenceStrict(t *testing.T) {
	cases := []struct {
		name, summary, evidence string
		ok                      bool
	}{
		{"HTTP 片段", "/login 注入", "GET /login?id=1' HTTP/1.1 → 500，响应含 SQL syntax error", true},
		{"命令回显", "命令注入", "uid=0(root) gid=0(root)", true},
		{"哈希", "配置泄露", "body sha256 9f2c1ab4d5e60718c9d0", true},
		{"纯推测", "可能存在 SQL 注入", "疑似存在注入点，建议进一步验证", false},
		{"空证据", "RCE", "   ", false},
	}
	for _, c := range cases {
		ok, why := Evidence(c.summary, c.evidence)
		if ok != c.ok {
			t.Fatalf("%s: ok=%v want=%v（%s）", c.name, ok, c.ok, why)
		}
		if !ok && why == "" {
			t.Fatalf("%s: 拒绝时必须给原因", c.name)
		}
	}
}

func TestClaimOnlyIsLenient(t *testing.T) {
	// 有痕迹 → 放行（哪怕措辞不肯定）
	if bad, why := ClaimOnly("x", "响应 200，body 含 cve-2021-44228 特征"); bad {
		t.Fatalf("有痕迹不该拒：%s", why)
	}
	// 短证据 → 拒
	if bad, _ := ClaimOnly("x", "ok"); !bad {
		t.Fatal("过短证据应拒")
	}
	// 推测语气 → 拒
	if bad, _ := ClaimOnly("可能存在漏洞", "疑似 SQL 注入，建议人工确认"); !bad {
		t.Fatal("推测性证据应拒")
	}
	// 普通但无标记的中等长度证据 → 放行（不误伤）
	if bad, why := ClaimOnly("x", "手工复现了越权访问，已附请求抓包"); bad {
		t.Fatalf("不该误伤：%s", why)
	}
}

func TestNormalizeDeterministic(t *testing.T) {
	in := "line1   \r\n\r\n\r\nline2\nline2\nline3\t\n"
	a := Normalize(in, 0)
	b := Normalize(in, 0)
	if a != b {
		t.Fatal("归一化不稳定")
	}
	if strings.Count(a, "line2") != 1 {
		t.Fatalf("重复行未去重：%q", a)
	}
	if strings.Contains(a, "   \n") || strings.Contains(a, "\t") {
		t.Fatalf("空白未清理：%q", a)
	}
	long := strings.Repeat("A", 200)
	got := Normalize(long, 50)
	if len(got) > 120 || !strings.Contains(got, "sha256:") {
		t.Fatalf("截断未带哈希：%q", got)
	}
}

func TestToolVerdict(t *testing.T) {
	cases := []struct {
		tool string
		exit int
		out  string
		want string
	}{
		{"sqlmap", 0, "GET parameter 'id' is vulnerable. Do you want to keep testing?", Vulnerable},
		{"sqlmap", 0, "parameter 'id' does not seem to be injectable", Clean},
		{"sqlmap", 0, "[CRITICAL] unable to connect to the target URL", ToolError},
		{"sqlmap", 1, "Traceback (most recent call last):", ToolError},
		{"sqlmap", 0, "some unrelated banner", Inconclusive},
		{"nuclei", 0, "[critical] [cve-2021-44228] http://x/", Vulnerable},
		{"nuclei", 0, "[INF] no results found", Clean},
	}
	for _, c := range cases {
		got, detail := ToolVerdict(c.tool, c.exit, c.out)
		if got != c.want {
			t.Fatalf("%s/%q: got=%s want=%s（%s）", c.tool, c.out, got, c.want, detail)
		}
	}
}
