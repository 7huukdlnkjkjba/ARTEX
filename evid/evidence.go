// Package evid 收口三件容易出事的小事：证据可信度（防模型幻觉）、外部工具判定
// （防把工具失败/超时当"没有漏洞"）、证据规范化（取证可复现）。
package evid

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// 外部工具结论。
const (
	Vulnerable   = "vulnerable"
	Clean        = "clean"
	Inconclusive = "inconclusive"
	ToolError    = "tool_error"
)

// markers 是可核验的观测痕迹：HTTP 报文、命令回显、系统文件、指纹。
var markers = []string{
	"http/1.", " 200 ", " 403 ", " 500 ", "server:", "content-type:",
	"uid=", "gid=", "root:", "windows ip configuration",
	"sql syntax", "you have an error in your sql", "stack trace",
	"<title>", "<html", "onerror=", "alert(",
	"cve-", "version:", "x-powered-by:", "set-cookie:",
	"/etc/passwd", "boot.ini",
}

// claimWords 只下结论、没给观测的语言特征。两者同时命中才拒绝：
// 有痕迹的证据即使夹了"可能"也放行（避免误伤真实报告）。
var claimWords = []string{
	"疑似", "可能存在", "推测", "大概率", "理论上",
	"should be vulnerable", "probably", "might be", "likely vulnerable",
}

// Evidence 判断一条 finding 的证据是否带可核验痕迹。
// ok=false 时 reason 说明缺什么，调用方应原样回给模型。
func Evidence(summary, evidence string) (bool, string) {
	text := strings.ToLower(strings.TrimSpace(summary + "\n" + evidence))
	if len(strings.TrimSpace(evidence)) < 8 {
		return false, "evidence 太短，至少附一段工具原始输出/响应片段"
	}
	for _, m := range markers {
		if strings.Contains(text, m) {
			return true, ""
		}
	}
	if hexRun(text) >= 16 {
		return true, "" // 哈希/十六进制转储本身就是可核验痕迹
	}
	for _, w := range claimWords {
		if strings.Contains(text, w) {
			return false, "证据只有推测性描述（命中「" + w + "」），没有响应/回显/哈希等可核验痕迹"
		}
	}
	return false, "证据缺少可核验痕迹（HTTP 状态/响应片段、命令回显、文件内容或哈希任一即可）"
}

// ClaimOnly 是给"证据闸门较松"的路径用的宽判据：只拒绝明确空话/推测，
// 其余（可能是简短但有物的证据）放行，避免误伤真实报告。严格判据见 Evidence。
func ClaimOnly(summary, evidence string) (bool, string) {
	ev := strings.TrimSpace(evidence)
	if len(ev) < 8 {
		return true, "evidence 太短，至少附一段工具原始输出/响应片段"
	}
	text := strings.ToLower(strings.TrimSpace(summary + "\n" + evidence))
	for _, m := range markers {
		if strings.Contains(text, m) {
			return false, ""
		}
	}
	for _, w := range claimWords {
		if strings.Contains(text, w) {
			return true, "证据只有推测性描述（命中「" + w + "」），没有响应/回显/哈希等可核验痕迹"
		}
	}
	return false, ""
}

// hexRun 返回文本中最长连续小写十六进制串长度。
func hexRun(s string) int {
	best, cur := 0, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			cur++
			if cur > best {
				best = cur
			}
			continue
		}
		cur = 0
	}
	return best
}

// Normalize 让同一份证据每次落库都一致：去尾空白、折行、折叠空行、去重行，
// 超长截断并附内容哈希（截断后仍能核对原文）。
func Normalize(evidence string, limit int) string {
	lines := strings.Split(strings.ReplaceAll(evidence, "\r\n", "\n"), "\n")
	seen := map[string]bool{}
	out := make([]string, 0, len(lines))
	blank := false
	for _, l := range lines {
		l = strings.TrimRight(l, " \t")
		if strings.TrimSpace(l) == "" {
			if blank || len(out) == 0 {
				continue
			}
			blank = true
			out = append(out, "")
			continue
		}
		blank = false
		if seen[l] {
			continue
		}
		seen[l] = true
		out = append(out, l)
	}
	s := strings.TrimSpace(strings.Join(out, "\n"))
	if limit > 0 && len(s) > limit {
		sum := sha256.Sum256([]byte(s))
		s = s[:limit] + fmt.Sprintf("\n…[截断 原文%dB sha256:%s]", len(evidence), hex.EncodeToString(sum[:6]))
	}
	return s
}

// ToolVerdict 归类外部工具的结论。关键点：失败/超时/连不上 ≠ 没有漏洞。
func ToolVerdict(tool string, exitCode int, out string) (verdict, detail string) {
	low := strings.ToLower(out)
	fail := []string{
		"unable to connect", "connection refused", "connection timed out", "timed out",
		"could not resolve", "no route to host", "ssl error", "traceback", "fatal:",
	}
	for _, f := range fail {
		if strings.Contains(low, f) {
			return ToolError, "工具执行失败/被网络阻断（命中「" + f + "」），不能据此判无漏洞"
		}
	}
	if exitCode != 0 {
		return ToolError, fmt.Sprintf("工具退出码 %d，输出不完整", exitCode)
	}
	switch strings.ToLower(tool) {
	case "sqlmap":
		if strings.Contains(low, "is vulnerable") || strings.Contains(low, "is injectable") {
			return Vulnerable, "sqlmap 判定注入点可用"
		}
		if strings.Contains(low, "not injectable") || strings.Contains(low, "does not seem to be injectable") {
			return Clean, "sqlmap 明确判定不可注入"
		}
	case "nuclei":
		for _, sev := range []string{"[critical]", "[high]", "[medium]", "[low]"} {
			if strings.Contains(low, sev) {
				return Vulnerable, "nuclei 命中模板"
			}
		}
		if strings.Contains(low, "no results found") || strings.Contains(low, "0 findings") {
			return Clean, "nuclei 明确 0 命中"
		}
	}
	return Inconclusive, "输出里没有明确的阳性/阴性结论，需人工复核"
}
