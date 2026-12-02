package agent

// Nmap 侦察工具（移植自开源 nmap 二进制；按用户给的 worker 草案移植为 ARTEX AI 工具）。
//
// 边界（代码负责执行、解析、scope、依赖、fact 回写；决策归 AI）：
//   - 代码负责: 二进制发现、参数校验、scope、进程执行、输出解析（标准/Grep/XML）、
//     端口去重排序、fact 回写、错误分类；
//   - 不负责: 根据端口猜服务、判断漏洞、决定下一步打哪个模块 —— 这些留给模型。
//     端口 open 本身不是漏洞，所以只写 fact，不写 finding。
//
// 与 scan_rustscan 的设计同构：本工具只返回开放端口，服务版本解析留给模型。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	nmModuleID          = "scan.nmap"
	nmMITRE             = "T1046"
	nmDefaultTimeout   = 300 * time.Second
	nmMaxTimeout       = 900 * time.Second
	nmMaxOutput        = 8 << 20
	nmOutputTail       = 2000
	nmDefaultBatch     = 4500
	nmDefaultPortTMO   = 1500
	nmDefaultULimit    = 5000
	nmMaxCIDRHosts     = 1 << 16
)

var (
	errNmapTimeout = errors.New("nmap command timeout")

	nmPortsRe       = regexp.MustCompile(`^[0-9,\-]+$`)
	nmDomainRe     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	nmAnsiRe       = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	nmTextLineRe   = regexp.MustCompile(`^(\d+)/(tcp|udp)\s+(open|filtered|closed)\s+(\S+)`)
	nmGrepLineRe   = regexp.MustCompile(`^:(\d+)/(tcp|udp):(open|filtered|closed|stealthy|timedout|no-response):(\S*):`)
	nmXMLPortRe    = regexp.MustCompile(`<port\s+[^>]*?portid="(\d+)"[^>]*?protocol="([^"]*)"[^>]*?(?:>.*?state="open".*?)?(?:>|>)`)
)

type nmPort struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // tcp / udp
	Service  string `json:"service,omitempty"`
}

type nmResult struct {
	ModuleID    string         `json:"module_id"`
	MITRE       string         `json:"mitre"`
	Status      string         `json:"status"` // success | failed | dry_run
	Target      string         `json:"target"`
	Ports       string         `json:"ports,omitempty"`
	ResolvedIPs []string       `json:"resolved_ips,omitempty"`
	OpenPorts   []nmPort      `json:"open_ports"`
	PortCount   int            `json:"port_count"`
	Command     string         `json:"command,omitempty"`
	Tooling     map[string]any `json:"tooling,omitempty"`
	NextSteps   []string       `json:"next_steps,omitempty"`
	Warnings    []string       `json:"warnings,omitempty"`
	FactID      int64          `json:"fact_id,omitempty"`
	Error       string         `json:"error,omitempty"`
	OutputTail  string         `json:"output_tail,omitempty"`
	ElapsedMs   int64          `json:"elapsed_ms"`
}

// nmParams 是 nmap 扫描的强类型参数。
type nmParams struct {
	Target          string `json:"target"`                      // IP、域名、CIDR，必填
	Ports           string `json:"ports,omitempty"`             // 端口范围，默认 1-65535
	BatchSize       int    `json:"batch_size,omitempty"`        // 并发批次，默认 4500
	TimeoutMs       int    `json:"timeout_ms,omitempty"`        // 单端口超时，默认 1500ms
	ULimit          int    `json:"ulimit,omitempty"`            // fd 上限，默认 5000
	Script          string `json:"script,omitempty"`            // 可选：Nmap 脚本名，如 vuln, default, safe
	Version         bool   `json:"version,omitempty"`           // 是否走 -sV 版本扫描（默认 true）
	OperatingSystem bool   `json:"operating_system,omitempty"` // 是否走 -O 操作系统扫描
	Traceroute      bool   `json:"traceroute,omitempty"`        // 是否走 --traceroute
	TimeoutSec      int    `json:"timeout_sec,omitempty"`       // 整次扫描超时，默认 300s
	AllowLargeRange bool   `json:"allow_large_range,omitempty"` // 允许 > /16 的 CIDR
	DryRun          bool   `json:"dry_run,omitempty"`           // 只校验目标/依赖，不扫描
}

// Validate normalizes target/ports defaults and rejects values that could be ambiguous for nmap.
func (p *nmParams) Validate() error {
	p.Target = strings.TrimSpace(p.Target)
	p.Ports = strings.TrimSpace(p.Ports)

	if p.Target == "" {
		return fmt.Errorf("target 必填：IP / 域名 / CIDR")
	}
	if err := p.normalizeTarget(); err != nil {
		return err
	}
	if p.Ports == "" {
		p.Ports = "1-65535"
	}
	if len(p.Ports) > 512 || !nmPortsRe.MatchString(p.Ports) {
		return fmt.Errorf("ports 格式非法：只接受数字、逗号和范围，如 1-65535 或 22,80,443")
	}
	if p.BatchSize <= 0 {
		p.BatchSize = nmDefaultBatch
	}
	if p.BatchSize > 65535 {
		return fmt.Errorf("batch_size 过大（1..65535）")
	}
	if p.TimeoutMs <= 0 {
		p.TimeoutMs = nmDefaultPortTMO
	}
	if p.TimeoutMs > 60000 {
		return fmt.Errorf("timeout_ms 过大（1..60000）")
	}
	if p.ULimit <= 0 {
		p.ULimit = nmDefaultULimit
	}
	if p.ULimit > 1000000 {
		return fmt.Errorf("ulimit 过大（1..1000000）")
	}
	if p.TimeoutSec <= 0 {
		p.TimeoutSec = int(nmDefaultTimeout / time.Second)
	}
	if p.TimeoutSec < 10 || p.TimeoutSec > int(nmMaxTimeout/time.Second) {
		return fmt.Errorf("timeout_sec 取值 10..%d", int(nmMaxTimeout/time.Second))
	}
	if p.Script != "" {
		if len(p.Script) > 256 || strings.HasPrefix(p.Script, "-") {
			return fmt.Errorf("script 格式非法：只接受 Nmap 脚本名（字母/数字/下划线/逗号/空格/星号/短横线），且不能以 - 开头")
		}
	}
	return nil
}

func (p *nmParams) normalizeTarget() error {
	t := strings.TrimSpace(p.Target)
	if strings.Contains(t, "://") {
		u, err := url.Parse(t)
		if err != nil || strings.TrimSpace(u.Hostname()) == "" {
			return fmt.Errorf("target URL 解析失败：%s", p.Target)
		}
		t = u.Hostname()
		if port := u.Port(); port != "" {
			p.addPort(port)
		}
	}
	if host, port, err := net.SplitHostPort(t); err == nil {
		t = strings.Trim(host, "[]")
		if port == "" {
			return fmt.Errorf("target 里的端口为空：host:port")
		}
		p.addPort(port)
	}
	t = strings.TrimSuffix(t, ".")
	if t == "" {
		return fmt.Errorf("target 为空")
	}
	if strings.ContainsAny(t, " \t\r\n;|&$`<>") {
		return fmt.Errorf("target 含非法字符：只填 IP / 域名 / CIDR")
	}
	if _, ipnet, err := net.ParseCIDR(t); err == nil {
		if n := cidrHostCount(ipnet); n > nmMaxCIDRHosts && !p.AllowLargeRange {
			return fmt.Errorf("CIDR %s 包含 %d 个地址，超过单次上限 %d；缩小范围，或显式 allow_large_range=true", t, n, nmMaxCIDRHosts)
		}
		p.Target = t
		return nil
	}
	if net.ParseIP(t) != nil {
		p.Target = t
		return nil
	}
	if !nmDomainRe.MatchString(t) || strings.Contains(t, "..") {
		return fmt.Errorf("target 格式非法：只填 IP / 域名 / CIDR（不要带路径或空格）")
	}
	p.Target = t
	return nil
}

func (p *nmParams) addPort(port string) {
	port = strings.TrimSpace(port)
	if port == "" {
		return
	}
	if p.Ports == "" {
		p.Ports = port
		return
	}
	p.Ports += "," + port
}

// findNmapBinaryFn is the default implementation for finding the nmap binary.
// It is exposed as a package-level variable (see findNmapBinary) so tests can
// replace it without executing real binaries.
func findNmapBinaryFn() (string, error) {
	if p := strings.TrimSpace(os.Getenv("ARTEX_NMAP_PATH")); p != "" {
		if err := nmExecutable(p); err != nil {
			return "", fmt.Errorf("ARTEX_NMAP_PATH=%s 不可用：%v", p, err)
		}
		return p, nil
	}
	if p, err := exec.LookPath("nmap"); err == nil {
		return p, nil
	}
	base := config.BaseDir()
	candidates := []string{
		filepath.Join(base, "data", "tools", "nmap"),
		filepath.Join(base, "data", "tools", "nmap.exe"),
		filepath.Join(base, "tools", "nmap"),
		filepath.Join(base, "tools", "nmap.exe"),
	}
	for _, p := range candidates {
		if nmExecutable(p) == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("依赖缺失：未找到 nmap（PATH / data/tools/nmap / ARTEX_NMAP_PATH）；安装：https://nmap.org/download/ 或从官方下载后放入 data/tools/")
}

func nmExecutable(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.IsDir() {
		return fmt.Errorf("是目录")
	}
	if runtime.GOOS != "windows" && st.Mode()&0o111 == 0 {
		return fmt.Errorf("没有执行权限")
	}
	return nil
}

// buildNmapArgs 将 nmParams 组装成 nmap 命令行参数。
func buildNmapArgs(p *nmParams) []string {
	args := []string{
		"-Pn",                              // 不进行主机发现，直接扫描
		"-p", p.Ports,                    // 扫描指定端口
		"-T4",                              // 加速模板（更快，正常环境下安全）
		"--host-timeout", "4m",           // 主机级超时
		"--max-retries", "2",               // 最大重试次数
	}
	if p.Version {
		args = append(args, "-sV") // 版本探测（默认开启，返回服务版本）
	}
	if p.OperatingSystem {
		args = append(args, "-O") // 操作系统检测
	}
	if p.Traceroute {
		args = append(args, "--traceroute")
	}
	if p.Script != "" {
		args = append(args, "--script", p.Script)
	}
	args = append(args, "--scan-timeout", fmt.Sprintf("%ds", p.TimeoutMs/1000))
	args = append(args, "--max-retries", "2")
	args = append(args, "-oN", "-") // 标准文本格式输出到 stdout
	args = append(args, "-oG", "-") // Grepable 格式输出到 stdout
	args = append(args, "-oX", "-") // XML 格式输出到 stdout（备选）
	args = append(args, p.Target)
	return args
}

// execNmapCommandFn is the default implementation for executing nmap.
func execNmapCommandFn(ctx context.Context, bin string, args []string, timeout time.Duration) (string, error) {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, bin, args...)
	cmd.Env = append(os.Environ(), "NO_COLOR=1", "TERM=dumb")
	var stdout, stderr cappedBuffer
	stdout.max, stderr.max = nmMaxOutput, nmMaxOutput
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	text := stdout.String() + "\n" + stderr.String()
	if stdout.truncated || stderr.truncated {
		text += "\n...[输出已截断]"
	}
	if runErr != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return text, errNmapTimeout
		}
		return text, runErr
	}
	return text, nil
}

// stripANSINMap 去除 nmap 输出中的 ANSI 转义序列。
func stripANSINMap(s string) string { return nmAnsiRe.ReplaceAllString(s, "") }

// 测试可替换的执行钩子：let handler 能在没有 nmap 的机器上被验证。
var (
	findNmapBinary     = findNmapBinaryFn
	execNmapCommand    = execNmapCommandFn
)

// parseNmapOutput 解析 nmap 标准文本输出（-oN/-oG）与 Grepable 输出，提取开放端口。
// 同时能解析 Grepable 行与简易 XML 段。
func parseNmapOutput(out string) []nmPort {
	ports := []nmPort{}
	seen := map[string]int{} // "proto/port" -> index in ports

	add := func(port int, proto, service string) {
		if port <= 0 || port > 65535 {
			return
		}
		proto = strings.ToLower(strings.TrimSpace(proto))
		if proto == "" {
			proto = "tcp"
		}
		key := proto + "/" + strconv.Itoa(port)
		if i, ok := seen[key]; ok {
			if ports[i].Service == "" && service != "" {
				ports[i].Service = service
			}
			return
		}
		seen[key] = len(ports)
		ports = append(ports, nmPort{Port: port, Protocol: proto, Service: service})
	}

	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(stripANSINMap(rawLine))
		if line == "" {
			continue
		}

		// Nmap 标准文本输出: PORT/PROTO STATE SERVICE  （如：22/tcp open ssh）
		if m := nmTextLineRe.FindStringSubmatch(line); m != nil {
			port, _ := strconv.Atoi(m[1])
			proto := strings.ToLower(m[2])
			state := strings.ToLower(m[3])
			service := strings.ToLower(m[4])
			if state == "open" {
				add(port, proto, service)
			}
			continue
		}

		// Grepable 格式: :22/tcp:open:ssh::
		if m := nmGrepLineRe.FindStringSubmatch(line); m != nil {
			port, _ := strconv.Atoi(m[1])
			proto := strings.ToLower(m[2])
			state := strings.ToLower(m[3])
			service := strings.ToLower(m[4])
			if state == "open" {
				add(port, proto, service)
			}
			continue
		}

		// 简易 XML <port state="open" protocol="tcp"><service>ssh</service></port> 提取
		if strings.Contains(line, "<port") || strings.Contains(line, "<host") {
			if m := nmXMLPortRe.FindStringSubmatch(line); m != nil {
				port, _ := strconv.Atoi(m[1])
				proto := strings.ToLower(m[2])
				state := ""
				service := ""
				if strings.Contains(line, `state="open"`) {
					state = "open"
				}
				if strings.Contains(line, "<service>") {
					svc := strings.TrimSpace(strings.ReplaceAll(line, "<service>", ""))
					svc = strings.TrimSpace(strings.ReplaceAll(svc, "</service>", ""))
					if svc != "" {
						service = strings.ToLower(svc)
					}
				}
				if state == "open" {
					add(port, proto, service)
				}
			}
		}
	}
	sort.Slice(ports, func(i, j int) bool {
		if ports[i].Port == ports[j].Port {
			return ports[i].Protocol < ports[j].Protocol
		}
		return ports[i].Port < ports[j].Port
	})
	return ports
}

// nmErrorMessage 将 nmap 运行错误/输出转化为可读的错误信息。
func nmErrorMessage(runErr error, out string, timeout time.Duration) string {
	low := strings.ToLower(out)
	errMsg := ""
	if runErr != nil {
		errMsg = runErr.Error()
		low += "\n" + strings.ToLower(errMsg)
	}
	switch {
	case errors.Is(runErr, errNmapTimeout) || strings.Contains(low, "timeout"):
		return fmt.Sprintf("Nmap 执行超时（%ds）：缩小 CIDR/端口范围，或提高 timeout_sec", int(timeout/time.Second))
	case strings.Contains(low, "permission denied") || strings.Contains(low, "operation not permitted"):
		return "Nmap 权限不足：检查二进制执行权限；ulimit 过高时降低 ulimit，或改用非 root 的常规权限运行"
	case strings.Contains(low, "could not resolve") || strings.Contains(low, "failed to lookup") || strings.Contains(low, "dns"):
		return "Nmap 目标解析失败：确认 target 是可达的 IP/域名/CIDR；域名先做 DNS 解析，或直接填 IP"
	case strings.Contains(low, "unexpected argument") || strings.Contains(low, "invalid value") || strings.Contains(low, "error:"):
		return "Nmap 参数无效：" + nmFirstLine(out, errMsg)
	case strings.Contains(low, "no such file") || strings.Contains(low, "not found"):
		return "Nmap 依赖缺失：" + nmFirstLine(out, errMsg)
	default:
		return "Nmap 执行失败：" + nmFirstLine(out, errMsg)
	}
}

// nmFirstLine 返回输出的首有效行（前 300 字符），用于错误信息精简。
func nmFirstLine(out, fallback string) string {
	for _, line := range strings.Split(stripANSINMap(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Starting Nmap") || strings.HasPrefix(line, "Host discovery") || strings.HasPrefix(line, "PORT") || strings.HasPrefix(line, "Nmap") {
			continue
		}
		return kerbTruncate(line, 300)
	}
	return kerbTruncate(fallback, 300)
}

// toolNmap 返回写入工具集的 nmap 侦察工具（写ExpTool 模式，schema + handler）。
func (t *ToolSet) toolNmap() actool.CoreTool {
	return t.writeExpTool("nmap",
		"【侦察 · T1046】用 Nmap 快速扫描目标 TCP 端口（默认 1-65535），返回结构化开放端口并回写 fact。\n"+
			"代码只负责执行、解析、去重排序和 scope 校验；**端口→服务的判断、漏洞判定、下一步打哪个模块由你决定**——端口 open 本身不是漏洞，不要直接 report_finding。\n"+
			"支持 IP / 域名 / CIDR（URL 或 host:port 会自动拆出 host 与端口）；默认拒绝 > /16 的大范围，需要时显式 allow_large_range=true。\n"+
			"默认开启版本探测(-sV)与加速模板(-T4)；脚本扫描会显著增加噪声与耗时，需要时在参数中显式指定 --script。\n"+
			"dry_run=true 只解析目标与 nmap 二进制，不发起扫描。OPSEC=MEDIUM~HIGH：全端口扫描噪声大，先确认 scope；目标在隔离内网时先建隧道/会话，本工具从 ARTEX 宿主发起。",
		obj(map[string]any{
			"target":           str("IP / 域名 / CIDR（也接受 URL 或 host:port，会自动拆出 host 与端口），必填"),
			"ports":            str("端口范围，如 1-65535 或 22,80,443，默认全端口"),
			"batch_size":       intp("并发批次，默认 4500（1..65535）"),
			"timeout_ms":       intp("单端口超时 ms，默认 1500（1..60000）"),
			"ulimit":           intp("文件描述符上限，默认 5000（1..1000000）"),
			"version":          map[string]any{"type": "boolean", "description": "是否开启版本探测 -sV（默认 true，返回服务版本信息）"},
			"operating_system": map[string]any{"type": "boolean", "description": "是否开启操作系统检测 -O"},
			"traceroute":       map[string]any{"type": "boolean", "description": "是否开启路踪追踂 --traceroute"},
			"script":           str("可选：Nmap 脚本名，如 vuln, default, safe；脚本扫描会显著增加噪声与耗时"),
			"timeout_sec":      map[string]any{"type": "integer", "description": "整次扫描超时秒数，默认 300，范围 10..900", "default": 300},
			"allow_large_range": map[string]any{"type": "boolean", "description": "允许大于 /16 的 CIDR（默认 false；大范围扫描极慢且噪声高）"},
			"dry_run":          map[string]any{"type": "boolean", "description": "只解析目标与 nmap 依赖，不发起扫描"},
		}, "target"),
		t.nmapHandler)
}

// nmapHandler 是 nmap 工具的处理器：参数校验、依赖查找、dry_run/实扫、输出解析、fact 回写。
func (t *ToolSet) nmapHandler(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	var p nmParams
	if err := json.Unmarshal(in, &p); err != nil {
		return actool.Errorf("参数解析失败：" + err.Error()), nil
	}
	if err := p.Validate(); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if err := t.assertInScope(p.Target); err != nil {
		return actool.Errorf(err.Error()), nil
	}

	start := time.Now()
	res := nmResult{
		ModuleID: nmModuleID, MITRE: nmMITRE, Status: "failed",
		Target: p.Target, Ports: p.Ports, OpenPorts: []nmPort{},
	}

	bin, err := findNmapBinary()
	if err != nil {
		res.Error = err.Error()
		res.NextSteps = []string{
			"安装 Nmap：https://nmap.org/download/ 或从官方下载后放入 data/tools/",
			"也可设置 ARTEX_NMAP_PATH 指向二进制绝对路径",
			"临时替代：先用已有 rustscan 做端口发现，并把结果写入 fact；不要手写全端口扫描脚本",
		}
		res.ElapsedMs = time.Since(start).Milliseconds()
		return jsonResult(res)
	}

	args := buildNmapArgs(&p)
	res.Command = strings.Join(append([]string{filepath.Base(bin)}, args...), " ")
	res.Tooling = map[string]any{"nmap_path": bin}

	if p.DryRun {
		ips, count, rerr := resolveNmapTargets(p.Target)
		res.Status = "dry_run"
		res.Tooling["command_preview"] = res.Command
		if rerr != nil {
			res.Status = "failed"
			res.Error = "目标解析失败：" + rerr.Error()
			res.NextSteps = []string{"确认 target 是可达的 IP/域名/CIDR", "域名先做 DNS 解析，或直接填 IP"}
			res.ElapsedMs = time.Since(start).Milliseconds()
			return jsonResult(res)
		}
		res.ResolvedIPs = ips
		res.Tooling["address_count"] = count
		if count > 1 {
			res.Tooling["note"] = "CIDR 大范围只展示首尾地址；实际扫描地址数见 address_count"
		}
		res.NextSteps = []string{
			"dry_run 通过后，用同样的 target 发起扫描；先小范围（单机/24）验证速度与噪声",
			"拿开放端口后按服务决定下一步：22→SSH、445→SMB、389/636→LDAP、88→Kerberos、3389→RDP、1433→MSSQL、3306→MySQL、6379→Redis、80/443/8080→HTTP",
		}
		res.ElapsedMs = time.Since(start).Milliseconds()
		return jsonResult(res)
	}

	out, runErr := execNmapCommand(ctx, bin, args, time.Duration(p.TimeoutSec)*time.Second)
	res.OpenPorts = parseNmapOutput(out)
	res.PortCount = len(res.OpenPorts)
	res.ElapsedMs = time.Since(start).Milliseconds()

	if runErr != nil && len(res.OpenPorts) == 0 {
		res.Status = "failed"
		res.Error = nmErrorMessage(runErr, out, time.Duration(p.TimeoutSec)*time.Second)
		res.OutputTail = kerbTruncate(stripANSINMap(out), nmOutputTail)
		res.NextSteps = nmFailureNextSteps(res.Error)
		return jsonResult(res)
	}

	res.Status = "success"
	if ips, _, rerr := resolveNmapTargets(p.Target); rerr == nil {
		res.ResolvedIPs = ips
	}
	if runErr != nil {
		res.Warnings = append(res.Warnings, "部分扫描失败："+nmErrorMessage(runErr, out, time.Duration(p.TimeoutSec)*time.Second))
	}
	t.recordNmapFact(ctx, &res)
	res.NextSteps = nmNextSteps(res.OpenPorts)
	return jsonResult(res)
}

// nmNextSteps 根据开放端口给出下一步建议。
func nmNextSteps(ports []nmPort) []string {
	if len(ports) == 0 {
		return []string{
			"单次扫描没有 Open 行：可能是全关、被防火墙过滤、目标不可达或 ICMP/UDP 限制；不要直接下“端口全关”的结论",
			"换源/换协议/换端口范围复核（如常见的 22,80,443,445,3389,8080），或先确认目标存活",
			"如果目标在隔离内网，先建隧道/会话再从目标侧扫描，不要从平台侧盲目直连",
		}
	}
	return []string{
		"按端口判断服务：22→SSH、445→SMB、389/636→LDAP、88→Kerberos、3389→RDP、1433→MSSQL、3306→MySQL、6379→Redis、80/443/8080→HTTP",
		"对高价值服务（SMB/LDAP/Kerberos/MSSQL/Redis/HTTP 管理口）调对应模块做指纹与漏洞验证；不要只凭端口 open 写 finding",
		"需要服务版本时可后续用专门的服务识别工具或 nmap -sV 输出自行解析",
		"把开放端口作为资产/事实写回后，再决定下一步攻击面",
	}
}

// nmFailureNextSteps 根据错误类型给出失败后的重试建议。
func nmFailureNextSteps(msg string) []string {
	switch {
	case strings.Contains(msg, "超时"):
		return []string{
			"缩小 target（单机或 /24）或缩小 ports 范围",
			"提高 timeout_sec；确认目标/中间设备没有丢包",
		}
	case strings.Contains(msg, "权限"):
		return []string{
			"检查 nmap 二进制执行权限（chmod +x）",
			"降低 ulimit；必要时用非 root 的常规权限运行",
		}
	case strings.Contains(msg, "解析"):
		return []string{
			"确认 target 拼写与 DNS；必要时直接填 IP/CIDR",
			"检查是否有代理/隧道影响 DNS",
		}
	default:
		return []string{
			"先 dry_run=true 校验 target 解析与 nmap 依赖",
			"缩小端口范围或目标范围重试；查看 output_tail 里的原始错误",
		}
	}
}

// recordNmapFact 将 nmap 扫描结果回写为 fact，供图探索与 fact 检索使用。
func (t *ToolSet) recordNmapFact(ctx context.Context, res *nmResult) {
	if t.ts == nil {
		return
	}
	ports := formatNmapPorts(res.OpenPorts, 300)
	summary := fmt.Sprintf("Nmap %s：发现 %d 个开放端口", res.Target, res.PortCount)
	detail := fmt.Sprintf("开放端口（%s）：%s", res.Ports, ports)
	confidence := FactConfidenceObserved
	if res.PortCount == 0 {
		summary = fmt.Sprintf("Nmap %s：未发现开放端口", res.Target)
		detail = fmt.Sprintf("端口范围 %s 的单次扫描没有 Open 行；可能是全关、被过滤、目标不可达或 ICMP/UDP 限制。结论标 inferred，换源/换端口复核后再下否定结论。", res.Ports)
		confidence = FactConfidenceInferred
	}
	evidence := fmt.Sprintf("%s -> %d open (%s)", res.Command, res.PortCount, formatNmapPorts(res.OpenPorts, 8))
	if res.Command == "" {
		evidence = fmt.Sprintf("nmap -sV -p-%s -> %d open", res.Ports, res.PortCount)
	}
	assetIDs := []json.RawMessage{}
	for _, id := range t.nmapAssetIDs(res.Target) {
		assetIDs = append(assetIDs, json.RawMessage(strconv.FormatInt(id, 10)))
	}
	id, note, err := t.recordOneFactChecked(factItem{
		Summary:    summary,
		Detail:     detail,
		Evidence:   evidence,
		Confidence: confidence,
		IntentID:   json.RawMessage(strconv.FormatInt(t.ownerNode, 10)),
		AssetIDs:   assetIDs,
	}, t.ownerNode, nil)
	if err != nil {
		res.Warnings = append(res.Warnings, "fact 回写失败："+err.Error())
		return
	}
	res.FactID = id
	if note != "" {
		res.Warnings = append(res.Warnings, note)
	}
}

// nmapAssetIDs 根据 target 在 asset store 中查找资产 ID。
func (t *ToolSet) nmapAssetIDs(target string) []int64 {
	if t.as == nil || strings.Contains(target, "/") {
		return nil
	}
	if assets, err := t.as.QueryByHost(target, 0); err == nil {
		for _, a := range assets {
			if a != nil {
				return []int64{a.ID}
			}
		}
	}
	return nil
}

// formatNmapPorts 格式化前 N 个开放端口为字符串，用于 fact 详情与错误信息。
func formatNmapPorts(ports []nmPort, limit int) string {
	if len(ports) == 0 {
		return "无"
	}
	if limit <= 0 || limit > len(ports) {
		limit = len(ports)
	}
	var b strings.Builder
	for i := 0; i < limit; i++ {
		if i > 0 {
			b.WriteString(", ")
		}
		p := ports[i]
		fmt.Fprintf(&b, "%d/%s", p.Port, p.Protocol)
		if p.Service != "" {
			fmt.Fprintf(&b, "(%s)", p.Service)
		}
	}
	if limit < len(ports) {
		fmt.Fprintf(&b, " …(共 %d 个)", len(ports))
	}
	return b.String()
}

// resolveNmapTargets 解析 target：CIDR → 首尾 IP；IP → 单机；域名 → DNS 解析出的地址。
func resolveNmapTargets(target string) ([]string, uint64, error) {
	if _, n, err := net.ParseCIDR(target); err == nil {
		first, last := cidrEndpoints(n)
		return []string{first.String(), last.String()}, cidrHostCount(n), nil
	}
	if ip := net.ParseIP(target); ip != nil {
		return []string{ip.String()}, 1, nil
	}
	addrs, err := net.LookupHost(target)
	if err != nil {
		return nil, 0, err
	}
	seen := map[string]bool{}
	out := []string{}
	for _, a := range addrs {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return out, uint64(len(out)), nil
}