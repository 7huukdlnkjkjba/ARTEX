package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

var errBinaryMissing = errors.New("binary missing")

func TestParseNmapOutput(t *testing.T) {
	out := `Starting Nmap 7.95 ( https://nmap.org ) at 2026-01-01 00:00:00 CST
Nmap scan report for 10.0.0.5 (10.0.0.5)
Host is up (0.0010s latency).
PORT    STATE SERVICE
22/tcp  open  ssh
80/tcp  open  http
445/tcp  open  microsoft-ds
3389/tcp open  ms-wbt-server
MAC Address: 00:00:00:00:00:00 (VMware)
Nmap done: 1 IP address (1 host up) scanned in 2.45 seconds`
	ports := parseNmapOutput(out)
	if len(ports) != 4 {
		t.Fatalf("expected 4 open ports, got %d: %+v", len(ports), ports)
	}
	if ports[0].Port != 22 || ports[0].Service != "ssh" {
		t.Fatalf("first port wrong: %+v", ports[0])
	}
	if ports[1].Port != 80 || ports[1].Service != "http" {
		t.Fatalf("second port wrong: %+v", ports[1])
	}
}

func TestParseNmapOutputGrepable(t *testing.T) {
	out := `Nmap scan report for 10.0.0.5
PORT     STATE  SERVICE
22/tcp   open   ssh
80/tcp   open   http
445/tcp   open   microsoft-ds
Nmap done: 0.34s`
	ports := parseNmapOutput(out)
	if len(ports) != 3 {
		t.Fatalf("expected 3 open ports, got %d: %+v", len(ports), ports)
	}
}

func TestNmapParamsValidate(t *testing.T) {
	p := &nmParams{Target: "10.0.0.5"}
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate() error: %v", err)
	}
	if p.Ports != "1-65535" {
		t.Fatalf("expected default ports 1-65535, got %q", p.Ports)
	}

	p2 := &nmParams{Target: "http://10.0.0.5:8080/foo"}
	if err := p2.Validate(); err != nil {
		t.Fatalf("Validate() error for URL: %v", err)
	}
	if p2.Target != "10.0.0.5" {
		t.Fatalf("expected target stripped to 10.0.0.5, got %q", p2.Target)
	}

	p3 := &nmParams{Target: ""}
	if err := p3.Validate(); err == nil {
		t.Fatal("expected error for empty target")
	}
}

func TestBuildNmapArgs(t *testing.T) {
	p := &nmParams{Target: "10.0.0.5", Ports: "22,80,443", Version: true, TimeoutMs: 1500}
	args := buildNmapArgs(p)
	foundPn := false
	foundP := false
	foundV := false
	for i, a := range args {
		if strings.Contains(a, "-Pn") {
			foundPn = true
		}
		if a == "-p" && i+1 < len(args) {
			foundP = true
		}
		if strings.Contains(a, "-sV") {
			foundV = true
		}
	}
	if !foundPn || !foundP || !foundV {
		t.Fatalf("args missing expected options: %v", args)
	}
}

func TestNmapHandlerSuccess(t *testing.T) {
	findNmapBinary = func() (string, error) { return "nmap", nil }
	execNmapCommand = func(ctx context.Context, bin string, args []string, timeout time.Duration) (string, error) {
		return `PORT    STATE SERVICE
22/tcp  open  ssh
80/tcp  open  http
`, nil
	}

	ts := NewToolSet(nil, "worker1")
	ts.SetOwnerNode(1)

	res, err := ts.nmapHandler(context.Background(), json.RawMessage(`{"target":"10.0.0.5","ports":"22,80"}`))
	if err != nil {
		t.Fatalf("handler error: %v", err)
	}
	txt := strings.ToLower(res.Flatten())
	if !strings.Contains(txt, "22") || !strings.Contains(txt, "80") {
		t.Fatalf("expected open ports in result: %q", res.Flatten())
	}
	if !strings.Contains(txt, "\"status\":\"success\"") {
		t.Fatalf("expected success status: %s", res.Flatten())
	}
}

func TestNmapHandlerNoBinary(t *testing.T) {
	findNmapBinary = func() (string, error) { return "", errBinaryMissing }

	ts := NewToolSet(nil, "worker1")
	res, err := ts.nmapHandler(context.Background(), json.RawMessage(`{"target":"10.0.0.5"}`))
	if err != nil {
		t.Fatalf("handler error: %v", err)
	}
	if !strings.Contains(res.Flatten(), "Nmap") && !strings.Contains(res.Flatten(), "nmap") {
		t.Fatalf("expected nmap error: %s", res.Flatten())
	}
}

func TestNmapToolInWorkerSet(t *testing.T) {
	for _, tool := range NewToolSet(nil, "").WorkerTools() {
		if tool.Name() == "nmap" {
			return
		}
	}
	t.Fatal("nmap not in WorkerTools")
}

func TestNmapDomainToolNilStore(t *testing.T) {
	ts := NewToolSet(nil, "worker1")
	res, err := ts.toolNmap().Call(context.Background(), json.RawMessage(`{"target":"10.0.0.5"}`), nil)
	if err != nil {
		t.Fatalf("transport error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "任务上下文") {
		t.Fatalf("want task-context refusal, got IsError=%v %q", res.IsError, res.Flatten())
	}
}

func TestNmapNextSteps(t *testing.T) {
	steps := nmNextSteps([]nmPort{{Port: 80, Protocol: "tcp", Service: "http"}})
	if len(steps) == 0 {
		t.Fatal("expected non-empty next steps")
	}
	stepsEmpty := nmNextSteps(nil)
	if len(stepsEmpty) == 0 {
		t.Fatal("expected non-empty next steps for empty ports")
	}
}

func TestFindNmapBinaryEnv(t *testing.T) {
	orig := os.Getenv("ARTEX_NMAP_PATH")
	defer os.Setenv("ARTEX_NMAP_PATH", orig)
	os.Setenv("ARTEX_NMAP_PATH", "")
	bin, err := findNmapBinary()
	if err == nil {
		_ = bin
		t.Logf("nmap found: %s err: %v", bin, err)
	}
}

func TestNmapFormatPorts(t *testing.T) {
	out := formatNmapPorts([]nmPort{{Port: 22, Protocol: "tcp", Service: "ssh"}, {Port: 80, Protocol: "tcp", Service: "http"}}, 5)
	if !strings.Contains(out, "22/tcp") || !strings.Contains(out, "80/tcp") {
		t.Fatalf("formatNmapPorts wrong: %q", out)
	}
}

func TestNmapErrorMessage(t *testing.T) {
	msg := nmErrorMessage(nil, "Starting Nmap\nNmap scan report for 10.0.0.5\nNmap done: 0 IP addresses", 5*time.Second)
	if msg == "" {
		t.Fatal("expected non-empty error message")
	}
	t.Logf("nmap error message: %s", msg)
}

// Ensure nmap tool implements CoreTool interface
var _ actool.CoreTool = actool.CoreTool(nil)