// torpool.go —— Tor 连接池适配器（期 3c：反取证与 Tor 代理池集成）
// 管理多个 Tor 实例，每个实例独立电路（独立 SOCKS 端口），
// 通过控制端口发送 NEWNYM 实现 IP 轮换。
// 可作为隧道适配器部署（AdapterTorPool），也可独立作为全局出口代理池。
package tunnel

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TorPool 适配器常量
const (
	AdapterTorPool = "torpool"
)

// TorPoolConfig Tor 连接池配置
type TorPoolConfig struct {
	InstanceCount       int      `json:"instance_count"`       // Tor 实例数，默认 10
	SOCKSPortStart      int      `json:"socks_port_start"`     // 起始 SOCKS 端口，默认 38801
	ControlPortStart    int      `json:"control_port_start"`   // 起始控制端口，默认 9051
	DataDir             string   `json:"data_dir"`             // Tor 数据目录基础路径
	TorBinary           string   `json:"tor_binary"`           // tor 二进制路径
	CircuitPeriod       int      `json:"circuit_period"`       // NewCircuitPeriod 秒，默认 30
	CircuitTimeout      int      `json:"circuit_timeout"`      // CircuitBuildTimeout 秒，默认 10
	EntryNodes          string   `json:"entry_nodes"`          // 可选：指定入口节点指纹
	ExitNodes           string   `json:"exit_nodes"`           // 可选：指定出口节点指纹
	StrictNodes         bool     `json:"strict_nodes"`         // 强制使用指定节点
	ControlPassword     string   `json:"control_password"`     // 控制端口密码（生产环境建议设置）
	RotationInterval    int      `json:"rotation_interval"`    // 自动轮换间隔秒，默认 30
	HealthCheckInterval int      `json:"health_check_interval"` // 健康检查间隔秒，默认 10
}

// DefaultTorPoolConfig 返回默认配置
func DefaultTorPoolConfig() *TorPoolConfig {
	return &TorPoolConfig{
		InstanceCount:       10,
		SOCKSPortStart:      38801,
		ControlPortStart:    9051,
		DataDir:             "data/torpool",
		TorBinary:           "tor",
		CircuitPeriod:       30,
		CircuitTimeout:      10,
		RotationInterval:    30,
		HealthCheckInterval: 10,
	}
}

// TorInstance 单个 Tor 实例
type TorInstance struct {
	ID           int
	SOCKSPort    int
	ControlPort  int
	DataDir      string
	Process      *exec.Cmd
	ConfigPath   string
	ControlConn  net.Conn
	ControlAuth  string

	mu          sync.RWMutex
	running     bool
	lastRotation time.Time
	circuitID   string
}

// TorPool Tor 连接池管理器
type TorPool struct {
	config    *TorPoolConfig
	instances map[int]*TorInstance
	mu        sync.RWMutex
	running   bool
	stopCh    chan struct{}
	wg        sync.WaitGroup
}

// NewTorPool 创建新的 Tor 连接池
func NewTorPool(cfg *TorPoolConfig) (*TorPool, error) {
	if cfg == nil {
		cfg = DefaultTorPoolConfig()
	}

	// 确保数据目录存在
	if err := os.MkdirAll(cfg.DataDir, 0o755); err != nil {
		return nil, fmt.Errorf("创建数据目录失败: %w", err)
	}

	instances := make(map[int]*TorInstance, cfg.InstanceCount)
	for i := 0; i < cfg.InstanceCount; i++ {
		id := i + 1
		socksPort := cfg.SOCKSPortStart + i
		controlPort := cfg.ControlPortStart + i
		dataDir := filepath.Join(cfg.DataDir, fmt.Sprintf("instance-%d", id))

		inst := &TorInstance{
			ID:          id,
			SOCKSPort:   socksPort,
			ControlPort: controlPort,
			DataDir:     dataDir,
		}
		instances[id] = inst
	}

	return &TorPool{
		config:    cfg,
		instances: instances,
		stopCh:    make(chan struct{}),
	}, nil
}

// Start 启动所有 Tor 实例
func (p *TorPool) Start(ctx context.Context) error {
	p.mu.Lock()
	if p.running {
		p.mu.Unlock()
		return nil
	}
	p.running = true
	p.mu.Unlock()

	var eg ErrGroup
	for _, inst := range p.instances {
		inst := inst
		eg.Go(func() error {
			return inst.Start(ctx, p.config)
		})
	}

	if err := eg.Wait(); err != nil {
		p.Stop()
		return err
	}

	// 启动后台轮换和健康检查
	p.wg.Add(2)
	go p.rotationLoop()
	go p.healthCheckLoop()

	log.Printf("[torpool] 启动完成：%d 个实例，SOCKS 端口 %d-%d",
		p.config.InstanceCount, p.config.SOCKSPortStart, p.config.SOCKSPortStart+p.config.InstanceCount-1)
	return nil
}

// Stop 停止所有实例
func (p *TorPool) Stop() error {
	p.mu.Lock()
	if !p.running {
		p.mu.Unlock()
		return nil
	}
	p.running = false
	close(p.stopCh)
	p.mu.Unlock()

	p.wg.Wait()

	var eg ErrGroup
	for _, inst := range p.instances {
		inst := inst
		eg.Go(func() error {
			return inst.Stop()
		})
	}

	return eg.Wait()
}

// rotationLoop 定期轮换所有实例的电路
func (p *TorPool) rotationLoop() {
	defer p.wg.Done()
	ticker := time.NewTicker(time.Duration(p.config.RotationInterval) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			p.RotateAll()
		}
	}
}

// healthCheckLoop 定期健康检查
func (p *TorPool) healthCheckLoop() {
	defer p.wg.Done()
	ticker := time.NewTicker(time.Duration(p.config.HealthCheckInterval) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			p.healthCheck()
		}
	}
}

// RotateAll 轮换所有实例的电路
func (p *TorPool) RotateAll() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var eg ErrGroup
	for _, inst := range p.instances {
		inst := inst
		eg.Go(func() error {
			return inst.RotateCircuit(ctx)
		})
	}
	_ = eg.Wait()
}

// healthCheck 检查所有实例健康状态
func (p *TorPool) healthCheck() {
	p.mu.RLock()
	instances := make([]*TorInstance, 0, len(p.instances))
	for _, inst := range p.instances {
		instances = append(instances, inst)
	}
	p.mu.RUnlock()

	for _, inst := range instances {
		if !inst.IsRunning() {
			go func(i *TorInstance) {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				_ = i.Start(ctx, p.config)
			}(inst)
			continue
		}

		addr := inst.GetSOCKSAddr()
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			continue
		}
		conn.Close()
	}
}

// GetInstance 获取实例
func (p *TorPool) GetInstance(id int) (*TorInstance, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	inst, ok := p.instances[id]
	return inst, ok
}

// GetAllInstances 获取所有实例
func (p *TorPool) GetAllInstances() []*TorInstance {
	p.mu.RLock()
	defer p.mu.RUnlock()
	result := make([]*TorInstance, 0, len(p.instances))
	for _, inst := range p.instances {
		result = append(result, inst)
	}
	return result
}

// GetSOCKSAddrs 获取所有 SOCKS 地址
func (p *TorPool) GetSOCKSAddrs() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	addrs := make([]string, 0, len(p.instances))
	for _, inst := range p.instances {
		addrs = append(addrs, inst.GetSOCKSAddr())
	}
	return addrs
}

// GetControlAddrs 获取所有控制端口地址
func (p *TorPool) GetControlAddrs() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	addrs := make([]string, 0, len(p.instances))
	for _, inst := range p.instances {
		addrs = append(addrs, inst.GetControlAddr())
	}
	return addrs
}

// RotateInstance 轮换指定实例
func (p *TorPool) RotateInstance(id int) error {
	p.mu.RLock()
	inst, ok := p.instances[id]
	p.mu.RUnlock()
	if !ok {
		return fmt.Errorf("实例 %d 不存在", id)
	}
	return inst.RotateCircuit(context.Background())
}

// InstanceCount 实例总数
func (p *TorPool) InstanceCount() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.instances)
}

// RunningCount 运行中实例数
func (p *TorPool) RunningCount() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	count := 0
	for _, inst := range p.instances {
		if inst.IsRunning() {
			count++
		}
	}
	return count
}

// Stats 获取统计信息
func (p *TorPool) Stats() TorPoolStats {
	p.mu.RLock()
	defer p.mu.RUnlock()

	stats := TorPoolStats{
		TotalInstances:   len(p.instances),
		RunningInstances: 0,
		Instances:        make([]TorInstanceStat, 0, len(p.instances)),
	}

	for _, inst := range p.instances {
		circuitID, lastRotation := inst.GetCircuitInfo()
		running := inst.IsRunning()
		if running {
			stats.RunningInstances++
		}
		stats.Instances = append(stats.Instances, TorInstanceStat{
			ID:            inst.ID,
			SOCKSPort:     inst.SOCKSPort,
			ControlPort:   inst.ControlPort,
			Running:       running,
			CircuitID:     circuitID,
			LastRotation:  lastRotation,
		})
	}
	return stats
}

// TorPoolStats 池统计
type TorPoolStats struct {
	TotalInstances   int
	RunningInstances int
	Instances        []TorInstanceStat
}

// TorInstanceStat 实例统计
type TorInstanceStat struct {
	ID            int
	SOCKSPort     int
	ControlPort   int
	Running       bool
	CircuitID     string
	LastRotation  time.Time
}

// ErrGroup 简化的错误组
type ErrGroup struct {
	wg  sync.WaitGroup
	err error
	mu  sync.Mutex
}

func (g *ErrGroup) Go(f func() error) {
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		if err := f(); err != nil {
			g.mu.Lock()
			if g.err == nil {
				g.err = err
			}
			g.mu.Unlock()
		}
	}()
}

func (g *ErrGroup) Wait() error {
	g.wg.Wait()
	return g.err
}

// ========== TorInstance 方法 ==========

// Start 启动单个 Tor 实例
func (ti *TorInstance) Start(ctx context.Context, cfg *TorPoolConfig) error {
	ti.mu.Lock()
	defer ti.mu.Unlock()

	if ti.running {
		return nil
	}

	// 创建数据目录
	if err := os.MkdirAll(ti.DataDir, 0o700); err != nil {
		return fmt.Errorf("创建数据目录: %w", err)
	}

	// 生成 torrc
	torrcPath := filepath.Join(ti.DataDir, "torrc")
	if err := ti.writeTorrc(torrcPath, cfg); err != nil {
		return fmt.Errorf("写入 torrc: %w", err)
	}
	ti.ConfigPath = torrcPath

	// 启动 Tor 进程
	args := []string{"-f", torrcPath}
	ti.Process = exec.CommandContext(ctx, cfg.TorBinary, args...)
	ti.Process.Dir = ti.DataDir

	stdout, err := ti.Process.StdoutPipe()
	if err != nil {
		return fmt.Errorf("获取 stdout 管道: %w", err)
	}
	stderr, err := ti.Process.StderrPipe()
	if err != nil {
		return fmt.Errorf("获取 stderr 管道: %w", err)
	}

	if err := ti.Process.Start(); err != nil {
		return fmt.Errorf("启动 Tor: %w", err)
	}

	// 后台记录日志
	go ti.logOutput(stdout, "stdout")
	go ti.logOutput(stderr, "stderr")

	// 等待就绪
	if err := ti.waitForReady(ctx); err != nil {
		ti.Process.Process.Kill()
		ti.Process.Wait()
		return fmt.Errorf("Tor 未就绪: %w", err)
	}

	ti.running = true
	return nil
}

func (ti *TorInstance) writeTorrc(path string, cfg *TorPoolConfig) error {
	var sb strings.Builder

	sb.WriteString(fmt.Sprintf("SOCKSPort 0.0.0.0:%d\n", ti.SOCKSPort))
	sb.WriteString(fmt.Sprintf("ControlPort %d\n", ti.ControlPort))
	sb.WriteString(fmt.Sprintf("DataDirectory %s\n", ti.DataDir))
	sb.WriteString(fmt.Sprintf("NewCircuitPeriod %d\n", cfg.CircuitPeriod))
	sb.WriteString(fmt.Sprintf("CircuitBuildTimeout %d\n", cfg.CircuitTimeout))
	sb.WriteString(fmt.Sprintf("MaxCircuitDirtiness %d\n", 600))

	if cfg.ControlPassword != "" {
		sb.WriteString(fmt.Sprintf("HashedControlPassword %s\n", cfg.ControlPassword))
	} else {
		sb.WriteString("CookieAuthentication 1\n")
	}

	if cfg.EntryNodes != "" {
		sb.WriteString(fmt.Sprintf("EntryNodes %s\n", cfg.EntryNodes))
	}
	if cfg.ExitNodes != "" {
		sb.WriteString(fmt.Sprintf("ExitNodes %s\n", cfg.ExitNodes))
	}
	if cfg.StrictNodes {
		sb.WriteString("StrictNodes 1\n")
	}

	sb.WriteString("Log notice stdout\n")
	sb.WriteString("SafeLogging 1\n")
	sb.WriteString("AvoidDiskWrites 1\n")
	sb.WriteString("ClientOnly 1\n")
	sb.WriteString("UseEntryGuards 1\n")
	sb.WriteString("NumEntryGuards 3\n")

	return os.WriteFile(path, []byte(sb.String()), 0o600)
}

func (ti *TorInstance) logOutput(pipe io.ReadCloser, prefix string) {
	defer pipe.Close()
	scanner := bufio.NewScanner(pipe)
	for scanner.Scan() {
		line := scanner.Text()
		_ = fmt.Sprintf("[tor-%d %s] %s", ti.ID, prefix, line)
	}
}

func (ti *TorInstance) waitForReady(ctx context.Context) error {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(ti.SOCKSPort))

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.After(30 * time.Second)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout:
			return fmt.Errorf("等待 Tor 就绪超时: %s", addr)
		case <-ticker.C:
			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err == nil {
				conn.Close()
				return nil
			}
		}
	}
}

// Stop 停止实例
func (ti *TorInstance) Stop() error {
	ti.mu.Lock()
	defer ti.mu.Unlock()

	if !ti.running || ti.Process == nil {
		return nil
	}

	// 尝试优雅关闭
	if ti.ControlConn != nil {
		_ = ti.sendControlCommand("SIGNAL TERM\r\n")
		ti.ControlConn.Close()
		ti.ControlConn = nil
	}

	done := make(chan error, 1)
	go func() {
		done <- ti.Process.Wait()
	}()

	select {
	case err := <-done:
		ti.running = false
		ti.Process = nil
		return err
	case <-time.After(5 * time.Second):
		ti.Process.Process.Kill()
		<-done
		ti.running = false
		ti.Process = nil
		return fmt.Errorf("Tor 进程超时被强制杀死")
	}
}

// IsRunning 是否运行中
func (ti *TorInstance) IsRunning() bool {
	ti.mu.RLock()
	defer ti.mu.RUnlock()
	return ti.running
}

// GetSOCKSAddr 获取 SOCKS 地址
func (ti *TorInstance) GetSOCKSAddr() string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(ti.SOCKSPort))
}

// GetControlAddr 获取控制端口地址
func (ti *TorInstance) GetControlAddr() string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(ti.ControlPort))
}

// RotateCircuit 轮换电路（发送 NEWNYM）
func (ti *TorInstance) RotateCircuit(ctx context.Context) error {
	ti.mu.RLock()
	controlPort := ti.ControlPort
	password := ti.ControlAuth
	ti.mu.RUnlock()

	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(controlPort)), 5*time.Second)
	if err != nil {
		return fmt.Errorf("连接控制端口: %w", err)
	}
	defer conn.Close()

	// 认证
	if password != "" {
		if _, err := conn.Write([]byte(fmt.Sprintf("AUTHENTICATE \"%s\"\r\n", password))); err != nil {
			return fmt.Errorf("认证写入: %w", err)
		}
	} else {
		if _, err := conn.Write([]byte("AUTHENTICATE\r\n")); err != nil {
			return fmt.Errorf("认证写入: %w", err)
		}
	}

	// 读取认证响应
	buf := make([]byte, 1024)
	n, _ := conn.Read(buf)
	resp := string(buf[:n])
	if !strings.Contains(resp, "250") {
		return fmt.Errorf("认证失败: %s", resp)
	}

	// 发送 NEWNYM
	if _, err := conn.Write([]byte("SIGNAL NEWNYM\r\n")); err != nil {
		return fmt.Errorf("发送 NEWNYM: %w", err)
	}

	// 读取响应
	n, _ = conn.Read(buf)
	resp = string(buf[:n])
	if !strings.Contains(resp, "250") {
		return fmt.Errorf("NEWNYM 失败: %s", resp)
	}

	ti.mu.Lock()
	ti.lastRotation = time.Now()
	ti.mu.Unlock()

	return nil
}

// GetCircuitInfo 获取电路信息
func (ti *TorInstance) GetCircuitInfo() (string, time.Time) {
	ti.mu.RLock()
	defer ti.mu.RUnlock()
	return ti.circuitID, ti.lastRotation
}

// sendControlCommand 发送控制命令
func (ti *TorInstance) sendControlCommand(cmd string) error {
	if ti.ControlConn == nil {
		return fmt.Errorf("控制连接未建立")
	}
	_, err := ti.ControlConn.Write([]byte(cmd))
	return err
}

// ========== 隧道计划集成：将 TorPool 作为隧道适配器 ==========

// TorPoolPlan TorPool 隧道计划（嵌入 Plan 复用字段）
type TorPoolPlan struct {
	Plan
	InstanceID int `json:"instance_id"` // 使用的 Tor 实例 ID
}

// PlanTorPool 生成 TorPool 类型的隧道计划
// 与 chisel/suo5 不同，TorPool 不需要部署远端进程，直接使用本地 Tor 实例
func PlanTorPool(o *PlanOpts) (*TorPoolPlan, error) {
	if o.CallbackHost == "" {
		return nil, fmt.Errorf("callback_host 必填")
	}

	// TorPool 使用预分配的实例，不需要额外分配监听端口
	// 这里复用 Plan 结构，但 Kind 设为 "socks"，Adapter 设为 "torpool"
	p := &TorPoolPlan{
		InstanceID: 1, // 默认使用第一个实例，实际部署时由 Manager 分配
	}

	// 复用 base 逻辑但简化
	user, pass, err := newAuth()
	if err != nil {
		return nil, err
	}
	_, err = randTag()
	if err != nil {
		return nil, err
	}

	listenHost := o.ListenHost
	if listenHost == "" {
		listenHost = "0.0.0.0"
	}

	p.Kind = KindSocks
	p.Adapter = AdapterTorPool
	p.TaskID = o.TaskID
	p.ViaSessionID = o.ViaSessionID
	p.ListenHost = listenHost
	p.ListenPort = 0 // TorPool 不需要额外监听端口
	p.PlatformAddr = "" // 无回连
	p.AuthUser = user
	p.AuthPass = pass
	p.AuthFile = ""
	p.ServerLog = ""
	p.RemoteDir = ""
	p.RemoteBin = ""
	p.RemoteLog = ""
	p.VerifyAddr = o.VerifyAddr

	// SocksPort 由 TorPool 实例决定，部署时填充
	p.SocksPort = 0

	return p, nil
}

// DeployTorPool 部署 TorPool 隧道（本地启动 Tor 实例）
// 返回部署后的计划（含实际 SocksPort）
func DeployTorPool(ctx context.Context, pool *TorPool, taskID, sessionID int64, dataDir string) (*TorPoolPlan, error) {
	// 选择一个健康的实例
	instances := pool.GetAllInstances()
	var selected *TorInstance
	for _, inst := range instances {
		if inst.IsRunning() {
			selected = inst
			break
		}
	}
	if selected == nil {
		return nil, fmt.Errorf("无可用 Tor 实例")
	}

	plan, err := PlanTorPool(&PlanOpts{
		TaskID:       taskID,
		ViaSessionID: sessionID,
		CallbackHost: "127.0.0.1", // 本地
		DataDir:      dataDir,
	})
	if err != nil {
		return nil, err
	}

	plan.InstanceID = selected.ID
	plan.SocksPort = selected.SOCKSPort
	plan.PlatformAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(selected.SOCKSPort))

	// 生成 authfile（虽然 Tor 不需要，但保持接口一致）
	_ = os.WriteFile(plan.AuthFile, []byte(plan.AuthfileContent()), 0o600)

	return plan, nil
}

// TorPoolUpstreamURL 生成 TorPool 的上游代理 URL
// 用于 taskproxy.go 的 pickUpstream 逻辑
func TorPoolUpstreamURL(pool *TorPool, instanceID int) string {
	inst, ok := pool.GetInstance(instanceID)
	if !ok {
		return ""
	}
	return "socks5://" + inst.GetSOCKSAddr()
}

// TorPoolConfigFromDB 从数据库配置加载 TorPool 配置
func TorPoolConfigFromDB(settings map[string]string) *TorPoolConfig {
	cfg := DefaultTorPoolConfig()

	if v := settings["torpool_instance_count"]; v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.InstanceCount = n
		}
	}
	if v := settings["torpool_socks_port_start"]; v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.SOCKSPortStart = n
		}
	}
	if v := settings["torpool_control_port_start"]; v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.ControlPortStart = n
		}
	}
	if v := settings["torpool_data_dir"]; v != "" {
		cfg.DataDir = v
	}
	if v := settings["torpool_tor_binary"]; v != "" {
		cfg.TorBinary = v
	}
	if v := settings["torpool_circuit_period"]; v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.CircuitPeriod = n
		}
	}
	if v := settings["torpool_circuit_timeout"]; v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.CircuitTimeout = n
		}
	}
	if v := settings["torpool_entry_nodes"]; v != "" {
		cfg.EntryNodes = v
	}
	if v := settings["torpool_exit_nodes"]; v != "" {
		cfg.ExitNodes = v
	}
	if v := settings["torpool_strict_nodes"]; v != "" {
		cfg.StrictNodes = v == "true" || v == "1"
	}
	if v := settings["torpool_control_password"]; v != "" {
		cfg.ControlPassword = v
	}
	if v := settings["torpool_rotation_interval"]; v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.RotationInterval = n
		}
	}
	if v := settings["torpool_health_check_interval"]; v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.HealthCheckInterval = n
		}
	}

	return cfg
}

// TorPoolConfigToDB 生成数据库设置键值
func TorPoolConfigToDB(cfg *TorPoolConfig) map[string]string {
	return map[string]string{
		"torpool_instance_count":        strconv.Itoa(cfg.InstanceCount),
		"torpool_socks_port_start":      strconv.Itoa(cfg.SOCKSPortStart),
		"torpool_control_port_start":    strconv.Itoa(cfg.ControlPortStart),
		"torpool_data_dir":              cfg.DataDir,
		"torpool_tor_binary":            cfg.TorBinary,
		"torpool_circuit_period":        strconv.Itoa(cfg.CircuitPeriod),
		"torpool_circuit_timeout":       strconv.Itoa(cfg.CircuitTimeout),
		"torpool_entry_nodes":           cfg.EntryNodes,
		"torpool_exit_nodes":            cfg.ExitNodes,
		"torpool_strict_nodes":          strconv.FormatBool(cfg.StrictNodes),
		"torpool_control_password":      cfg.ControlPassword,
		"torpool_rotation_interval":     strconv.Itoa(cfg.RotationInterval),
		"torpool_health_check_interval": strconv.Itoa(cfg.HealthCheckInterval),
	}
}

// TorPoolStatusJSON 序列化状态用于 API
func (p *TorPool) TorPoolStatusJSON() ([]byte, error) {
	stats := p.Stats()
	return json.Marshal(stats)
}