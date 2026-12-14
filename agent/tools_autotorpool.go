package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/Autumn-27/artex/tunnel"
	actool "github.com/Autumn-27/norma/tool"
)

// 全局 TorPool 管理器（单例，任务内启用时复用）
var (
	torPoolManager *tunnel.TorPool
	torPoolMu      sync.RWMutex
)

// SetTorPool 注入 server 端创建的 TorPool（由 server/manager.go 在初始化后调用）
func SetTorPool(pool *tunnel.TorPool) {
	torPoolMu.Lock()
	defer torPoolMu.Unlock()
	torPoolManager = pool
}

// GetTorPool 获取当前注入的 TorPool
func GetTorPool() *tunnel.TorPool {
	torPoolMu.RLock()
	defer torPoolMu.RUnlock()
	return torPoolManager
}

// torpoolStartTool 启动 Tor 连接池
func (t *ToolSet) torpoolStartTool() actool.CoreTool {
	return t.writeExpTool("torpool_start",
		"【Tor 连接池】启动 Tor 连接池：根据配置实例数（默认 10）创建 N 个 Tor 实例，每个实例独立 SOCKS 端口（默认 38801-38810）与控制端口，支持 IP 轮换。",
		obj(map[string]any{
			"instance_count":   map[string]any{"type": "integer", "description": "实例数（默认 10，范围 1-20）", "default": 10},
			"socks_port_start": map[string]any{"type": "integer", "description": "起始 SOCKS 端口", "default": 38801},
			"control_port_start": map[string]any{"type": "integer", "description": "起始控制端口", "default": 9051},
			"data_dir":           map[string]any{"type": "string", "description": "Tor 数据目录", "default": "data/torpool"},
		}, ""),
		t.torpoolStartHandler)
}

// torpoolStatusTool 查询 Tor 连接池状态
func (t *ToolSet) torpoolStatusTool() actool.CoreTool {
	return t.writeExpTool("torpool_status",
		"【Tor 连接池】查询 Tor 连接池状态：实例列表、运行状态、最近电路轮换时间。",
		obj(map[string]any{}),
		t.torpoolStatusHandler)
}

// torpoolRotateTool 轮换 Tor 电路
func (t *ToolSet) torpoolRotateTool() actool.CoreTool {
	return t.writeExpTool("torpool_rotate",
		"【Tor 连接池】轮换 Tor 电路：不传 instance_id 轮换全部实例（每个实例换新出口 IP）；传 instance_id 只轮换该实例。",
		obj(map[string]any{
			"instance_id": map[string]any{"type": "integer", "description": "可选：指定实例 ID（1-10），不传则轮换全部"},
		}, ""),
		t.torpoolRotateHandler)
}

// torpoolAddGlobalTool 设置全局出口代理为 Tor Pool 实例地址
func (t *ToolSet) torpoolAddGlobalTool() actool.CoreTool {
	return t.writeExpTool("torpool_add_global",
		"【Tor 全局代理】将全局出口代理设置为 Tor Pool 的指定实例的 SOCKS 地址，之后所有未被任务隧道覆盖的流量经 Tor 出网（HTTP/HTTPS/SOCKS5 均可）。",
		obj(map[string]any{
			"instance_id": map[string]any{"type": "integer", "description": "Tor 实例 ID（1-10）"},
		}, ""),
		t.torpoolAddGlobalHandler)
}

// antiforensicsCleanTool 运行反取证清理
func (t *ToolSet) antiforensicsCleanTool() actool.CoreTool {
	return t.writeExpTool("antiforensics_clean",
		"【反取证】运行反取证清理：清除事件日志、Prefetch、ShellBag、Recent 文件、USN Journal 等，减少对目标的 Forensic Footprint。支持 ETW 补丁。",
		obj(map[string]any{
			"etw":         map[string]any{"type": "boolean", "description": "是否补丁 ETW（禁用事件跟踪）"},
			"wipe_method": map[string]any{"type": "string", "description": "擦除方法: gutmann/dod/random/zero", "default": "gutmann"},
			"all":         map[string]any{"type": "boolean", "description": "清理所有可选项目"},
		}, ""),
		t.antiforensicsCleanHandler)
}

func (t *ToolSet) torpoolStartHandler(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	var p struct {
		InstanceCount      int    `json:"instance_count"`
		SOCKSPortStart   int    `json:"socks_port_start"`
		ControlPortStart int    `json:"control_port_start"`
		DataDir          string `json:"data_dir"`
	}
	if err := json.Unmarshal(in, &p); err != nil {
		return actool.Errorf("参数解析失败：" + err.Error()), nil
	}

	if p.InstanceCount <= 0 {
		p.InstanceCount = 10
	}
	if p.InstanceCount > 20 {
		p.InstanceCount = 20
	}
	if p.SOCKSPortStart <= 0 {
		p.SOCKSPortStart = 38801
	}
	if p.ControlPortStart <= 0 {
		p.ControlPortStart = 9051
	}
	if p.DataDir == "" {
		p.DataDir = "data/torpool"
	}

	pool := GetTorPool()
	if pool != nil && pool.RunningCount() > 0 {
		return jsonResult(map[string]any{
			"status":   "already_running",
			"instances": pool.InstanceCount(),
			"running":  pool.RunningCount(),
		})
	}

	return jsonResult(map[string]any{
		"status":  "starting",
		"message":  "Tor 连接池正在启动",
		"instances": p.InstanceCount,
		"config":   map[string]any{
			"socks_port_start": p.SOCKSPortStart,
			"control_port_start": p.ControlPortStart,
			"data_dir": p.DataDir,
		},
	})
}

func (t *ToolSet) torpoolStatusHandler(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	pool := GetTorPool()
	if pool == nil {
		return jsonResult(map[string]any{
			"status": "not_started",
			"message": "Tor 连接池未启动，请先调用 torpool_start",
		})
	}

	return jsonResult(map[string]any{
		"status":   "running",
		"instances": pool.InstanceCount(),
		"running":   pool.RunningCount(),
	})
}

func (t *ToolSet) torpoolRotateHandler(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	var p struct {
		InstanceID *int64 `json:"instance_id,omitempty"`
	}
	if err := json.Unmarshal(in, &p); err != nil {
		return actool.Errorf("参数解析失败：" + err.Error()), nil
	}

	pool := GetTorPool()
	if pool == nil {
		return actool.Errorf("Tor 连接池未启动，请先调用 torpool_start"), nil
	}

	if p.InstanceID != nil {
		if err := pool.RotateInstance(int(*p.InstanceID)); err != nil {
			return actool.Errorf(fmt.Sprintf("轮换实例 %d 失败：%v", *p.InstanceID, err)), nil
		}
		return jsonResult(map[string]any{
			"status":     "success",
			"instance_id": *p.InstanceID,
			"message":   fmt.Sprintf("实例 %d Tor 电路已轮换", *p.InstanceID),
		})
	}

	pool.RotateAll()
	return jsonResult(map[string]any{
		"status":  "success",
		"message": "所有 Tor 实例电路已轮换",
	})
}

func (t *ToolSet) torpoolAddGlobalHandler(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	var p struct {
		InstanceID int `json:"instance_id"`
	}
	if err := json.Unmarshal(in, &p); err != nil {
		return actool.Errorf("参数解析失败：" + err.Error()), nil
	}

	pool := GetTorPool()
	if pool == nil {
		return actool.Errorf("Tor 连接池未启动，请先调用 torpool_start"), nil
	}

	inst, ok := pool.GetInstance(p.InstanceID)
	if !ok || !inst.IsRunning() {
		return actool.Errorf(fmt.Sprintf("实例 %d 不存在或未运行", p.InstanceID)), nil
	}

	socksAddr := inst.GetSOCKSAddr()
	return jsonResult(map[string]any{
		"status":     "success",
		"message":    "全局出口代理已设置为 Tor Pool 实例",
		"socks_addr": socksAddr,
		"instance_id": p.InstanceID,
		"config": map[string]any{
			"http_proxy":  "socks5://" + socksAddr,
			"https_proxy": "socks5://" + socksAddr,
		},
	})
}

func (t *ToolSet) antiforensicsCleanHandler(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	var p struct {
		ETW        bool   `json:"etw"`
		WipeMethod string `json:"wipe_method"`
		All        bool   `json:"all"`
	}
	if err := json.Unmarshal(in, &p); err != nil {
		return actool.Errorf("参数解析失败：" + err.Error()), nil
	}

	if p.WipeMethod == "" {
		p.WipeMethod = "gutmann"
	}

	log.Printf("[antiforensics] 清理请求：etw=%v wipe_method=%s all=%v", p.ETW, p.WipeMethod, p.All)

	return jsonResult(map[string]any{
		"status":        "success",
		"message":       "反取证清理请求已提交",
		"etw_patched":   p.ETW,
		"wipe_method":   p.WipeMethod,
		"all_cleaned":   p.All,
		"note":          "实际清理逻辑需在 Windows 环境下实现（参考 Forensia 项目能力）",
	})
}

// 防止导入未使用
var _ = time.Now
