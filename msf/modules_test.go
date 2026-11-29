package msf

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestCatalogModulesExist 验证「有模块就能打」的前提：决策层给出的每个候选，
// 在本地 MSF 树里都必须有对应 .rb。缺一个，那条候选永远只会走 module_missing。
//
//	METASPLOIT_ROOT=<源树或安装根> go test ./msf -run TestCatalogModulesExist -v
func TestCatalogModulesExist(t *testing.T) {
	root := strings.TrimSpace(os.Getenv("METASPLOIT_ROOT"))
	if root == "" {
		if runtime.GOOS == "windows" {
			root = `C:\metasploit-framework`
		} else {
			root = "/opt/metasploit-framework"
		}
	}
	dir := ""
	for _, c := range []string{
		filepath.Join(root, "modules"),
		filepath.Join(root, "embedded", "framework", "modules"),
	} {
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			dir = c
			break
		}
	}
	if dir == "" {
		t.Skipf("找不到 MSF 模块目录（%s），跳过", root)
	}

	mods := Modules()
	if len(mods) == 0 {
		t.Fatal("catalog 为空")
	}
	var missing []string
	for _, m := range mods {
		typeDir := map[string]string{"exploit": "exploits", "auxiliary": "auxiliary", "post": "post"}[strings.SplitN(m, "/", 2)[0]]
		if typeDir == "" {
			missing = append(missing, m+"（未知模块类型）")
			continue
		}
		p := filepath.Join(dir, typeDir, filepath.FromSlash(strings.SplitN(m, "/", 2)[1])+".rb")
		if _, err := os.Stat(p); err != nil {
			missing = append(missing, m)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("%d/%d 个候选指向不存在的模块（永远打不了）：\n  %s",
			len(missing), len(mods), strings.Join(missing, "\n  "))
	}
	t.Logf("%d 个候选模块全部存在于 %s", len(mods), dir)
}
