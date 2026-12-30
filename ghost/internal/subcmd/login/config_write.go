package login

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/go-rod/rod/lib/launcher"
	"gopkg.in/yaml.v3"
)

// resolveChromeBin 选一个 Chrome/Chromium：显式配置 > 常见环境变量 > PATH 常见名 >
// go-rod 自带查找。与 browserburp/browser.go 的策略保持一致。
func resolveChromeBin(configured string) (string, bool) {
	if c := strings.TrimSpace(configured); c != "" {
		return c, true
	}
	for _, env := range []string{"CAPX_BROWSER", "ROD_BROWSER_BIN", "CHROME_BIN"} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			return v, true
		}
	}
	for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome", "msedge"} {
		if p, err := exec.LookPath(name); err == nil {
			return p, true
		}
	}
	return launcher.LookPath()
}

// writeCookieToConfig 就地更新配置文件里的 Cookie，尽量保留原有注释与格式
// （用 yaml.Node 增量改，而非整体 Marshal）。
//
//	section=="sources": 写 sources.<key>.cookie；extra 键写 sources.<key>.<k>
//	section=="cookies": 写顶层 cookies.<key>（bdziyi 三变体共用登录态）；
//	                    extra 键写 cookies.<k>
//
// 若文件不存在则新建最小结构。
func writeCookieToConfig(path, section, key, cookie string, extra map[string]string) error {
	var root yaml.Node

	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		if e := yaml.Unmarshal(data, &root); e != nil {
			return fmt.Errorf("解析配置 YAML: %w", e)
		}
	case os.IsNotExist(err):
		// 新建：构造一个空 document。
		root = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode}}}
	default:
		return fmt.Errorf("读配置: %w", err)
	}

	// 空文件 / 只有注释：Unmarshal 后 root 可能没有 Content。
	if root.Kind == 0 {
		root = yaml.Node{Kind: yaml.DocumentNode}
	}
	if len(root.Content) == 0 {
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.MappingNode})
	}
	doc := root.Content[0]
	if doc.Kind != yaml.MappingNode {
		return fmt.Errorf("配置根节点不是映射（YAML 结构异常）")
	}

	switch section {
	case "cookies":
		// 顶层 cookies.<key> = cookie；extra 键也写到顶层 cookies 段。
		cookiesMap := getOrCreateMap(doc, "cookies")
		setScalar(cookiesMap, key, cookie)
		for k, v := range extra {
			setScalar(cookiesMap, k, v)
		}
	default: // "sources"
		sources := getOrCreateMap(doc, "sources")
		siteMap := getOrCreateMap(sources, key)
		setScalar(siteMap, "cookie", cookie)
		for k, v := range extra {
			setScalar(siteMap, k, v)
		}
	}

	// 用 2 空格缩进（匹配项目配置既有风格；yaml.Marshal 默认 4 空格会把整个
	// 文件重排成无关 diff）。
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&root); err != nil {
		_ = enc.Close()
		return fmt.Errorf("序列化配置: %w", err)
	}
	if err := enc.Close(); err != nil {
		return fmt.Errorf("序列化配置: %w", err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		return fmt.Errorf("写配置: %w", err)
	}
	return nil
}

// getOrCreateMap 在映射节点 m 里找 key 对应的映射值，没有就创建一个空映射并挂上。
func getOrCreateMap(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			v := m.Content[i+1]
			if v.Kind != yaml.MappingNode {
				// 原来是别的类型（如空标量），替换成映射。
				nv := &yaml.Node{Kind: yaml.MappingNode}
				m.Content[i+1] = nv
				return nv
			}
			return v
		}
	}
	k := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
	v := &yaml.Node{Kind: yaml.MappingNode}
	m.Content = append(m.Content, k, v)
	return v
}

// setScalar 在映射节点 m 里设置 key=val（字符串标量），已存在则原地改值。
func setScalar(m *yaml.Node, key, val string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1].Kind = yaml.ScalarNode
			m.Content[i+1].Tag = "!!str"
			// 长 Cookie 用双引号风格，避免 YAML 把特殊字符解析错。
			m.Content[i+1].Style = yaml.DoubleQuotedStyle
			m.Content[i+1].Value = val
			return
		}
	}
	k := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
	v := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Style: yaml.DoubleQuotedStyle, Value: val}
	m.Content = append(m.Content, k, v)
}
