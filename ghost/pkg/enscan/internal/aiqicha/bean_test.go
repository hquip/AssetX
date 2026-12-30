package aiqicha

import (
	"testing"

	"github.com/tidwall/gjson"
)

// parseList 把 JSON 数组字符串解析成 []gjson.Result，便于构造 decodeListPids 的输入。
func parseList(t *testing.T, raw string) []gjson.Result {
	t.Helper()
	r := gjson.Parse(raw)
	if !r.IsArray() {
		t.Fatalf("测试输入不是数组: %s", raw)
	}
	return r.Array()
}

func TestDecodeListPids_DDW1(t *testing.T) {
	// ddw=1 映射: 4<->5, 6<->7, 8<->9 (0/1/2/3 不变)。
	// pid "456" -> "547"。
	in := parseList(t, `[{"pid":"456","entName":"甲公司"}]`)
	out := decodeListPids(in, 1)
	if got := out[0].Get("pid").String(); got != "547" {
		t.Fatalf("ddw=1 解码错误: got %q want %q", got, "547")
	}
	// 其它字段保持不变。
	if got := out[0].Get("entName").String(); got != "甲公司" {
		t.Fatalf("非 pid 字段被破坏: got %q", got)
	}
}

func TestDecodeListPids_DDW2(t *testing.T) {
	// ddw=2 映射: 4->6,5->8,6->9,7->4,8->5,9->7 (0/1/2/3 不变)。
	// pid "456" -> "689"。
	in := parseList(t, `[{"pid":"456"}]`)
	out := decodeListPids(in, 2)
	if got := out[0].Get("pid").String(); got != "689" {
		t.Fatalf("ddw=2 解码错误: got %q want %q", got, "689")
	}
}

func TestDecodeListPids_DDWZeroNoChange(t *testing.T) {
	in := parseList(t, `[{"pid":"456"}]`)
	out := decodeListPids(in, 0)
	if got := out[0].Get("pid").String(); got != "456" {
		t.Fatalf("ddw=0 不应改动 pid: got %q", got)
	}
}

func TestDecodeListPids_UnknownDDWNoChange(t *testing.T) {
	// ddw 取值超出 {1,2}(例如缺失时 gjson 返回 0，或异常值 3)一律不改。
	in := parseList(t, `[{"pid":"456"}]`)
	out := decodeListPids(in, 3)
	if got := out[0].Get("pid").String(); got != "456" {
		t.Fatalf("未知 ddw 不应改动 pid: got %q", got)
	}
}

func TestDecodeListPids_EmptyPidSkipped(t *testing.T) {
	// 空 pid 的 item 跳过，不 panic，不误写。
	in := parseList(t, `[{"pid":"","entName":"无pid"},{"pid":"456"}]`)
	out := decodeListPids(in, 1)
	if got := out[0].Get("pid").String(); got != "" {
		t.Fatalf("空 pid 应保持为空: got %q", got)
	}
	if got := out[1].Get("pid").String(); got != "547" {
		t.Fatalf("同批非空 pid 应正常解码: got %q", got)
	}
}
