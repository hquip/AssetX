package engine

import "testing"

// TestKeyRelayExhaustion 验证多 key 接力的核心状态机：
// 依次耗尽 k0→k1→k2，每次都能切到下一个未耗尽 key，全部耗尽后停止。
func TestKeyRelayExhaustion(t *testing.T) {
	be := NewBaseEngine("test")
	be.SetKeys([]string{"k0", "k1", "k2"})

	if got := be.CurrentKey(); got != "k0" {
		t.Fatalf("初始 key 应为 k0，实际 %s", got)
	}
	if !be.HasUsableKey() {
		t.Fatal("初始应有可用 key")
	}

	// k0 耗尽 → 切到 k1
	be.MarkCurrentKeyExhausted()
	if !be.SwitchToNextUsableKey() {
		t.Fatal("k0 耗尽后应能切到下一个可用 key")
	}
	if got := be.CurrentKey(); got != "k1" {
		t.Fatalf("应切到 k1，实际 %s", got)
	}

	// k1 耗尽 → 切到 k2
	be.MarkCurrentKeyExhausted()
	if !be.SwitchToNextUsableKey() {
		t.Fatal("k1 耗尽后应能切到 k2")
	}
	if got := be.CurrentKey(); got != "k2" {
		t.Fatalf("应切到 k2，实际 %s", got)
	}

	// k2 耗尽 → 无可用 key（不回绕到已耗尽的 k0/k1，避免死循环）
	be.MarkCurrentKeyExhausted()
	if be.SwitchToNextUsableKey() {
		t.Fatal("全部耗尽后不应再切出可用 key")
	}
	if be.HasUsableKey() {
		t.Fatal("全部耗尽后 HasUsableKey 应为 false")
	}
}

// TestSwitchDoesNotWrapToExhausted 验证两 key 全耗尽后不会回绕到已耗尽 key。
func TestSwitchDoesNotWrapToExhausted(t *testing.T) {
	be := NewBaseEngine("test")
	be.SetKeys([]string{"k0", "k1"})

	be.MarkCurrentKeyExhausted() // k0 耗尽
	if !be.SwitchToNextUsableKey() || be.CurrentKey() != "k1" {
		t.Fatalf("应切到 k1，实际 %s", be.CurrentKey())
	}
	be.MarkCurrentKeyExhausted() // k1 也耗尽
	if be.SwitchToNextUsableKey() {
		t.Fatal("两个 key 都耗尽后不应回绕到已耗尽的 k0")
	}
}

// TestSingleKeyRelay 单 key 耗尽后应无可切换 key（真实流程：先 Mark 再 Switch）。
func TestSingleKeyRelay(t *testing.T) {
	be := NewBaseEngine("test")
	be.SetKey("only")
	if !be.HasUsableKey() {
		t.Fatal("初始应有可用 key")
	}
	be.MarkCurrentKeyExhausted()
	if be.SwitchToNextUsableKey() {
		t.Fatal("单 key 耗尽后应无可切换的可用 key")
	}
	if be.HasUsableKey() {
		t.Fatal("单 key 耗尽后应无可用 key")
	}
}

// TestSetKeysResetsExhaustion 重新 SetKeys 应重置耗尽标记。
func TestSetKeysResetsExhaustion(t *testing.T) {
	be := NewBaseEngine("test")
	be.SetKeys([]string{"a", "b"})
	be.MarkCurrentKeyExhausted()
	be.SetKeys([]string{"x", "y", "z"}) // 重置
	if !be.HasUsableKey() || be.CurrentKey() != "x" {
		t.Fatalf("重新 SetKeys 后应全部可用且回到首个 key，实际 current=%s usable=%v", be.CurrentKey(), be.HasUsableKey())
	}
}

// TestIsQuotaError 验证额度错误识别：额度/积分/账号类应切 key，语法/参数类不切。
func TestIsQuotaError(t *testing.T) {
	quota := []string{
		"[-700] 账号无效",
		"FOFA币不足",
		"今日查询次数已用尽",
		"积分不足",
		"quota exceeded",
		"insufficient credit",
		"rate limit exceeded",
		"该语法需要会员权限", // 含"会员"强信号，即使带"语法"也按额度处理
		"token expired",
		"401 Unauthorized",
	}
	for _, m := range quota {
		if !IsQuotaError(m) {
			t.Errorf("应判为额度错误（需切 key）: %q", m)
		}
	}

	nonQuota := []string{
		"查询语法错误",
		"syntax error near 'xx'",
		"参数格式不正确",
		"",
		"no result found",
	}
	for _, m := range nonQuota {
		if IsQuotaError(m) {
			t.Errorf("不应判为额度错误（不该切 key）: %q", m)
		}
	}
}
