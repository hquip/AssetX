package server

import "testing"

// TestResolveTargetConcurrency 锁定自动挡的两条底线：
//  1. 不放大用户授权的并发——开出来的并行目标数永远不超过 srcConcurrency，
//     真正的硬闸门是共享 Limiter（见 pkg/runner 的 TestSharedLimiterCapsConcurrencyAcrossRunners）；
//  2. 源数再多也不把并行度压成 1（见 autoTargetConcurrencyBatchFloor）。
//
// 第 2 条以前是反过来的（源多就串行），124 源那轮因此跑成完全串行、723 个目标要
// 9~10 小时。改的依据是占空比实测：18 源 + 30s 超时下单目标只占 0.84 个槽，
// 而公式估 5 个；124 源 + 45s 超时按同一模型是 4.3 个，公式估 31 个。
func TestResolveTargetConcurrency(t *testing.T) {
	cases := []struct {
		name     string
		explicit int
		srcConc  int
		numSrc   int
		numTgt   int
		want     int
	}{
		// 真实场景：18 个源配并发 30。单目标平均只占 ceil(18/4)=5 个槽，
		// 所以 ceil(30/5)=6 路才填满，再被自动挡上限压到 4。
		{"自动_源少于并发", 0, 30, 18, 724, autoTargetConcurrencyCap},
		// 源远多于并发：公式会算出 1（把源数当峰值占用），但墙钟由最慢的源决定，
		// 平均占用远小于源数。下限兜住，不退回串行。这是 124 源那轮跑成 9~10 小时的原因。
		{"自动_源远多于并发不再串行", 0, 30, 124, 724, autoTargetConcurrencyBatchFloor},
		{"自动_源刚好填满", 0, 30, 98, 724, autoTargetConcurrencyBatchFloor},
		// 用户明确设并发 1 就是要串行，自动挡不能偷偷并行。
		// 下限 = min(srcConcurrency, 4)，所以这条不需要特判就成立。
		{"自动_并发1保持串行", 0, 1, 18, 724, 1},
		// 下限跟着用户授权的槽数缩：并发 2 最多开 2 路，不超发。
		{"自动_低并发时下限跟着缩", 0, 2, 124, 724, 2},
		{"自动_代码默认并发10", 0, 10, 18, 724, autoTargetConcurrencyBatchFloor},
		// 极端：源只有 1 个，并发 30 → ceil(30/1)=30，被自动挡上限压到 4。
		{"自动_命中自动上限", 0, 30, 1, 724, autoTargetConcurrencyCap},
		// 目标数是硬上限：不能开出比目标还多的 worker。
		{"自动_受目标数限制", 0, 30, 2, 3, 3},
		{"单目标恒为1", 0, 100, 1, 1, 1},
		// 显式指定优先，但仍受上限和目标数约束。
		{"显式指定", 4, 30, 18, 724, 4},
		{"显式超上限被压回", 99, 30, 18, 724, maxTargetConcurrency},
		{"显式超目标数被压回", 8, 30, 18, 5, 5},
		// 退化输入不能返回 0（会让 worker 池一个都不起，整轮空跑）。
		{"零源", 0, 30, 0, 724, 1},
		{"负数显式值走自动", -3, 30, 18, 724, autoTargetConcurrencyCap},
		{"零目标", 0, 30, 18, 0, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := resolveTargetConcurrency(c.explicit, c.srcConc, c.numSrc, c.numTgt)
			if got != c.want {
				t.Fatalf("resolveTargetConcurrency(%d, %d, %d, %d) = %d, want %d",
					c.explicit, c.srcConc, c.numSrc, c.numTgt, got, c.want)
			}
			if got < 1 {
				t.Fatalf("并行度不能小于 1，得到 %d", got)
			}
		})
	}
}

// TestResolveTargetConcurrencyAutoNeverAmplifies 断言自动挡不会放大用户授权的并发。
// 共享 Limiter 才是真正的硬闸门（见 pkg/runner 的
// TestSharedLimiterCapsConcurrencyAcrossRunners），这条防的是有人日后把自动挡
// 改成「并发 × 系数」之类的放大式算法，或者悄悄抬高自动挡上限。
//
// 注意这里**没有**「少开一路就填不满」那条断言了。它的前提是「一个目标平均占用
// ceil(numSources/4) 个槽」，而实测证明这个估计在源多时会悲观 7 倍
// （见 autoTargetConcurrencyBatchFloor），照着它收紧只会把并行度压回 1。
func TestResolveTargetConcurrencyAutoNeverAmplifies(t *testing.T) {
	for _, srcConc := range []int{1, 2, 5, 10, 20, 30, 64} {
		for _, numSrc := range []int{1, 3, 18, 98, 124} {
			n := resolveTargetConcurrency(0, srcConc, numSrc, 1000)
			if n > autoTargetConcurrencyCap {
				t.Fatalf("srcConc=%d numSrc=%d: 自动挡给了 %d 路，超过上限 %d",
					srcConc, numSrc, n, autoTargetConcurrencyCap)
			}
			// 核心不变量：并行目标数不超过用户授权的 source 并发槽数。
			// 「并发 1 就串行」是它的特例，不需要单独特判。
			if n > srcConc {
				t.Fatalf("srcConc=%d numSrc=%d: 自动挡给了 %d 路，超过了用户授权的并发数",
					srcConc, numSrc, n)
			}
			// 目标够多时不该退回串行——那正是 124 源那轮跑成 9~10 小时的原因。
			if want := min(srcConc, autoTargetConcurrencyBatchFloor); n < want {
				t.Fatalf("srcConc=%d numSrc=%d: 自动挡给了 %d 路，低于下限 %d",
					srcConc, numSrc, n, want)
			}
		}
	}
}
