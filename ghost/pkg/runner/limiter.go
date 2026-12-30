package runner

import (
	"context"
	"sync"
	"time"
)

// Limiter 组合了两件事，且**没有后台 goroutine**、ctx 可取消：
//  1. 并发上限——带缓冲的信号量，真正限制同时在跑的 source 数；
//  2. 启动 QPS 限速——令牌桶的「时间版」实现，控制 source 的启动速率。
//
// 旧实现把两者混为一谈（Wait 拿走令牌却从不归还），既不是并发上限、
// 也没有稳定的 QPS 控制。现在 Acquire 先抢一个并发槽再按 QPS 节流，
// 用完必须 Release 归还并发槽。
type Limiter struct {
	slots chan struct{} // 并发信号量：容量 = 最大并发

	mu       sync.Mutex
	interval time.Duration // 相邻两次启动的最小间隔；0 = 不做 QPS 限速
	next     time.Time     // 下一次允许启动的时间点
}

// NewLimiter 创建限速器。
//   - concurrency：最大并发 source 数（<=0 视为 1）
//   - qps：每秒启动上限（<=0 关闭限速，仅保留并发上限）
func NewLimiter(concurrency, qps int) *Limiter {
	if concurrency <= 0 {
		concurrency = 1
	}
	l := &Limiter{slots: make(chan struct{}, concurrency)}
	for i := 0; i < concurrency; i++ {
		l.slots <- struct{}{}
	}
	if qps > 0 {
		l.interval = time.Second / time.Duration(qps)
	}
	return l
}

// reserve 返回本次启动需要等待的时长（令牌桶的时间版，无需 goroutine）。
func (l *Limiter) reserve() time.Duration {
	if l.interval <= 0 {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	wait := l.next.Sub(now)
	l.next = l.next.Add(l.interval)
	return wait
}

// Acquire 获取一个并发槽（必要时阻塞），再按 QPS 节流。
// 返回 nil 时调用方必须在用完后调用 Release()。ctx 取消则返回其错误且不占用槽。
func (l *Limiter) Acquire(ctx context.Context) error {
	select {
	case <-l.slots:
	case <-ctx.Done():
		return ctx.Err()
	}
	if wait := l.reserve(); wait > 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case <-t.C:
		case <-ctx.Done():
			l.slots <- struct{}{} // 已拿到并发槽但 ctx 取消：归还，避免泄漏
			return ctx.Err()
		}
	}
	return nil
}

// Release 归还一个并发槽，必须与成功的 Acquire 配对调用。
func (l *Limiter) Release() {
	select {
	case l.slots <- struct{}{}:
	default:
	}
}
