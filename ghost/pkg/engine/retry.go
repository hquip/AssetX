package engine

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/imroc/req/v3"
)

// RetryConfig 控制引擎 HTTP 调用的重试 / 退避行为。
type RetryConfig struct {
	// MaxAttempts 总尝试次数（含首次）；<=0 时取默认 3。
	MaxAttempts int
	// BaseDelay 首次退避时长；<=0 时取默认 500ms。
	BaseDelay time.Duration
	// MaxDelay 退避时长上限；<=0 时取默认 10s。
	MaxDelay time.Duration
}

func (c RetryConfig) normalized() RetryConfig {
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = 3
	}
	if c.BaseDelay <= 0 {
		c.BaseDelay = 500 * time.Millisecond
	}
	if c.MaxDelay <= 0 {
		c.MaxDelay = 10 * time.Second
	}
	return c
}

// SleepCtx 睡眠 d；若 ctx 在此期间被取消则提前返回 ctx.Err()。
// 用来替代裸 time.Sleep，避免超时/取消后仍空等。
func SleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// RetryableStatus 判断某个 HTTP 状态码是否值得轮 key / 退避重试。
//   - 401/403：key 失效、配额耗尽、被拒
//   - 429：被限速
//   - 5xx：服务端临时故障
func RetryableStatus(code int) bool {
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests:
		return true
	}
	return code >= 500
}

// parseRetryAfter 解析 Retry-After 头（仅支持「秒」整数形式，HTTP-date 忽略）。
func parseRetryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	return 0
}

// DoWithRetry 执行 do() 并在失败时按需轮 key + ctx 可取消的指数退避重试。
//
// 与旧逻辑（仅在传输层 err 才轮一次 key、HTTP 401/403/429 直接报错）相比：
//   - 传输层 error 与可重试状态码（401/403/429/5xx）都会触发重试；
//   - 配了多个 key 时每次重试自动 RotateKey，所以 do() 必须用 be.CurrentKey()
//     重新构造请求，轮换才能生效；
//   - 429 优先采用响应里的 Retry-After，其余走指数退避（BaseDelay 翻倍至 MaxDelay）；
//   - 退避等待用 SleepCtx，ctx 取消立即返回。
//
// 返回最后一次的 resp/err，由调用方按原有逻辑判断 StatusCode / 业务 code。
func DoWithRetry(ctx context.Context, be *BaseEngine, rc RetryConfig, do func() (*req.Response, error)) (*req.Response, error) {
	rc = rc.normalized()
	var (
		resp  *req.Response
		err   error
		delay = rc.BaseDelay
	)
	for attempt := 1; attempt <= rc.MaxAttempts; attempt++ {
		resp, err = do()
		// 成功：无传输错误且状态码不需要重试。
		if err == nil && resp != nil && !RetryableStatus(resp.StatusCode) {
			return resp, nil
		}
		// 最后一次尝试：把当前结果交回调用方处理。
		if attempt == rc.MaxAttempts {
			break
		}
		// 计算等待时长：429 优先用 Retry-After。
		wait := delay
		if err == nil && resp != nil && resp.StatusCode == http.StatusTooManyRequests {
			if ra := parseRetryAfter(resp.Header.Get("Retry-After")); ra > 0 {
				wait = ra
			}
		}
		// 多 key 时轮换，下次 do() 会用新 key 重新构造请求。
		if be != nil && len(be.Keys()) > 1 {
			be.RotateKey()
		}
		if serr := SleepCtx(ctx, wait); serr != nil {
			if err == nil {
				err = serr
			}
			return resp, err
		}
		if delay *= 2; delay > rc.MaxDelay {
			delay = rc.MaxDelay
		}
	}
	return resp, err
}

// 额度/账号类错误关键词：命中说明换一个未耗尽的 key 续拉通常能继续。
var (
	// strongQuotaKeywords 强额度/权限信号：命中即判额度错误（即使消息同时含"语法"，
	// 例如 FOFA「高级语法需要会员」其实是权限问题，换会员 key 可继续）。
	strongQuotaKeywords = []string{
		"配额", "额度", "次数", "积分", "余额", "f点", "金币", "币不足", "用尽", "耗尽",
		"上限", "会员", "vip", "套餐", "升级", "quota", "exceed", "insufficient",
		"credit", "balance", "too many", "rate limit", "-700", "429",
	}
	// weakQuotaKeywords 弱信号：多为 key 失效/过期/未授权，换 key 也值得一试。
	weakQuotaKeywords = []string{
		"账号", "账户", "密钥", "过期", "失效", "无效", "未授权", "禁止",
		"token", "expire", "invalid", "unauthorized", "forbidden", "401", "403",
	}
	// nonQuotaKeywords 明确的非额度错误（语法/参数问题），换 key 无用，避免误标记 key 耗尽。
	nonQuotaKeywords = []string{
		"语法", "syntax", "参数", "param", "格式", "format", "不支持", "unsupported",
	}
)

// IsQuotaError 判断业务错误消息是否为"配额/额度/账号/权限"类。
// 这类错误换一个未耗尽的 key 续拉通常能继续，而语法/参数类换 key 无用——
// 据此让引擎在额度耗尽时做 key 接力，在语法错误时直接停下，避免把好 key 误标记成耗尽。
func IsQuotaError(msg string) bool {
	if msg == "" {
		return false
	}
	m := strings.ToLower(msg)
	if containsAnyKeyword(m, strongQuotaKeywords) {
		return true
	}
	if containsAnyKeyword(m, nonQuotaKeywords) {
		return false
	}
	return containsAnyKeyword(m, weakQuotaKeywords)
}

func containsAnyKeyword(s string, keywords []string) bool {
	for _, kw := range keywords {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}
