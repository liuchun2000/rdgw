package rdgw

import (
	"context"
	"fmt"
	"sync"
)

type backPressure struct {
	cond sync.Cond
	c    *connection
	// paused 表示写端是否暂停；sentPause 表示本地读缓冲是否已向对端发出未配对的 Pause。
	paused    bool
	closed    bool
	ctrlMu    sync.Mutex
	sentPause bool
}

func newBackPressure(c *connection) *backPressure {
	return &backPressure{
		cond: sync.Cond{
			L: &sync.Mutex{},
		},
		c:      c,
		paused: false,
	}
}

// beginPause 在调用方持有 readBuffer.cond.L 时执行，用 ctrlMu 固定 Pause 的相对顺序；
// 实际消息发送由 endPause 在 readBuffer 锁外完成，避免与 readBuffer 回调互相等待。
func (b *backPressure) beginPause() bool {
	b.ctrlMu.Lock()
	wasPaused := b.sentPause
	b.sentPause = true
	return wasPaused
}

func (b *backPressure) endPause(wasPaused bool) error {
	defer b.ctrlMu.Unlock()
	if wasPaused {
		return nil
	}
	if err := b.c.Pause(); err != nil {
		return fmt.Errorf("pause connection: %w", err)
	}
	b.cond.L.Lock()
	b.paused = true
	b.cond.L.Unlock()
	return nil
}

// beginResume 与 beginPause 配对，同样在 readBuffer.cond.L 内固定顺序。
func (b *backPressure) beginResume() bool {
	b.ctrlMu.Lock()
	wasPaused := b.sentPause
	b.sentPause = false
	return wasPaused
}

func (b *backPressure) endResume(wasPaused bool) error {
	defer b.ctrlMu.Unlock()
	if !wasPaused {
		return nil
	}
	if err := b.c.Resume(); err != nil {
		return fmt.Errorf("resume connection: %w", err)
	}
	b.cond.L.Lock()
	b.paused = false
	b.cond.Broadcast()
	b.cond.L.Unlock()
	return nil
}

func (b *backPressure) OnPause() {
	b.cond.L.Lock()
	defer b.cond.L.Unlock()

	b.paused = true
	b.cond.Broadcast()
}

func (b *backPressure) Close() {
	b.cond.L.Lock()
	defer b.cond.L.Unlock()

	b.closed = true
	b.cond.Broadcast()
}

func (b *backPressure) OnResume() {
	b.cond.L.Lock()
	defer b.cond.L.Unlock()

	b.paused = false
	b.cond.Broadcast()
}

func (b *backPressure) Pause() error {
	b.cond.L.Lock()
	defer b.cond.L.Unlock()
	if b.paused {
		return nil
	}
	if err := b.c.Pause(); err != nil {
		return fmt.Errorf("pause connection: %w", err)
	}
	b.paused = true
	return nil
}

func (b *backPressure) Resume() error {
	b.cond.L.Lock()
	defer b.cond.L.Unlock()
	if !b.paused {
		return nil
	}
	if err := b.c.Resume(); err != nil {
		return fmt.Errorf("resume connection: %w", err)
	}
	b.paused = false
	// 同步上游 PR #318：本地 Resume 清除暂停标记后需唤醒已在 Wait 中阻塞的写者，
	// 否则读缓冲自行排空时（未收到远端 OnResume）双向流会一直挂起。
	b.cond.Broadcast()
	return nil
}

// Wait 在连接暂停期间阻塞，直到 Resume/Close 唤醒。cancel 是本次 Write 的
// deadline context 取消函数：暂停等待期间保留 deadline 监视，使长期暂停的连接
// 仍能按写超时关闭；被唤醒后调用 cancel 停止该监视 goroutine，后续实际写超时
// 仍由 writeMessage 携带的 writeDeadline 保证。
// 注意 cancel 在 cond.Wait 之后调用（继承上游实现），不要提前取消，
// 否则暂停中的写将不再受 deadline 约束。
func (b *backPressure) Wait(cancel context.CancelFunc) {
	b.cond.L.Lock()
	defer b.cond.L.Unlock()

	for !b.closed && b.paused {
		b.cond.Wait()
		cancel()
	}
}
