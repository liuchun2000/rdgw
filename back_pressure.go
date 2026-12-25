package rdgw

import (
	"context"
	"fmt"
	"sync"
)

type backPressure struct {
	cond   sync.Cond
	c      *connection
	paused bool
	closed bool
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

func (b *backPressure) Wait(cancel context.CancelFunc) {
	b.cond.L.Lock()
	defer b.cond.L.Unlock()

	for !b.closed && b.paused {
		b.cond.Wait()
		cancel()
	}
}
