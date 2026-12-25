package rdgw

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
)

const (
	MaxBuffer      = 1 << 21
	maxBufferLimit = MaxBuffer * 2
	// Pause 发出到对端 OnPause 生效之间仍有约 1 MiB/连接的在途数据；
	// 将暂停/恢复水位前移，为 4 MiB 硬上限留足余量，并保留 3 倍滞回区间避免抖动。
	pauseThreshold  = MaxBuffer / 8
	resumeThreshold = MaxBuffer / 32
)

var errReadBufferLimit = fmt.Errorf("remotedialer read buffer exceeded %d bytes", maxBufferLimit)

type readBuffer struct {
	id, readCount, offerCount int64
	cond                      sync.Cond
	deadline                  time.Time
	buf                       bytes.Buffer
	err                       error
	backPressure              *backPressure
}

func newReadBuffer(id int64, backPressure *backPressure) *readBuffer {
	return &readBuffer{
		id:           id,
		backPressure: backPressure,
		cond: sync.Cond{
			L: &sync.Mutex{},
		},
	}
}

func (r *readBuffer) Status() string {
	r.cond.L.Lock()
	defer r.cond.L.Unlock()
	return fmt.Sprintf("%d/%d", r.readCount, r.offerCount)
}

func (r *readBuffer) SetDeadline(deadline time.Time) {
	r.cond.L.Lock()
	r.deadline = deadline
	r.cond.Broadcast()
	r.cond.L.Unlock()
}

func (r *readBuffer) Offer(reader io.Reader) error {
	var total int64
	var pending []byte
	for {
		src := reader
		if len(pending) > 0 {
			src = io.MultiReader(bytes.NewReader(pending), reader)
			pending = nil
		}

		var (
			waitForRead  bool
			wasPaused    bool
			pauseOrdered bool
			offerErr     error
		)
		func() {
			r.cond.L.Lock()
			defer r.cond.L.Unlock()

			if r.err != nil {
				offerErr = r.err
				return
			}

			remaining := int64(maxBufferLimit - r.buf.Len())
			if remaining <= 0 {
				waitForRead = true
				return
			}

			// 只向内存缓冲写入剩余容量，并额外探测一个字节判断是否还有数据。
			n, err := io.Copy(&r.buf, io.LimitReader(src, remaining))
			r.offerCount += n
			total += n
			if err != nil {
				offerErr = err
				return
			}

			if n == remaining {
				var extra [1]byte
				extraN, extraErr := io.ReadFull(src, extra[:])
				if extraN > 0 {
					// 单条消息自身超过 4 MiB 硬上限时直接拒绝；
					// 多条消息累积到上限时等待读端消费，避免 Pause 生效前的在途数据误杀连接。
					if total >= maxBufferLimit {
						offerErr = errReadBufferLimit
						return
					}
					pending = extra[:extraN]
					waitForRead = true
					return
				}
				if extraErr != nil && !errors.Is(extraErr, io.EOF) && !errors.Is(extraErr, io.ErrUnexpectedEOF) {
					offerErr = extraErr
					return
				}
			}

			if n > 0 {
				r.cond.Broadcast()
			}
			if r.buf.Len() > pauseThreshold {
				// 在 r.cond.L 内固定 Pause 的顺序，但把实际消息发送留到锁外，
				// 避免 Pause 写回调访问 readBuffer 时与 r.cond.L 死锁。
				wasPaused, pauseOrdered = r.backPressure.beginPause(), true
			}
		}()
		if pauseOrdered {
			if err := r.backPressure.endPause(wasPaused); err != nil && offerErr == nil {
				offerErr = err
			}
		}
		if offerErr != nil {
			return offerErr
		}
		if !waitForRead {
			return nil
		}

		// 缓冲已满，等待 Read 消费或连接关闭/超时；等待期间释放 r.cond.L，
		// 使读端与 Close/SetDeadline 都能唤醒当前 Offer。
		r.cond.L.Lock()
		for r.buf.Len() >= maxBufferLimit && r.err == nil && (r.deadline.IsZero() || time.Now().Before(r.deadline)) {
			var t *time.Timer
			if !r.deadline.IsZero() {
				t = time.AfterFunc(r.deadline.Sub(time.Now()), func() {
					r.cond.L.Lock()
					r.cond.Broadcast()
					r.cond.L.Unlock()
				})
			}
			r.cond.Wait()
			if t != nil {
				t.Stop()
			}
		}
		waitErr := r.err
		deadlineExceeded := !r.deadline.IsZero() && !time.Now().Before(r.deadline)
		r.cond.L.Unlock()
		if waitErr != nil {
			return waitErr
		}
		if deadlineExceeded {
			return errors.New("deadline exceeded")
		}
	}
}

func (r *readBuffer) Read(b []byte) (int, error) {
	for {
		r.cond.L.Lock()
		if r.buf.Len() > 0 {
			n, err := r.buf.Read(b)
			if err != nil {
				// bytes.Buffer 在 Len() > 0 时通常不会返回错误；若内部不变量被破坏，
				// 将错误限制在当前连接，避免整个进程因单条隧道崩溃。
				readErr := fmt.Errorf("read buffer invariant violated: %w", err)
				r.err = readErr
				r.cond.Broadcast()
				r.cond.L.Unlock()
				return 0, readErr
			}
			r.readCount += int64(n)
			r.cond.Broadcast()
			var wasPaused bool
			var resumeOrdered bool
			if r.buf.Len() < resumeThreshold {
				// 与 Offer 的 Pause 共用 r.cond.L 固定顺序，保证 Pause/Resume 消息不反序。
				wasPaused, resumeOrdered = r.backPressure.beginResume(), true
			}
			r.cond.L.Unlock()
			if resumeOrdered {
				if err := r.backPressure.endResume(wasPaused); err != nil {
					return n, err
				}
			}
			return n, nil
		}

		if r.buf.Cap() > MaxBuffer/8 {
			logrus.Debugf("resetting remotedialer buffer id=%d to zero, old cap %d", r.id, r.buf.Cap())
			r.buf = bytes.Buffer{}
		}

		if r.err != nil {
			r.cond.L.Unlock()
			return 0, r.err
		}

		now := time.Now()
		if !r.deadline.IsZero() {
			if now.After(r.deadline) {
				r.cond.L.Unlock()
				return 0, errors.New("deadline exceeded")
			}
		}

		var t *time.Timer
		if !r.deadline.IsZero() {
			t = time.AfterFunc(r.deadline.Sub(now), func() {
				r.cond.L.Lock()
				r.cond.Broadcast()
				r.cond.L.Unlock()
			})
		}
		r.cond.Wait()
		if t != nil {
			t.Stop()
		}
		r.cond.L.Unlock()
	}
}

func (r *readBuffer) Close(err error) error {
	r.cond.L.Lock()
	defer r.cond.L.Unlock()
	if r.err == nil {
		r.err = err
	}
	r.cond.Broadcast()
	return nil
}
