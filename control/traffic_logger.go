package control

import (
	"encoding/csv"
	"os"
	"strconv"
	"sync"
	"time"
)

type TrafficKey struct {
	Src string
	Dst string
	Dir string // "up" or "down"
}

type TrafficLogger struct {
	mu           sync.Mutex
	file         *os.File
	writer       *csv.Writer
	records      map[TrafficKey]int64
	flushRecords map[TrafficKey]int64
	ticker       *time.Ticker
	stopCh       chan struct{}
	wg           sync.WaitGroup
	closeOnce    sync.Once
}

func NewTrafficLogger(path string, interval time.Duration) (*TrafficLogger, error) {
	newFile := false
	if _, err := os.Stat(path); os.IsNotExist(err) {
		newFile = true
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil, err
	}

	writer := csv.NewWriter(f)
	if newFile {
		writer.Write([]string{"timestamp", "src", "dst", "dir", "bytes"})
		writer.Flush()
	}

	tl := &TrafficLogger{
		file:         f,
		writer:       writer,
		records:      make(map[TrafficKey]int64),
		flushRecords: make(map[TrafficKey]int64),
		ticker:       time.NewTicker(interval),
		stopCh:       make(chan struct{}),
	}

	tl.wg.Add(1)
	go tl.run()
	return tl, nil
}

func (t *TrafficLogger) Log(src, dst, dir string, bytes int64) {
	if bytes > 0 {
		t.mu.Lock()
		defer t.mu.Unlock()
		key := TrafficKey{Src: src, Dst: dst, Dir: dir}
		t.records[key] += bytes
	}
}

func (t *TrafficLogger) run() {
	defer t.wg.Done()
	for {
		select {
		case <-t.ticker.C:
			t.flush()
		case <-t.stopCh:
			t.flush()
			return
		}
	}
}

func (t *TrafficLogger) flush() {
	// Swap double-buffered maps under lock so Log() on the datapath is never
	// blocked behind CSV formatting and disk writes. flush() runs solely on the
	// single run() goroutine.
	t.mu.Lock()
	if len(t.records) == 0 {
		t.mu.Unlock()
		return
	}
	batch := t.records
	t.records = t.flushRecords
	t.mu.Unlock()

	ts := time.Now().Format("2006-01-02 15:04:05")
	for key, bytes := range batch {
		t.writer.Write([]string{
			ts,
			key.Src,
			key.Dst,
			key.Dir,
			strconv.FormatInt(bytes, 10),
		})
	}
	t.writer.Flush()
	clear(batch)
	t.flushRecords = batch
}

func (t *TrafficLogger) Close() {
	t.closeOnce.Do(func() {
		close(t.stopCh)
		t.ticker.Stop()
		t.wg.Wait()
		t.file.Close()
	})
}
