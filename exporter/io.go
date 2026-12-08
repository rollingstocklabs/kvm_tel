package main

import (
	"fmt"
	"io"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
)

// readBounded reads one extra byte so oversized input is rejected, not silently truncated.
func readBounded(reader io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("input exceeds %d bytes", limit)
	}
	return data, nil
}

func readBoundedFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readBounded(file, limit)
}

func parseUintText(data []byte) (uint64, error) {
	text := strings.TrimSpace(string(data))
	if text == "" {
		return 0, fmt.Errorf("empty unsigned integer")
	}
	for _, character := range text {
		if character < '0' || character > '9' {
			return 0, fmt.Errorf("invalid unsigned integer")
		}
	}
	return strconv.ParseUint(text, 10, 64)
}

func boolValue(value bool) float64 {
	if value {
		return 1
	}
	return 0
}

// truncate bounds text copied from kernel-shaped input into error messages.
func truncate(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	return text[:limit] + "..."
}

// failureLog reports a collection problem when its reason changes and reports
// recovery once. Scrapes repeat every few seconds; logging each identical
// failure would flood the journal while adding no information. The metrics
// remain the per-scrape record; the log explains why a health gauge is zero.
type failureLog struct {
	source string
	mu     sync.Mutex
	last   string
}

func (failures *failureLog) observe(err error) {
	message := ""
	if err != nil {
		message = err.Error()
	}
	failures.mu.Lock()
	defer failures.mu.Unlock()
	if message == failures.last {
		return
	}
	if err == nil {
		log.Printf("%s: collection recovered", failures.source)
	} else {
		log.Printf("%s: collection failed: %v", failures.source, err)
	}
	failures.last = message
}
