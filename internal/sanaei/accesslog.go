package sanaei

import (
	"bufio"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

var (
	accessIPRegex    = regexp.MustCompile(`from (?:tcp:|udp:)?\[?([0-9a-fA-F\.:]+)\]?:\d+ accepted`)
	accessEmailRegex = regexp.MustCompile(`email:\s*(.+)$`)
	accessTimeRegex  = regexp.MustCompile(`^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})`)
)

// AccessLogTailer incrementally tails an Xray access.log (if configured as a fallback)
// using byte offsets so it never re-reads the entire file or spikes CPU/disk.
type AccessLogTailer struct {
	path       string
	lastOffset int64
	maxBytes   int64 // Auto-truncate if using dedicated RAM log (/dev/shm/...)
}

func NewAccessLogTailer(path string) *AccessLogTailer {
	return &AccessLogTailer{
		path:     path,
		maxBytes: 10 * 1024 * 1024, // 10 MB cap if stored on tmpfs (/dev/shm)
	}
}

func (t *AccessLogTailer) ReadNewObservations() (map[string]map[string]int64, error) {
	if t.path == "" || t.path == "none" {
		return nil, nil
	}
	info, err := os.Stat(t.path)
	if err != nil {
		return nil, err
	}

	// Detect external truncation/rotation (e.g. by x-ui or logrotate)
	if info.Size() < t.lastOffset {
		t.lastOffset = 0
	}

	f, err := os.Open(t.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if t.lastOffset > 0 {
		if _, seekErr := f.Seek(t.lastOffset, io.SeekStart); seekErr != nil {
			t.lastOffset = 0
			_, _ = f.Seek(0, io.SeekStart)
		}
	}

	observed := make(map[string]map[string]int64)
	now := time.Now().Unix()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		ipMatch := accessIPRegex.FindStringSubmatch(line)
		if len(ipMatch) < 2 {
			continue
		}
		ip := strings.TrimSpace(ipMatch[1])
		if ip == "" || ip == "127.0.0.1" || ip == "::1" {
			continue
		}

		emailMatch := accessEmailRegex.FindStringSubmatch(line)
		if len(emailMatch) < 2 {
			continue
		}
		email := strings.TrimSpace(emailMatch[1])
		if email == "" {
			continue
		}

		ts := now
		if tm := accessTimeRegex.FindStringSubmatch(line); len(tm) >= 2 {
			if parsedTime, pErr := time.ParseInLocation("2006/01/02 15:04:05", tm[1], time.Local); pErr == nil {
				ts = parsedTime.Unix()
			}
		}

		if observed[email] == nil {
			observed[email] = make(map[string]int64)
		}
		if prev, ok := observed[email][ip]; !ok || ts > prev {
			observed[email][ip] = ts
		}
	}

	if newPos, posErr := f.Seek(0, io.SeekCurrent); posErr == nil {
		t.lastOffset = newPos
	}

	// If log lives in RAM tmpfs (/dev/shm/) and exceeds 10MB, truncate cleanly
	if strings.HasPrefix(t.path, "/dev/shm/") && t.lastOffset > t.maxBytes {
		_ = os.Truncate(t.path, 0)
		t.lastOffset = 0
	}

	return observed, scanner.Err()
}
