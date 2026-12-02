package node

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/litvak-daniil/agent-device-access/internal/atomicfile"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// Store keeps the node's files in one directory. Every write is fsynced before the step that depends on it.
type Store struct{ dir string }

type runningOrder struct {
	OrderID string            `json:"order_id"`
	Message wire.OrderMessage `json:"message"`
	Path    string            `json:"path"`
}

const (
	answersFile     = "answers.jsonl"
	journalFile     = "journal.jsonl"
	runningFile     = "running.json"
	ownerRecordFile = "owner-record.txt"
	publishedFile   = "published.txt"
)

func openStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// MkdirAll keeps an existing dir's mode. On Windows Chmod sets only the read-only bit; privateDir set the DACL.
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir}, nil
}

func (s *Store) path(name string) string { return filepath.Join(s.dir, name) }

func (s *Store) appendLine(name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, statErr := os.Stat(s.path(name))
	file, err := os.OpenFile(s.path(name), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := file.Write(append(raw, '\n')); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if errors.Is(statErr, os.ErrNotExist) {
		return atomicfile.SyncDir(s.dir) // a new file must be findable after a crash
	}
	return nil
}

func (s *Store) replaceFile(name string, data []byte) error {
	return atomicfile.Write(s.path(name), data, 0o600)
}

func (s *Store) removeFile(name string) error {
	err := os.Remove(s.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return atomicfile.SyncDir(s.dir)
}

// A last line without "\n" is an append a crash cut: it is logged and cut off, so the next append starts a new line.
func (s *Store) readLines(name string, each func(line []byte) error) error {
	file, err := os.OpenFile(s.path(name), os.O_RDWR, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	reader := bufio.NewReader(file)
	var complete int64
	for {
		line, err := reader.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			if len(line) == 0 {
				return nil
			}
			return s.cutTornLine(file, name, complete, len(line))
		}
		if err != nil {
			return err
		}
		complete += int64(len(line))
		body := bytes.TrimSuffix(line, []byte("\n"))
		if len(body) == 0 {
			continue
		}
		if err := each(body); err != nil {
			return fmt.Errorf("the line that ends at byte %d: %w", complete, err)
		}
	}
}

func (s *Store) cutTornLine(file *os.File, name string, complete int64, torn int) error {
	if err := file.Truncate(complete); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	log.Printf("%s: cut a torn last line of %d bytes at byte %d (an append that a crash interrupted)", name, torn, complete)
	return nil
}

// IssuedAt is the order's issued_at and PassExp its pass's exp, which say when Node.pruneAnswers drops the line. A
// line written by v0.10.0 has neither; v0.10.0 reads a line that has them, since encoding/json skips a field it does
// not know.
type answerRecord struct {
	OrderID   string   `json:"order_id"`
	Answer    string   `json:"answer"`
	Reply     string   `json:"reply_x25519"`
	OrderHash string   `json:"order_sha256"`
	IssuedAt  *float64 `json:"issued_at"`
	PassExp   *float64 `json:"pass_exp"`
}

func (s *Store) loadAnswers(keptSince time.Duration) (map[string]storedAnswer, error) {
	answers := map[string]storedAnswer{}
	err := s.readLines(answersFile, func(line []byte) error {
		var record answerRecord
		if err := json.Unmarshal(line, &record); err != nil {
			return err
		}
		answers[record.OrderID] = storedAnswer{answer: record.Answer, reply: record.Reply, orderHash: record.OrderHash, issuedAt: record.IssuedAt, passExp: record.PassExp, keptSince: keptSince}
		return nil
	})
	return answers, err
}

// rewriteAnswers replaces answers.jsonl with these answers, a line each in the order of their ids.
func (s *Store) rewriteAnswers(answers map[string]storedAnswer) error {
	var text bytes.Buffer
	for _, id := range slices.Sorted(maps.Keys(answers)) {
		stored := answers[id]
		raw, err := json.Marshal(answerRecord{OrderID: id, Answer: stored.answer, Reply: stored.reply, OrderHash: stored.orderHash, IssuedAt: stored.issuedAt, PassExp: stored.passExp})
		if err != nil {
			return err
		}
		text.Write(append(raw, '\n'))
	}
	return s.replaceFile(answersFile, text.Bytes())
}

// Only the newest journalKept entries are kept, read line by line: journal.jsonl keeps every entry and may be long.
func (s *Store) loadJournal() ([]JournalEntry, error) {
	entries := []JournalEntry{}
	err := s.readLines(journalFile, func(line []byte) error {
		var entry JournalEntry
		if err := json.Unmarshal(line, &entry); err != nil {
			return err
		}
		entries = appendJournal(entries, entry)
		return nil
	})
	return entries, err
}

func (s *Store) saveRunning(run runningOrder) error {
	raw, err := json.Marshal(run)
	if err != nil {
		return err
	}
	return s.replaceFile(runningFile, raw)
}

func (s *Store) loadRunning() (run runningOrder, found bool, err error) {
	raw, err := os.ReadFile(s.path(runningFile))
	if errors.Is(err, os.ErrNotExist) {
		return run, false, nil
	}
	if err != nil {
		return run, false, err
	}
	return run, true, json.Unmarshal(raw, &run)
}

func (s *Store) loadOwnerRecord() (string, error) {
	raw, err := os.ReadFile(s.path(ownerRecordFile))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return strings.TrimSpace(string(raw)), err
}

func (s *Store) saveOwnerRecord(payload []byte) error {
	return s.replaceFile(ownerRecordFile, []byte(wire.B64(payload)))
}

// A missing file is 0; one that cannot be read is an error: starting from 0 could write below the record written last.
func (s *Store) loadPublished() (uint64, error) {
	raw, err := os.ReadFile(s.path(publishedFile))
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	timestamp, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s does not hold a timestamp: %w", publishedFile, err)
	}
	return timestamp, nil
}

// Written before the record is sent, so a crash between the two cannot let a later run go lower.
func (s *Store) savePublished(timestamp uint64) error {
	return s.replaceFile(publishedFile, []byte(strconv.FormatUint(timestamp, 10)))
}
