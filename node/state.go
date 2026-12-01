package node

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"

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
	return &Store{dir: dir}, nil
}

func (s *Store) path(name string) string { return filepath.Join(s.dir, name) }

func (s *Store) syncDir() error {
	return syncDir(s.dir)
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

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
		return s.syncDir() // a new file must be findable after a crash
	}
	return nil
}

// replaceFile writes a temp file and renames it over the target, so a crash leaves the old or the new content.
func (s *Store) replaceFile(name string, data []byte) error {
	return writeFileAtomic(s.path(name), data, 0o600)
}

// writeFileAtomic writes path+".tmp", fsyncs it, renames it over path and fsyncs the directory: a crash leaves the
// old or the new file, and the rename itself survives a power loss. A failed write removes the temp file. A running
// binary can be replaced this way; the old process keeps its open copy.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := writeAndSync(tmp, data, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(path))
}

func writeAndSync(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	// The mode of an existing temp file is kept by OpenFile; Chmod makes it the one asked for.
	if err := file.Chmod(mode); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

func (s *Store) removeFile(name string) error {
	err := os.Remove(s.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return s.syncDir()
}

// readLines calls each for every line of a JSONL file; a missing file is empty, a bad line is an error.
// A last line without "\n" is an append that a crash cut (appendLine writes a line and its "\n" in one write, and
// nothing that depends on a line happens before its fsync returns): it is logged and cut off the file, so the next
// append starts on a line of its own.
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
	var complete int64 // bytes of the file up to the end of the last line read whole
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

// answerRecord is one line of answers.jsonl; Reply is the reply key of the order copy the answer was given to and
// OrderHash the sha256 of its signed order.
type answerRecord struct {
	OrderID   string `json:"order_id"`
	Answer    string `json:"answer"`
	Reply     string `json:"reply_x25519"`
	OrderHash string `json:"order_sha256"`
}

func (s *Store) loadAnswers() (map[string]storedAnswer, error) {
	answers := map[string]storedAnswer{}
	err := s.readLines(answersFile, func(line []byte) error {
		var record answerRecord
		if err := json.Unmarshal(line, &record); err != nil {
			return err
		}
		answers[record.OrderID] = storedAnswer{answer: record.Answer, reply: record.Reply, orderHash: record.OrderHash}
		return nil
	})
	return answers, err
}

func (s *Store) loadJournal() ([]JournalEntry, error) {
	entries := []JournalEntry{}
	err := s.readLines(journalFile, func(line []byte) error {
		var entry JournalEntry
		if err := json.Unmarshal(line, &entry); err != nil {
			return err
		}
		entries = append(entries, entry)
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

// loadOwnerRecord returns the owner's record kept on disk (b64 of its Pkarr payload), or "" when the node has never
// accepted one.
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

// loadPublished is the timestamp of the device record this node wrote last (published.txt), 0 when none: a node of
// an earlier build never wrote the file.
func (s *Store) loadPublished() uint64 {
	raw, err := os.ReadFile(s.path(publishedFile))
	if err != nil {
		return 0
	}
	timestamp, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0
	}
	return timestamp
}

// savePublished is written before the record is sent, so a crash between the two cannot let a later run go lower.
func (s *Store) savePublished(timestamp uint64) error {
	return s.replaceFile(publishedFile, []byte(strconv.FormatUint(timestamp, 10)))
}
