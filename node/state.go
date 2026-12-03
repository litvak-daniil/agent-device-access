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

	"github.com/litvak-daniil/agent-device-access/internal/atomicfile"
)

// Store keeps the node's files in one directory. Every write is fsynced before the step that depends on it.
type Store struct{ dir string }

const (
	answersFile = "answers.jsonl"
	journalFile = "journal.jsonl"
	runningFile = "running.json" // the order taken last, until its answer is delivered
	hubTimeFile = "hub-time.json"

	// answerKeptFor is how long past its order's exp an answer stays in answers.jsonl.
	answerKeptFor = 3600
)

// answerRecord is a line of answers.jsonl.
type answerRecord struct {
	OrderID string  `json:"order_id"`
	Answer  string  `json:"answer"`
	Exp     float64 `json:"exp"`
}

// journalEntry is a line of journal.jsonl.
type journalEntry struct {
	At       float64 `json:"at"`
	OrderID  string  `json:"order_id"`
	Sender   *string `json:"sender"`
	Kind     string  `json:"kind"`
	Decision string  `json:"decision"`
	Reason   string  `json:"reason"`
}

// takenOrder is a row node_take returns, and running.json.
type takenOrder struct {
	OrderID string `json:"order_id"`
	Signed  string `json:"signed"`
}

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
			return fmt.Errorf("%s: the line that ends at byte %d: %w", name, complete, err)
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

func (s *Store) loadAnswers() (map[string]answerRecord, error) {
	answers := map[string]answerRecord{}
	err := s.readLines(answersFile, func(line []byte) error {
		var record answerRecord
		if err := json.Unmarshal(line, &record); err != nil {
			return err
		}
		answers[record.OrderID] = record
		return nil
	})
	return answers, err
}

func (s *Store) writeAnswers(answers map[string]answerRecord) error {
	var kept bytes.Buffer
	for _, record := range answers {
		raw, err := json.Marshal(record)
		if err != nil {
			return err
		}
		kept.Write(append(raw, '\n'))
	}
	return atomicfile.Write(s.path(answersFile), kept.Bytes(), 0o600)
}

// hubTime is hub-time.json: the latest time node_take reported, as Unix seconds; 0 before the first take.
type hubTime struct {
	Now float64 `json:"now"`
}

func (s *Store) loadHubTime() (float64, error) {
	var t hubTime
	raw, err := os.ReadFile(s.path(hubTimeFile))
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err == nil {
		err = json.Unmarshal(raw, &t)
	}
	return t.Now, err
}

func (s *Store) saveHubTime(now float64) error {
	return writeJSONFile(s.path(hubTimeFile), hubTime{Now: now})
}

// checkJournal only cuts a torn last line: nothing in the node reads the journal back.
func (s *Store) checkJournal() error {
	return s.readLines(journalFile, func([]byte) error { return nil })
}

func (s *Store) saveRunning(order takenOrder) error {
	return writeJSONFile(s.path(runningFile), order)
}

func (s *Store) loadRunning() (order takenOrder, found bool, err error) {
	raw, err := os.ReadFile(s.path(runningFile))
	if errors.Is(err, os.ErrNotExist) {
		return order, false, nil
	}
	if err != nil {
		return order, false, err
	}
	return order, true, json.Unmarshal(raw, &order)
}
