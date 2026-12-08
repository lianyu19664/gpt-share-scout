package model

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/klauspost/compress/zstd"
)

const maxJSONLRecordSize = 16 << 20

// JSONLZstdWriter writes one JSON value per line inside a Zstandard stream.
// A writer must be closed to flush the final Zstandard frame and file data.
type JSONLZstdWriter struct {
	mu      sync.Mutex
	file    *os.File
	encoder *zstd.Encoder
	buffer  *bufio.Writer
	closed  bool
	wrote   bool
}

// NewJSONLZstdWriter opens path and returns a streaming JSONL Zstandard
// writer. The context is checked before opening the output file.
func NewJSONLZstdWriter(ctx context.Context, path string) (*JSONLZstdWriter, error) {
	if err := contextError(ctx); err != nil {
		return nil, fmt.Errorf("open zstd jsonl writer %q: %w", path, err)
	}

	file, err := os.Create(path)
	if err != nil {
		return nil, fmt.Errorf("create zstd jsonl output %q: %w", path, err)
	}
	encoder, err := zstd.NewWriter(file)
	if err != nil {
		closeErr := file.Close()
		if closeErr != nil {
			return nil, fmt.Errorf("initialize zstd jsonl writer %q: %w", path, errors.Join(err, fmt.Errorf("close output file: %w", closeErr)))
		}
		return nil, fmt.Errorf("initialize zstd jsonl writer %q: %w", path, err)
	}

	return &JSONLZstdWriter{
		file:    file,
		encoder: encoder,
		buffer:  bufio.NewWriterSize(encoder, 64*1024),
	}, nil
}

// Write appends one candidate as a newline-delimited JSON record.
func (w *JSONLZstdWriter) Write(ctx context.Context, candidate Candidate) error {
	if err := contextError(ctx); err != nil {
		return fmt.Errorf("write zstd jsonl record: %w", err)
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return fmt.Errorf("write zstd jsonl record: %w", os.ErrClosed)
	}

	record, err := json.Marshal(candidate)
	if err != nil {
		return fmt.Errorf("marshal zstd jsonl record: %w", err)
	}
	record = append(record, '\n')
	n, err := w.buffer.Write(record)
	if err != nil {
		return fmt.Errorf("write zstd jsonl record: %w", err)
	}
	if n != len(record) {
		return fmt.Errorf("write zstd jsonl record: %w", io.ErrShortWrite)
	}
	w.wrote = true
	return nil
}

// WriteRaw appends a pre-encoded JSONL record without re-marshaling.
func (w *JSONLZstdWriter) WriteRaw(ctx context.Context, line []byte) error {
	if err := contextError(ctx); err != nil {
		return fmt.Errorf("write raw zstd jsonl record: %w", err)
	}
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return nil
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return fmt.Errorf("write raw zstd jsonl record: %w", os.ErrClosed)
	}

	n, err := w.buffer.Write(trimmed)
	if err != nil {
		return fmt.Errorf("write raw zstd jsonl record: %w", err)
	}
	if n != len(trimmed) {
		return fmt.Errorf("write raw zstd jsonl record: %w", io.ErrShortWrite)
	}
	if err := w.buffer.WriteByte('\n'); err != nil {
		return fmt.Errorf("write raw zstd jsonl newline: %w", err)
	}
	w.wrote = true
	return nil
}

// Close flushes the line buffer, closes the Zstandard stream, and closes the
// underlying file descriptor. It is safe to call more than once.
func (w *JSONLZstdWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true

	var closeErrs []error
	if !w.wrote {
		if _, err := w.buffer.Write([]byte{'\n'}); err != nil {
			closeErrs = append(closeErrs, fmt.Errorf("write empty zstd jsonl frame: %w", err))
		}
	}
	if err := w.buffer.Flush(); err != nil {
		closeErrs = append(closeErrs, fmt.Errorf("flush zstd jsonl buffer: %w", err))
	}
	if err := w.encoder.Close(); err != nil {
		closeErrs = append(closeErrs, fmt.Errorf("close zstd encoder: %w", err))
	}
	if err := w.file.Close(); err != nil {
		closeErrs = append(closeErrs, fmt.Errorf("close zstd jsonl output file: %w", err))
	}
	if len(closeErrs) > 0 {
		return fmt.Errorf("close zstd jsonl writer: %w", errors.Join(closeErrs...))
	}
	return nil
}

// JSONLZstdReader reads newline-delimited JSON candidates from a Zstandard
// stream without materializing the compressed input on disk.
type JSONLZstdReader struct {
	mu      sync.Mutex
	file    *os.File
	decoder *zstd.Decoder
	scanner *bufio.Scanner
	closed  bool
	path    string
}

// NewJSONLZstdReader opens path and returns a streaming JSONL Zstandard
// reader. The context is checked before opening the input file.
func NewJSONLZstdReader(ctx context.Context, path string) (*JSONLZstdReader, error) {
	return NewJSONLZstdReaderWithKey(ctx, path, "")
}

// NewJSONLZstdReaderWithKey opens path and returns a streaming JSONL Zstandard
// reader. If path ends with ".enc" or passphrase is non-empty, the stream is
// transparently decrypted using OpenSSL AES-256-CBC + PBKDF2 without writing
// plaintext to disk.
func NewJSONLZstdReaderWithKey(ctx context.Context, path, passphrase string) (*JSONLZstdReader, error) {
	if err := contextError(ctx); err != nil {
		return nil, fmt.Errorf("open zstd jsonl reader %q: %w", path, err)
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open zstd jsonl input %q: %w", path, err)
	}
	var stream io.Reader = file
	if strings.HasSuffix(strings.ToLower(path), ".enc") || strings.TrimSpace(passphrase) != "" {
		key := strings.TrimSpace(passphrase)
		if key == "" {
			key = strings.TrimSpace(os.Getenv("ARTIFACT_KEY"))
		}
		decReader, decErr := NewOpenSSLDecryptReader(file, key)
		if decErr != nil {
			closeErr := file.Close()
			if closeErr != nil {
				return nil, fmt.Errorf("initialize encrypted zstd jsonl reader %q: %w", path, errors.Join(decErr, fmt.Errorf("close input file: %w", closeErr)))
			}
			return nil, fmt.Errorf("initialize encrypted zstd jsonl reader %q: %w", path, decErr)
		}
		stream = decReader
	}
	decoder, err := zstd.NewReader(stream)
	if err != nil {
		closeErr := file.Close()
		if closeErr != nil {
			return nil, fmt.Errorf("initialize zstd jsonl reader %q: %w", path, errors.Join(err, fmt.Errorf("close input file: %w", closeErr)))
		}
		return nil, fmt.Errorf("initialize zstd jsonl reader %q: %w", path, err)
	}

	scanner := bufio.NewScanner(decoder)
	scanner.Buffer(make([]byte, 64*1024), maxJSONLRecordSize)
	return &JSONLZstdReader{
		file:    file,
		decoder: decoder,
		scanner: scanner,
		path:    path,
	}, nil
}

// Next decodes the next non-empty JSON record. It returns false with a nil
// error at clean end of stream.
func (r *JSONLZstdReader) Next(ctx context.Context, candidate *Candidate) (bool, error) {
	if candidate == nil {
		return false, fmt.Errorf("read zstd jsonl record: destination is nil")
	}
	if err := contextError(ctx); err != nil {
		return false, fmt.Errorf("read zstd jsonl record: %w", err)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false, fmt.Errorf("read zstd jsonl record: %w", os.ErrClosed)
	}

	for r.scanner.Scan() {
		if err := contextError(ctx); err != nil {
			return false, fmt.Errorf("read zstd jsonl record: %w", err)
		}
		line := r.scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		if err := json.Unmarshal(line, candidate); err != nil {
			return false, fmt.Errorf("decode zstd jsonl record from %q: %w", r.path, err)
		}
		return true, nil
	}
	if err := r.scanner.Err(); err != nil {
		return false, fmt.Errorf("scan zstd jsonl input %q: %w", r.path, err)
	}
	return false, nil
}

// NextRaw returns the next non-empty raw JSONL record without decoding it.
// The returned slice is only valid until the next call to Next or NextRaw.
func (r *JSONLZstdReader) NextRaw(ctx context.Context) ([]byte, bool, error) {
	if err := contextError(ctx); err != nil {
		return nil, false, fmt.Errorf("read raw zstd jsonl record: %w", err)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, false, fmt.Errorf("read raw zstd jsonl record: %w", os.ErrClosed)
	}

	for r.scanner.Scan() {
		if err := contextError(ctx); err != nil {
			return nil, false, fmt.Errorf("read raw zstd jsonl record: %w", err)
		}
		line := r.scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		return line, true, nil
	}
	if err := r.scanner.Err(); err != nil {
		return nil, false, fmt.Errorf("scan zstd jsonl input %q: %w", r.path, err)
	}
	return nil, false, nil
}

var hostnameKeyBytes = []byte(`"hostname"`)

// ExtractJSONHostname extracts an unescaped "hostname" string field directly
// from a raw JSONL byte slice to avoid full json.Unmarshal on skipped rows.
// Returns ("", false) when the field is absent or contains JSON escape sequences,
// allowing the caller to fall back to json.Unmarshal.
func ExtractJSONHostname(line []byte) (string, bool) {
	idx := bytes.Index(line, hostnameKeyBytes)
	if idx < 0 {
		return "", false
	}
	i := idx + len(hostnameKeyBytes)
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= len(line) || line[i] != ':' {
		return "", false
	}
	i++
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= len(line) || line[i] != '"' {
		return "", false
	}
	start := i + 1
	for j := start; j < len(line); j++ {
		if line[j] == '\\' {
			return "", false
		}
		if line[j] == '"' {
			return string(line[start:j]), true
		}
	}
	return "", false
}

// Close releases the Zstandard decoder and underlying file descriptor. It is
// safe to call more than once.
func (r *JSONLZstdReader) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true

	// Decoder.Close has no error return in the klauspost API, but it must still
	// run before closing the file that backs the decoder.
	r.decoder.Close()
	if err := r.file.Close(); err != nil {
		return fmt.Errorf("close zstd jsonl reader: %w", err)
	}
	return nil
}

func contextError(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("context is nil")
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
		return nil
	}
}
