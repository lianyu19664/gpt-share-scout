package model

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	opensslPBKDF2Iterations = 10000
	opensslSaltLen          = 8
	opensslAES256KeyLen     = 32
	opensslIVLen            = 16
)

var opensslSaltedMagic = []byte("Salted__")

// OpenSSLDecryptReader streams plaintext from an OpenSSL
// `openssl enc -aes-256-cbc -pbkdf2 -salt` encrypted reader without buffering
// the full file in memory or writing plaintext to disk.
type OpenSSLDecryptReader struct {
	src   io.Reader
	cbc   cipher.BlockMode
	tail  []byte // holds the last 16-byte ciphertext block until EOF for PKCS#7 unpadding
	plain []byte // buffered decrypted plaintext ready to return
	eof   bool
}

// NewOpenSSLDecryptReader validates the Salted__ header, derives the AES-256
// key and IV via PBKDF2-HMAC-SHA256 (10,000 iterations), and returns a
// streaming decrypting reader.
func NewOpenSSLDecryptReader(src io.Reader, passphrase string) (*OpenSSLDecryptReader, error) {
	if src == nil {
		return nil, errors.New("openssl decrypt: nil source reader")
	}
	if passphrase == "" {
		return nil, errors.New("openssl decrypt: passphrase is empty (provide --decrypt-key or ARTIFACT_KEY)")
	}
	var hdr [16]byte
	if _, err := io.ReadFull(src, hdr[:]); err != nil {
		return nil, fmt.Errorf("openssl decrypt: read header: %w", err)
	}
	if !bytes.Equal(hdr[:8], opensslSaltedMagic) {
		return nil, errors.New("openssl decrypt: missing Salted__ header")
	}
	salt := hdr[8:16]
	derived := pbkdf2SHA256([]byte(passphrase), salt, opensslPBKDF2Iterations, opensslAES256KeyLen+opensslIVLen)
	block, err := aes.NewCipher(derived[:opensslAES256KeyLen])
	if err != nil {
		return nil, fmt.Errorf("openssl decrypt: init aes cipher: %w", err)
	}
	return &OpenSSLDecryptReader{
		src: src,
		cbc: cipher.NewCBCDecrypter(block, derived[opensslAES256KeyLen:]),
	}, nil
}

// Read implements io.Reader.
func (r *OpenSSLDecryptReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(r.plain) == 0 {
		if r.eof {
			return 0, io.EOF
		}
		if err := r.fill(); err != nil {
			return 0, err
		}
	}
	n := copy(p, r.plain)
	r.plain = r.plain[n:]
	return n, nil
}

func (r *OpenSSLDecryptReader) fill() error {
	// Read a multiple of AES block size so CBC decryption stays aligned.
	const readChunk = 32 * 1024
	buf := make([]byte, len(r.tail)+readChunk)
	copy(buf, r.tail)
	total := len(r.tail)
	r.tail = nil

	zeroReads := 0
	for total < aes.BlockSize*2 {
		n, err := r.src.Read(buf[total:])
		total += n
		if n == 0 && err == nil {
			zeroReads++
			if zeroReads > 16 {
				return fmt.Errorf("openssl decrypt: %w", io.ErrNoProgress)
			}
			continue
		}
		zeroReads = 0
		if errors.Is(err, io.EOF) {
			r.eof = true
			break
		}
		if err != nil {
			return fmt.Errorf("openssl decrypt: read ciphertext: %w", err)
		}
	}

	if r.eof {
		if total == 0 {
			return io.EOF
		}
		if total%aes.BlockSize != 0 {
			return fmt.Errorf("openssl decrypt: ciphertext length %d is not a multiple of block size", total)
		}
		dec := make([]byte, total)
		r.cbc.CryptBlocks(dec, buf[:total])
		unpadded, err := pkcs7Unpad(dec, aes.BlockSize)
		if err != nil {
			return err
		}
		r.plain = unpadded
		return nil
	}

	// Keep the trailing 16 bytes (plus any partial remainder) in tail so we can
	// unpad only when the true final block arrives.
	rem := total % aes.BlockSize
	keep := aes.BlockSize + rem
	decLen := total - keep
	r.tail = append([]byte(nil), buf[decLen:total]...)
	if decLen > 0 {
		dec := make([]byte, decLen)
		r.cbc.CryptBlocks(dec, buf[:decLen])
		r.plain = dec
	}
	return nil
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("openssl decrypt: invalid padded data length")
	}
	pad := int(data[len(data)-1])
	if pad == 0 || pad > blockSize || pad > len(data) {
		return nil, errors.New("openssl decrypt: invalid padding (wrong key or corrupted ciphertext)")
	}
	for i := len(data) - pad; i < len(data); i++ {
		if int(data[i]) != pad {
			return nil, errors.New("openssl decrypt: invalid padding (wrong key or corrupted ciphertext)")
		}
	}
	return data[:len(data)-pad], nil
}

// pbkdf2SHA256 implements RFC 2898 PBKDF2 with HMAC-SHA256 using only the Go
// standard library.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	hashLen := sha256.Size
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)
	var blockIdx [4]byte
	for block := 1; block <= numBlocks; block++ {
		binary.BigEndian.PutUint32(blockIdx[:], uint32(block))
		mac := hmac.New(sha256.New, password)
		_, _ = mac.Write(salt)
		_, _ = mac.Write(blockIdx[:])
		u := mac.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iter; i++ {
			mac.Reset()
			_, _ = mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}
