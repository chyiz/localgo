package send

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/bethropolis/localgo/pkg/config"
	"github.com/bethropolis/localgo/pkg/crypto"
	"github.com/bethropolis/localgo/pkg/logging"
	"github.com/bethropolis/localgo/pkg/model"
)

type pipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{ch: make(chan net.Conn, 16), closed: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53317}
}

func (l *pipeListener) DialContext(_ context.Context, _, _ string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case l.ch <- c2:
		return c1, nil
	case <-l.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	}
}

func TestSendToDevice_WithSourcesPinsOpenedFD(t *testing.T) {
	dir := t.TempDir()
	origPath := filepath.Join(dir, "safe.txt")
	origBytes := []byte("original-safe-payload-bytes")
	if err := os.WriteFile(origPath, origBytes, 0o600); err != nil {
		t.Fatalf("write orig: %v", err)
	}
	f, err := os.Open(origPath)
	if err != nil {
		t.Fatalf("open orig: %v", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		t.Fatalf("stat orig: %v", err)
	}

	// Replace the file at origPath AFTER opening f to prove upload reads exclusively from f.
	if err := os.Remove(origPath); err != nil {
		t.Fatalf("remove orig: %v", err)
	}
	if err := os.WriteFile(origPath, []byte("SECRET-REPLACED-DATA-DO-NOT-SEND"), 0o600); err != nil {
		t.Fatalf("replace orig: %v", err)
	}

	var mu sync.Mutex
	var gotSHA string
	var gotBody []byte
	var gotFileName string

	ln := newPipeListener()
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/localsend/v2/prepare-upload":
				var req model.PrepareUploadRequestDto
				_ = json.NewDecoder(r.Body).Decode(&req)
				tokens := map[string]string{}
				mu.Lock()
				for id, meta := range req.Files {
					tokens[id] = "tok_" + id
					gotFileName = meta.FileName
					if meta.SHA256 != nil {
						gotSHA = *meta.SHA256
					}
				}
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(model.PrepareUploadResponseDto{
					SessionID: "sess_fd_test",
					Files:     tokens,
				})
			case "/api/localsend/v2/upload":
				raw, _ := io.ReadAll(r.Body)
				mu.Lock()
				gotBody = raw
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusOK)
			}
		}),
	}
	go srv.Serve(ln)
	defer srv.Close()

	cfg := &config.Config{
		Alias:           "Car",
		SecurityContext: &crypto.StoredSecurityContext{CertificateHash: "hash"},
		Quiet:           true,
	}
	dev := &model.Device{
		IP:       "127.0.0.1",
		Port:     53317,
		Protocol: model.ProtocolTypeHTTP,
		Alias:    "Phone",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = SendToDevice(ctx, cfg, dev, nil, logging.NewQuiet(),
		WithSources(Source{
			FileName: "renamed-safe.txt",
			Size:     fi.Size(),
			MimeType: "text/plain",
			ModTime:  fi.ModTime(),
			Reader:   f,
		}),
		WithVerify(true),
		WithNonInteractive(true),
		WithDialContext(ln.DialContext),
	)
	if err != nil {
		t.Fatalf("SendToDevice with source failed: %v", err)
	}

	sum := sha256.Sum256(origBytes)
	wantSHA := hex.EncodeToString(sum[:])

	mu.Lock()
	defer mu.Unlock()
	if gotFileName != "renamed-safe.txt" {
		t.Fatalf("unexpected filename: %q", gotFileName)
	}
	if string(gotBody) != string(origBytes) {
		t.Fatalf("expected original fd bytes %q, got %q", origBytes, gotBody)
	}
	if gotSHA != wantSHA {
		t.Fatalf("expected sha256 %s, got %s", wantSHA, gotSHA)
	}
}

func TestSendToDevice_TypedHTTPStatusErrors(t *testing.T) {
	cases := []struct {
		name       string
		prepStatus int
		uploadCode int
		wantStage  string
		wantStatus int
	}{
		{"prepare_401", http.StatusUnauthorized, 0, "prepare", http.StatusUnauthorized},
		{"prepare_403", http.StatusForbidden, 0, "prepare", http.StatusForbidden},
		{"prepare_409", http.StatusConflict, 0, "prepare", http.StatusConflict},
		{"upload_422", http.StatusOK, http.StatusUnprocessableEntity, "upload", http.StatusUnprocessableEntity},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln := newPipeListener()
			srv := &http.Server{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/api/localsend/v2/prepare-upload":
						if tc.prepStatus != http.StatusOK {
							w.WriteHeader(tc.prepStatus)
							return
						}
						var req model.PrepareUploadRequestDto
						_ = json.NewDecoder(r.Body).Decode(&req)
						tokens := map[string]string{}
						for id := range req.Files {
							tokens[id] = "tok"
						}
						_ = json.NewEncoder(w).Encode(model.PrepareUploadResponseDto{
							SessionID: "sess_err",
							Files:     tokens,
						})
					case "/api/localsend/v2/upload":
						w.WriteHeader(tc.uploadCode)
					default:
						w.WriteHeader(http.StatusOK)
					}
				}),
			}
			go srv.Serve(ln)
			defer srv.Close()

			cfg := &config.Config{
				Alias:           "Car",
				SecurityContext: &crypto.StoredSecurityContext{CertificateHash: "hash"},
				Quiet:           true,
			}
			dev := &model.Device{
				IP:       "127.0.0.1",
				Port:     53317,
				Protocol: model.ProtocolTypeHTTP,
				Alias:    "Phone",
			}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err := SendToDevice(ctx, cfg, dev, nil, logging.NewQuiet(),
				WithInMemoryFile("hello.txt", []byte("hi")),
				WithRetries(0),
				WithNonInteractive(true),
				WithDialContext(ln.DialContext),
			)
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			var he *HTTPStatusError
			if !errors.As(err, &he) {
				t.Fatalf("expected *HTTPStatusError via errors.As, got %T: %v", err, err)
			}
			if he.Stage != tc.wantStage || he.StatusCode != tc.wantStatus {
				t.Fatalf("got HTTPStatusError%+v, want stage=%s status=%d", he, tc.wantStage, tc.wantStatus)
			}
		})
	}
}
