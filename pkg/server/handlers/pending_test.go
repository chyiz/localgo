package handlers_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bethropolis/localgo/pkg/config"
	"github.com/bethropolis/localgo/pkg/events"
	"github.com/bethropolis/localgo/pkg/model"
	"github.com/bethropolis/localgo/pkg/server/handlers"
	"github.com/bethropolis/localgo/pkg/server/services"
)

func TestPendingRegistryDecideRoundTrip(t *testing.T) {
	reg := handlers.NewPendingRegistry(nil)

	id, ch := reg.Add(handlers.PendingTransfer{SenderAlias: "Phone", Files: []handlers.PendingFile{
		{ID: "f1", Name: "a.txt", Size: 3, Type: "text/plain"},
	}})

	if len(reg.List()) != 1 {
		t.Fatalf("expected 1 pending transfer, got %d", len(reg.List()))
	}
	if reg.List()[0].ID != id {
		t.Errorf("expected listed ID %q, got %q", id, reg.List()[0].ID)
	}

	if !reg.Decide(id, true) {
		t.Fatal("expected Decide on live ID to report true")
	}
	select {
	case accept := <-ch:
		if !accept {
			t.Error("expected accept=true on decision channel")
		}
	default:
		t.Error("expected decision to be delivered without blocking")
	}

	// Second decision for the same ID must report false.
	if reg.Decide(id, false) {
		t.Error("expected second Decide to report false")
	}

	reg.Remove(id)
	if len(reg.List()) != 0 {
		t.Errorf("expected empty registry after Remove, got %d", len(reg.List()))
	}
}

func TestPendingRegistryDecideUnknown(t *testing.T) {
	reg := handlers.NewPendingRegistry(nil)
	if reg.Decide("nope", true) {
		t.Error("expected Decide on unknown ID to report false")
	}
	reg.Remove("nope") // must not panic
}

// waitForPending polls the registry until an entry appears or the deadline
// passes. The handler goroutine registers its pending transfer asynchronously.
func waitForPending(t *testing.T, reg *handlers.PendingRegistry) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if pendings := reg.List(); len(pendings) > 0 {
			return pendings[0].ID
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timed out waiting for pending transfer to register")
	return ""
}

// TestPrepareUpload_IPCHookAccept verifies the full external-decision flow:
// prepare blocks on the hook, an IPC accept lets it through to a session.
func TestPrepareUpload_IPCHookAccept(t *testing.T) {
	cfg := &config.Config{DownloadDir: t.TempDir(), AutoAccept: false}
	receiveService := services.NewReceiveService()
	handler := handlers.NewReceiveHandler(cfg, receiveService, nil, context.Background(), testLogger)
	reg := handler.EnableTransferHook()

	reqDto := model.PrepareUploadRequestDto{
		Info:  model.InfoDto{Alias: "HookSender"},
		Files: map[string]model.FileDto{"f1": {ID: "f1", FileName: "hook.txt", Size: 5}},
	}
	body, _ := json.Marshal(reqDto)
	req, _ := http.NewRequest(http.MethodPost, "/v2/prepare-upload", bytes.NewReader(body))
	req.RemoteAddr = "192.168.1.100:12345"

	rr := httptest.NewRecorder()
	done := make(chan int, 1)
	go func() {
		handler.PrepareUploadHandlerV2(rr, req)
		done <- rr.Code
	}()

	pendingID := waitForPending(t, reg)
	if !reg.Decide(pendingID, true) {
		t.Fatalf("expected Decide(%q) to succeed", pendingID)
	}

	select {
	case status := <-done:
		if status != http.StatusOK {
			t.Errorf("expected 200 after IPC accept, got %v", status)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("handler did not finish after IPC accept")
	}
	if len(reg.List()) != 0 {
		t.Errorf("expected registry cleanup after decision, got %d entries", len(reg.List()))
	}
}

// TestPrepareUpload_IPCHookReject verifies an external reject ends the
// prepare with 403 and no session.
func TestPrepareUpload_IPCHookReject(t *testing.T) {
	cfg := &config.Config{DownloadDir: t.TempDir(), AutoAccept: false}
	receiveService := services.NewReceiveService()
	handler := handlers.NewReceiveHandler(cfg, receiveService, nil, context.Background(), testLogger)
	reg := handler.EnableTransferHook()

	reqDto := model.PrepareUploadRequestDto{
		Info:  model.InfoDto{Alias: "HookSender"},
		Files: map[string]model.FileDto{"f1": {ID: "f1", FileName: "hook.txt", Size: 5}},
	}
	body, _ := json.Marshal(reqDto)
	req, _ := http.NewRequest(http.MethodPost, "/v2/prepare-upload", bytes.NewReader(body))
	req.RemoteAddr = "192.168.1.100:12345"

	rr := httptest.NewRecorder()
	done := make(chan int, 1)
	go func() {
		handler.PrepareUploadHandlerV2(rr, req)
		done <- rr.Code
	}()

	pendingID := waitForPending(t, reg)
	if !reg.Decide(pendingID, false) {
		t.Fatalf("expected Decide(%q) to succeed", pendingID)
	}

	select {
	case status := <-done:
		if status != http.StatusForbidden {
			t.Errorf("expected 403 after IPC reject, got %v", status)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("handler did not finish after IPC reject")
	}
}

// TestPrepareUpload_IPCHookShutdown verifies server shutdown unblocks an
// awaiting prepare instead of hanging it.
func TestPrepareUpload_IPCHookShutdown(t *testing.T) {
	cfg := &config.Config{DownloadDir: t.TempDir(), AutoAccept: false}
	shutdownCtx, cancel := context.WithCancel(context.Background())
	receiveService := services.NewReceiveService()
	handler := handlers.NewReceiveHandler(cfg, receiveService, nil, shutdownCtx, testLogger)
	reg := handler.EnableTransferHook()

	reqDto := model.PrepareUploadRequestDto{
		Info:  model.InfoDto{Alias: "HookSender"},
		Files: map[string]model.FileDto{"f1": {ID: "f1", FileName: "hook.txt", Size: 5}},
	}
	body, _ := json.Marshal(reqDto)
	req, _ := http.NewRequest(http.MethodPost, "/v2/prepare-upload", bytes.NewReader(body))
	req.RemoteAddr = "192.168.1.100:12345"

	rr := httptest.NewRecorder()
	done := make(chan int, 1)
	go func() {
		handler.PrepareUploadHandlerV2(rr, req)
		done <- rr.Code
	}()

	waitForPending(t, reg)
	cancel()

	select {
	case <-done:
		// Any status is fine; the point is the handler returned.
	case <-time.After(10 * time.Second):
		t.Fatal("handler did not return after shutdown")
	}
}

func TestSessionIDLinkageAndCancelEvents(t *testing.T) {
	cfg := &config.Config{DownloadDir: t.TempDir(), AutoAccept: false, Quiet: true}
	receiveService := services.NewReceiveService()
	defer receiveService.Close()
	broker := events.NewBroker()
	subCh, unsub := broker.Subscribe()
	defer unsub()

	handler := handlers.NewReceiveHandler(cfg, receiveService, nil, context.Background(), testLogger)
	handler.SetEventBroker(broker)
	reg := handler.EnableTransferHook()

	// 1. Accept via transfer hook: sessionId MUST equal pendingId, and progress/complete events MUST include sessionId.
	reqDto := model.PrepareUploadRequestDto{
		Info:  model.InfoDto{Alias: "HookSender"},
		Files: map[string]model.FileDto{"f1": {ID: "f1", FileName: "hello.txt", Size: 5, FileType: "text/plain"}},
	}
	body, _ := json.Marshal(reqDto)
	req, _ := http.NewRequest(http.MethodPost, "/v2/prepare-upload", bytes.NewReader(body))
	req.RemoteAddr = "192.168.1.100:12345"

	rr := httptest.NewRecorder()
	done := make(chan int, 1)
	go func() {
		handler.PrepareUploadHandlerV2(rr, req)
		done <- rr.Code
	}()

	pendingID := waitForPending(t, reg)
	if !reg.Decide(pendingID, true) {
		t.Fatalf("Decide failed")
	}
	if status := <-done; status != http.StatusOK {
		t.Fatalf("prepare status = %d, want 200", status)
	}
	var prepResp model.PrepareUploadResponseDto
	if err := json.Unmarshal(rr.Body.Bytes(), &prepResp); err != nil {
		t.Fatalf("decode prepare response: %v", err)
	}
	if prepResp.SessionID != pendingID {
		t.Fatalf("expected sessionId == pendingId (%q), got %q", pendingID, prepResp.SessionID)
	}

	// Upload file and verify sessionId in complete event.
	upReq, _ := http.NewRequest(http.MethodPost, "/v2/upload?sessionId="+prepResp.SessionID+"&fileId=f1&token="+prepResp.Files["f1"], bytes.NewReader([]byte("hello")))
	upReq.RemoteAddr = "192.168.1.100:12345"
	upRR := httptest.NewRecorder()
	handler.UploadHandlerV2(upRR, upReq)
	if upRR.Code != http.StatusOK {
		t.Fatalf("upload status = %d, want 200", upRR.Code)
	}

	sawComplete := false
	drainDeadline := time.After(2 * time.Second)
	for !sawComplete {
		select {
		case ev := <-subCh:
			if ev.Type == events.TypeTransferComplete {
				m, _ := ev.Data.(map[string]interface{})
				if m["sessionId"] != pendingID {
					t.Fatalf("complete event sessionId = %v, want %q", m["sessionId"], pendingID)
				}
				sawComplete = true
			}
		case <-drainDeadline:
			t.Fatal("timed out waiting for transfer_complete event")
		}
	}

	// 2. Sender /cancel on an active session emits transfer_cancelled with by="sender".
	sess2, err := receiveService.CreateSessionWithID("sess-sender-cancel", model.DeviceInfo{Alias: "Sender", IP: "192.168.1.100"}, map[string]model.FileDto{
		"f1": {ID: "f1", FileName: "b.bin", Size: 100},
	})
	if err != nil {
		t.Fatalf("CreateSessionWithID: %v", err)
	}
	cancelReq, _ := http.NewRequest(http.MethodPost, "/v2/cancel?sessionId="+sess2.SessionID, nil)
	cancelRR := httptest.NewRecorder()
	handler.CancelHandler(cancelRR, cancelReq)
	if cancelRR.Code != http.StatusOK {
		t.Fatalf("cancel status = %d, want 200", cancelRR.Code)
	}
	select {
	case ev := <-subCh:
		m, _ := ev.Data.(map[string]string)
		if ev.Type != events.TypeTransferCancelled || m["sessionId"] != "sess-sender-cancel" || m["by"] != "sender" {
			t.Fatalf("unexpected cancel event: type=%s data=%#v", ev.Type, ev.Data)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for sender transfer_cancelled event")
	}

	// 3. Receiver CancelSession aborts an in-flight /upload and emits transfer_cancelled with by="receiver".
	sess3, err := receiveService.CreateSessionWithID("sess-receiver-cancel", model.DeviceInfo{Alias: "Sender", IP: "192.168.1.100"}, map[string]model.FileDto{
		"f1": {ID: "f1", FileName: "big.bin", Size: 1024},
	})
	if err != nil {
		t.Fatalf("CreateSessionWithID #3: %v", err)
	}
	pr, pw := io.Pipe()
	defer pw.Close()
	inFlightDone := make(chan int, 1)
	go func() {
		uReq, _ := http.NewRequest(http.MethodPost, "/v2/upload?sessionId="+sess3.SessionID+"&fileId=f1&token="+sess3.Files["f1"].Token, pr)
		uReq.RemoteAddr = "192.168.1.100:12345"
		uRR := httptest.NewRecorder()
		handler.UploadHandlerV2(uRR, uReq)
		inFlightDone <- uRR.Code
	}()
	// Write a small chunk so the upload is actively in flight, then cancel from receiver side.
	_, _ = pw.Write([]byte("partial-data"))
	time.Sleep(20 * time.Millisecond)

	if !handler.CancelSession(sess3.SessionID) {
		t.Fatalf("expected CancelSession to return true")
	}
	// Closing pipe writer mimics peer disconnect or unblock on non-ResponseController httptest recorder;
	// verify the next Read sees cancelled context even before EOF.
	_, _ = pw.Write([]byte("more"))
	select {
	case status := <-inFlightDone:
		if status == http.StatusOK {
			t.Fatalf("expected cancelled upload to fail, got 200")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight upload did not abort after CancelSession")
	}

	sawReceiverCancel := false
	deadline := time.After(2 * time.Second)
	for !sawReceiverCancel {
		select {
		case ev := <-subCh:
			if ev.Type == events.TypeTransferCancelled {
				m, _ := ev.Data.(map[string]string)
				if m["sessionId"] == "sess-receiver-cancel" && m["by"] == "receiver" {
					sawReceiverCancel = true
				}
			}
		case <-deadline:
			t.Fatal("timed out waiting for receiver transfer_cancelled event")
		}
	}
}
