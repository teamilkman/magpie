package mcpauth_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/yetone/magpie/internal/mcpauth"
	"github.com/yetone/magpie/internal/mcpauth/mcpauthtest"
	"github.com/yetone/magpie/internal/settings"
)

// A canceled call must leave the sign-in usable if the endpoint already
// spent its refresh token and issued a new one.
func TestRenewSavesRotatedTokenAfterCallerCancels(t *testing.T) {
	home(t)
	f := mcpauthtest.New(t)
	f.SignIn(t, "resend")
	old, _ := mcpauth.Get("resend")

	canceled, stop := context.WithCancel(t.Context())
	stop()
	if _, err := mcpauth.Renew(canceled, "resend", old.Access); !errors.Is(err, context.Canceled) {
		t.Fatalf("renewal canceled before it started: %v", err)
	}
	if f.RefreshAsked() != 0 {
		t.Fatal("a call canceled before renewal reached the token endpoint")
	}

	h := &heldTokenResponse{
		base: http.DefaultTransport, entered: make(chan struct{}), release: make(chan struct{}),
	}
	oldClient := mcpauth.Client
	mcpauth.Client = &http.Client{Transport: h, Timeout: oldClient.Timeout}
	t.Cleanup(func() { mcpauth.Client = oldClient })

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := mcpauth.Renew(ctx, "resend", old.Access)
		done <- err
	}()
	select {
	case <-h.entered:
	case err := <-done:
		t.Fatalf("renewal ended before rotation: %v", err)
	}
	cancel()
	close(h.release)
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("first renewal: %v", err)
	}

	cur, _ := mcpauth.Get("resend")
	if _, err := mcpauth.Renew(t.Context(), "resend", cur.Access); err != nil {
		t.Fatalf("next renewal after cancellation: %v (sign-in expired = %t)", err, mcpauth.StatusOf("resend", f.URL).Dead)
	}
	if after, _ := mcpauth.Get("resend"); after.Dead || after.Refresh == cur.Refresh || f.RefreshAsked() != 2 {
		t.Fatal("next renewal did not save the new refresh token")
	}
}

type heldTokenResponse struct {
	base    http.RoundTripper
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (h *heldTokenResponse) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := h.base.RoundTrip(r)
	if err == nil && r.URL.Path == "/oauth/token" {
		h.once.Do(func() { close(h.entered) })
		<-h.release
		if err := r.Context().Err(); err != nil {
			resp.Body.Close()
			return nil, err
		}
	}
	return resp, err
}

// Cancel must still win after the browser claims its callback, while the
// token endpoint's successful reply is in flight.
func TestCanceledMCPCallbackDoesNotSave(t *testing.T) {
	for _, previous := range []bool{false, true} {
		name := "new sign-in"
		if previous {
			name = "existing sign-in"
		}
		t.Run(name, func(t *testing.T) {
			home(t)
			f := mcpauthtest.New(t)
			if previous {
				f.SignIn(t, "demo")
			}
			path := filepath.Join(settings.Dir(), "mcp-signins.json")
			before, err := os.ReadFile(path)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			h := &heldTokenResponse{
				base:    http.DefaultTransport,
				entered: make(chan struct{}),
				release: make(chan struct{}),
			}
			oldClient, oldChanged := mcpauth.Client, mcpauth.Changed
			mcpauth.Client = &http.Client{Transport: h}
			var changed atomic.Int32
			mcpauth.Changed = func(string) { changed.Add(1) }
			t.Cleanup(func() {
				mcpauth.Client, mcpauth.Changed = oldClient, oldChanged
			})
			st, err := mcpauth.Start(t.Context(), "demo", f.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer mcpauth.Cancel(st.ID)
			done := make(chan error, 1)
			go func() {
				resp, err := http.Get(st.URL)
				if err == nil {
					_, err = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
				done <- err
			}()
			<-h.entered
			mcpauth.Cancel(st.ID)
			got, _ := mcpauth.Progress(st.ID)
			if got.State != "canceled" {
				t.Errorf("state after cancellation = %q", got.State)
			}
			close(h.release)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			after, err := os.ReadFile(path)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Errorf("canceled callback saved credentials: previous sign-in = %v", previous)
			}
			if got := changed.Load(); got != 0 {
				t.Errorf("canceled callback redistributed credentials %d times", got)
			}
		})
	}
}
