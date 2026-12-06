package apps

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/blacktop/go-plist"
)

// pipeReceiver frames plists the way a lockdown service connection does.
type pipeReceiver struct {
	conn net.Conn
}

func (p *pipeReceiver) Conn() net.Conn { return p.conn }

func (p *pipeReceiver) Recv(resp any) error {
	var size uint32
	if err := binary.Read(p.conn, binary.BigEndian, &size); err != nil {
		return err
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(p.conn, data); err != nil {
		return err
	}
	_, err := plist.Unmarshal(data, resp)
	return err
}

// serveEvents writes events to the device end of a pipe and then goes silent
// with the connection left open, as installation_proxy does.
func serveEvents(t *testing.T, events ...map[string]any) *pipeReceiver {
	t.Helper()
	host, device := net.Pipe()
	t.Cleanup(func() {
		host.Close()
		device.Close()
	})
	go func() {
		for _, ev := range events {
			data, err := plist.Marshal(ev, plist.XMLFormat)
			if err != nil {
				return
			}
			if err := binary.Write(device, binary.BigEndian, uint32(len(data))); err != nil {
				return
			}
			if _, err := device.Write(data); err != nil {
				return
			}
		}
	}()
	return &pipeReceiver{conn: host}
}

// watch fails the test if watchProgress is still blocked long after the idle timeout.
func watch(t *testing.T, r eventReceiver, idle time.Duration) ([]string, error) {
	t.Helper()
	var statuses []string
	done := make(chan error, 1)
	go func() {
		done <- watchProgress(r, idle, func(ev *ProgressEvent) {
			statuses = append(statuses, ev.Status)
		})
	}()
	select {
	case err := <-done:
		return statuses, err
	case <-time.After(idle + 5*time.Second):
		t.Fatal("watchProgress is still waiting for installation_proxy")
		return nil, nil
	}
}

func TestWatchProgressReturnsDeviceError(t *testing.T) {
	r := serveEvents(t,
		map[string]any{"Status": "VerifyingApplication", "PercentComplete": 40},
		map[string]any{
			"Error":            "ApplicationVerificationFailed",
			"ErrorDescription": "the signature is not valid",
		},
	)
	_, err := watch(t, r, time.Minute)
	if err == nil {
		t.Fatal("expected the device error, got nil")
	}
	for _, want := range []string{"VerifyingApplication", "ApplicationVerificationFailed", "the signature is not valid"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
}

func TestWatchProgressNamesStalledStep(t *testing.T) {
	r := serveEvents(t, map[string]any{"Status": "CreatingStagingDirectory", "PercentComplete": 5})
	_, err := watch(t, r, 100*time.Millisecond)
	if err == nil {
		t.Fatal("expected a stall error, got nil")
	}
	if !strings.Contains(err.Error(), "CreatingStagingDirectory") || !strings.Contains(err.Error(), "no progress") {
		t.Errorf("error %q does not name the stalled step", err)
	}
}

func TestWatchProgressCompletes(t *testing.T) {
	r := serveEvents(t,
		map[string]any{"Status": "InstallingApplication", "PercentComplete": 60},
		map[string]any{"Status": "Complete"},
	)
	statuses, err := watch(t, r, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(statuses, ","); got != "InstallingApplication,Complete" {
		t.Errorf("statuses = %q", got)
	}
}
