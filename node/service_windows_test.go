package node

import (
	"context"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
)

func TestAServiceStopEndsTheNodesContextAndWaitsForTheNode(t *testing.T) {
	requests := make(chan svc.ChangeRequest)
	status := make(chan svc.Status, 8)
	nodeEnded := make(chan struct{})
	service := nodeService{ctx: context.Background(), node: func(ctx context.Context) {
		<-ctx.Done()
		time.Sleep(100 * time.Millisecond) // the interrupted answer going out
		close(nodeEnded)
	}}
	executed := make(chan struct{})
	go func() {
		service.Execute(nil, requests, status)
		close(executed)
	}()

	requests <- svc.ChangeRequest{Cmd: svc.Stop}
	select {
	case <-executed:
	case <-time.After(5 * time.Second):
		t.Fatal("Execute did not return within 5 s of a stop")
	}
	select {
	case <-nodeEnded:
	default:
		t.Fatal("Execute returned before the node did: its command would outlive the service")
	}
}
