package gateway

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"
)

func TestServeSlowFrontendStartup(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	p := newPipe()
	t.Cleanup(func() {
		p.conn.Close()
		p.Stdin.Close()
		p.Stdout.Close()
	})
	server := grpc.NewServer()
	grpc_health_v1.RegisterHealthServer(server, health.NewServer())
	t.Cleanup(server.Stop)
	done := make(chan struct{})
	go func() {
		serve(ctx, server, p.conn)
		close(done)
	}()

	// Startup must not consume the HTTP/2 stack's ten-second preface budget.
	select {
	case <-time.After(11 * time.Second):
	case <-ctx.Done():
		t.Fatal(context.Cause(ctx))
	}
	clientConn, err := grpc.NewClient("passthrough:///frontend",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			return &slowFrontendConn{Conn: p.conn, in: p.Stdin, out: p.Stdout}, nil
		}))
	require.NoError(t, err)
	t.Cleanup(func() { clientConn.Close() })
	response, err := grpc_health_v1.NewHealthClient(clientConn).Check(ctx, &grpc_health_v1.HealthCheckRequest{})
	require.NoError(t, err)
	require.Equal(t, grpc_health_v1.HealthCheckResponse_SERVING, response.Status)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("frontend server did not stop on cancellation")
	}
}

type slowFrontendConn struct {
	net.Conn
	in  io.ReadCloser
	out io.WriteCloser
}

func (c *slowFrontendConn) Read(p []byte) (int, error) { return c.in.Read(p) }

func (c *slowFrontendConn) Write(p []byte) (int, error) { return c.out.Write(p) }

func (c *slowFrontendConn) Close() error {
	c.in.Close()
	return c.out.Close()
}
