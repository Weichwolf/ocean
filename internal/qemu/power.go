package qemu

import (
	"context"
	"errors"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// PowerOffAndWait verifies the monitor's guest identity and waits for termination
// of the kernel process behind that monitor.
func PowerOffAndWait(ctx context.Context, path, name string) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	fd := -1
	defer func() {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}()
	if err := call(ctx, path, name, "quit", nil, func(socket *net.UnixConn) error {
		handle, err := socket.SyscallConn()
		if err != nil {
			return err
		}
		var peerErr error
		err = handle.Control(func(descriptor uintptr) {
			fd, peerErr = unix.GetsockoptInt(int(descriptor), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
		})
		return errors.Join(err, peerErr)
	}); err != nil {
		return err
	}
	events := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for ctx.Err() == nil {
		_, err := unix.Poll(events, 250)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if events[0].Revents&(unix.POLLIN|unix.POLLHUP) != 0 {
			return nil
		}
		if events[0].Revents != 0 {
			return errors.New("invalid QEMU process observation")
		}
	}
	return ctx.Err()
}
