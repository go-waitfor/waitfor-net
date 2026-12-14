//go:build (linux && !android) || (darwin && !ios)

package waitnet

import "syscall"

// Filesystem addresses need a terminating NUL in sockaddr_un.sun_path.
const maxUnixPath = len(syscall.RawSockaddrUnix{}.Path) - 1
