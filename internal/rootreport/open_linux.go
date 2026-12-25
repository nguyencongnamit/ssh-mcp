//go:build linux

package rootreport

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// errSymlink is returned when any component of a path is a symbolic link.
var errSymlink = errors.New("symbolic link on the path; not followed")

// openNoFollow opens root+p without following a symbolic link anywhere on
// the path: each component is opened relative to its parent with
// O_NOFOLLOW, so a planted link (~/.bashrc -> /etc/shadow, or a linked
// parent directory) is refused instead of read with root's rights. The
// result is a directory or a regular file, never a FIFO or device.
func openNoFollow(root, p string, wantDir bool) (*os.File, *unix.Stat_t, error) {
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "\x00") {
		return nil, nil, errors.New("path must be absolute")
	}
	fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	parts := strings.Split(strings.Trim(p, "/"), "/")
	if len(parts) == 1 && parts[0] == "" {
		parts = nil
	}
	for i, el := range parts {
		if el == "" || el == "." || el == ".." {
			unix.Close(fd)
			return nil, nil, errors.New("path is not clean")
		}
		last := i == len(parts)-1
		flags := unix.O_NOFOLLOW | unix.O_CLOEXEC
		if last {
			flags |= unix.O_RDONLY | unix.O_NONBLOCK
			if wantDir {
				flags |= unix.O_DIRECTORY
			}
		} else {
			flags |= unix.O_PATH | unix.O_DIRECTORY
		}
		next, err := unix.Openat(fd, el, flags, 0)
		unix.Close(fd)
		if err != nil {
			if err == unix.ELOOP || (err == unix.ENOTDIR && !last) {
				var st unix.Stat_t
				if unix.Lstat(root+"/"+strings.Join(parts[:i+1], "/"), &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
					return nil, nil, errSymlink
				}
			}
			return nil, nil, err
		}
		fd = next
	}
	if len(parts) == 0 { // the root itself
		next, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if err != nil {
			return nil, nil, err
		}
		fd = next
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, nil, err
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		if !wantDir {
			unix.Close(fd)
			return nil, nil, errors.New("is a directory")
		}
	case unix.S_IFREG:
		if wantDir {
			unix.Close(fd)
			return nil, nil, errors.New("not a directory")
		}
	default:
		unix.Close(fd)
		return nil, nil, errors.New("not a regular file")
	}
	return os.NewFile(uintptr(fd), p), &st, nil
}

// readNoFollow reads at most max bytes of root+p (see openNoFollow).
// owners, when non-nil, lists the uids allowed to own the file: a file in a
// user's home owned by someone else (a hard link to a root file, say) is
// refused. Files with more than one link are refused for the same reason.
func readNoFollow(root, p string, max int64, owners []uint32) ([]byte, *unix.Stat_t, bool, error) {
	f, st, err := openNoFollow(root, p, false)
	if err != nil {
		return nil, nil, false, err
	}
	defer f.Close()
	if owners != nil {
		ok := false
		for _, u := range owners {
			ok = ok || st.Uid == u
		}
		if !ok {
			return nil, st, false, fmt.Errorf("owned by uid %d, not by the account; not read", st.Uid)
		}
		if st.Nlink > 1 {
			return nil, st, false, errors.New("has more than one hard link; not read")
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, st, false, err
	}
	truncated := int64(len(b)) > max
	if truncated {
		b = b[:max]
	}
	return b, st, truncated, nil
}

// readDirNoFollow lists root+p (see openNoFollow), at most max names.
func readDirNoFollow(root, p string, max int) ([]string, error) {
	f, _, err := openNoFollow(root, p, true)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(max)
	if err != nil && !errors.Is(err, io.EOF) {
		return names, err
	}
	return names, nil
}
