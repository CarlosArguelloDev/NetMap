//go:build !embedweb

package web

import "io/fs"

// DistFS returns nil when the binary is built without `-tags embedweb`.
func DistFS() (fs.FS, error) {
	return nil, nil
}
