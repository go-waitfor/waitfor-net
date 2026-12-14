//go:build !(linux && !android) && !(darwin && !ios)

package waitnet

// Keep Unix URLs resolvable so Test can report a permanent platform error.
const maxUnixPath = 0
