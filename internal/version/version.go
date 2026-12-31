// Package version is the single source of truth for the engram build version.
//
// The repository-root VERSION file is mirrored here as the default fallback.
// Release builds override it at link time with
// -ldflags "-X github.com/dorokuma/engram/internal/version.Version=<version>".
package version

// Version is the engram release version. It must stay a var (never a const)
// so the linker can inject the release version via -ldflags -X.
var Version = "0.2.1"
