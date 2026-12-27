// Command go-uptime checks URLs and reports their HTTP status, response time,
// and, for HTTPS, when the TLS certificate expires. It exits 0 when every URL
// is healthy, 1 when any needs attention, and 2 for a bad command line.
//
// Run go-uptime --help for the options.
package main

import (
	"context"
	"os"

	uptime "github.com/coreyhaines31/go-uptime"
)

func main() {
	os.Exit(uptime.Run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}
