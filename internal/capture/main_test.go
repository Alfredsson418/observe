package capture

import (
	"os"
	"testing"

	"github.com/Alfredsson418/observe/internal/config"
)

// TestMain runs the package's tests with the port-name overrides from the
// shipped default config, as main sets them up, so tests see the real names
// (53 is DNS, 443 is TLS) without the defaults being repeated in code.
func TestMain(m *testing.M) {
	Overrides = config.Default().PortNames
	os.Exit(m.Run())
}
