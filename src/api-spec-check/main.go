package main

import (
	"fmt"
	"os"

	"github.com/apimgr/qurvynex/src/apispec"
)

func main() {
	if err := apispec.Verify(); err != nil {
		fmt.Fprintf(os.Stderr, "api-spec-check: %v\n", err)
		os.Exit(1)
	}
}
