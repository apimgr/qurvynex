package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/apimgr/qurvynex/src/apispec"
)

func main() {
	outputDir := flag.String("output-dir", "", "directory for generated API snapshot candidates")
	flag.Parse()
	if err := apispec.Generate(*outputDir); err != nil {
		fmt.Fprintf(os.Stderr, "api-spec-gen: %v\n", err)
		os.Exit(1)
	}
}
