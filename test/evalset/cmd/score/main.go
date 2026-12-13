// Command score reads one ScoreInput JSON object from stdin and writes one
// Score JSON object to stdout. It is a filter: no flags required.
//
//	echo '{"id":"x","expected":{"must_cite":["ev_1"]},"evidence_ids":["ev_1"],"model_output":"{\"statements\":[{\"text\":\"t\",\"evidence\":[\"ev_1\"]}]}"}' \
//	  | go run ./test/evalset/cmd/score
package main

import (
	"fmt"
	"os"

	"github.com/alexseymer/haetae/test/evalset"
)

func main() {
	if err := evalset.ScoreJSON(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "score: %v\n", err)
		os.Exit(1)
	}
}
