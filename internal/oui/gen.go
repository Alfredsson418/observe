//go:build ignore

// gen downloads the IEEE's list of MAC address prefixes (MA-L, the 24-bit
// ones) and writes oui.txt.gz: one "PREFIX<tab>maker" line per prefix,
// sorted, with the makers' names shortened. Run it with go generate in this
// folder to update the list. With a path argument it reads that CSV file
// instead of downloading.
package main

import (
	"compress/gzip"
	"encoding/csv"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
)

// source is where the IEEE publishes the list.
const source = "https://standards-oui.ieee.org/oui/oui.csv"

// main writes oui.txt.gz from the downloaded list, or from the CSV file
// named on the command line. It exits with an error if either fails.
func main() {
	var in io.Reader
	if len(os.Args) > 1 {
		f, err := os.Open(os.Args[1])
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()
		in = f
	} else {
		client := http.Client{Timeout: 2 * time.Minute}
		req, err := http.NewRequest("GET", source, nil)
		if err != nil {
			log.Fatal(err)
		}
		req.Header.Set("User-Agent", "observe-oui-generator")
		resp, err := client.Do(req)
		if err != nil {
			log.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			log.Fatalf("%s: %s", source, resp.Status)
		}
		in = resp.Body
	}

	r := csv.NewReader(in)
	r.FieldsPerRecord = -1
	records, err := r.ReadAll()
	if err != nil {
		log.Fatal(err)
	}
	var lines []string
	for _, rec := range records {
		if len(rec) < 3 || rec[0] != "MA-L" || len(rec[1]) != 6 {
			continue
		}
		lines = append(lines, strings.ToUpper(rec[1])+"\t"+shorten(rec[2]))
	}
	if len(lines) < 1000 {
		log.Fatalf("only %d prefixes: the list's format must have changed", len(lines))
	}
	slices.Sort(lines)
	lines = slices.Compact(lines)

	out, err := os.Create("oui.txt.gz")
	if err != nil {
		log.Fatal(err)
	}
	zw, _ := gzip.NewWriterLevel(out, gzip.BestCompression)
	zw.ModTime = time.Time{} // the same list gives the same file
	if _, err := io.WriteString(zw, strings.Join(lines, "\n")+"\n"); err != nil {
		log.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		log.Fatal(err)
	}
	if err := out.Close(); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("wrote %d prefixes to oui.txt.gz\n", len(lines))
}

// suffixes are the endings of company names that say nothing about the
// maker, removed by shorten, longest first.
var suffixes = []string{
	", Inc.", " Inc.", " Inc", ", Ltd.", " Co., Ltd.", " Co.,Ltd.", " Co., Ltd", " Co.,Ltd", " Co. Ltd.", " Ltd.", " Ltd",
	" Corporation", " Corp.", " Corp", " GmbH", " AG", " S.A.", " SA", " B.V.", " BV", " LLC", " L.L.C.", " Limited",
	" Technologies", " Technology", " Electronics", " International", " Co.", ",",
}

// shorten returns maker name name without the company-form endings that
// make it long, e.g. "Apple" for "Apple, Inc.", trimmed. It keeps name as
// it is if that would leave nothing.
func shorten(name string) string {
	name = strings.Join(strings.Fields(name), " ")
	for changed := true; changed; {
		changed = false
		for _, s := range suffixes {
			if cut, ok := strings.CutSuffix(name, s); ok && strings.TrimSpace(cut) != "" {
				name, changed = strings.TrimSpace(cut), true
			}
		}
	}
	return name
}
