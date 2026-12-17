// Package sigmapack embeds the bundled starter Sigma rule pack.
package sigmapack

import (
	"embed"
	"sort"
	"strings"
)

//go:embed rules/*.yml
var files embed.FS

// Names returns the sorted file names of the bundled pack.
func Names() []string {
	entries, err := files.ReadDir("rules")
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".yml") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names
}

// Read returns the YAML source of one bundled rule.
func Read(name string) ([]byte, error) {
	return files.ReadFile("rules/" + name)
}
