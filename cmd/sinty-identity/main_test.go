package main

import (
	"flag"
	"slices"
	"testing"
)

func TestFlagsAnywhere(t *testing.T) {
	for _, args := range [][]string{
		{"-state", "there", "one", "two"},
		{"one", "-state", "there", "two"},
		{"one", "two", "-state=there"},
	} {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		state := fs.String("state", "default", "")
		parse(fs, args)
		if *state != "there" || !slices.Equal(fs.Args(), []string{"one", "two"}) {
			t.Errorf("%v: %s %v", args, *state, fs.Args())
		}
	}
}
