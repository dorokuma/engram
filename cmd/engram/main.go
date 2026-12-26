package main

import (
	"fmt"
	"os"
)

const version = "0.1.0-dev"

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "version") {
		fmt.Printf("engram %s\n", version)
		return
	}
	fmt.Fprintf(os.Stderr, "engram %s — Git-native living memory engine for coding agents\n", version)
	fmt.Fprintln(os.Stderr, "Usage: engram <init|record|recall|audit|mcp|version>")
	if len(os.Args) <= 1 {
		os.Exit(2)
	}
}
