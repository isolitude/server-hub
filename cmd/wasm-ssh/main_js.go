//go:build js && wasm

package main

import "server-hub/internal/wasmssh"

func main() {
	wasmssh.RegisterJS()
	select {}
}
