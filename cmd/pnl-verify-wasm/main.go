//go:build js && wasm

// pnl-verify-wasm exposes bundle.Verify to the browser as the global pnlVerifyBundle(json) -> Promise<string>; the
// promise resolves with the result JSON (ok false and errors when the card does not hold) and never touches the
// network: the page checks the anchor transactions itself.
package main

import (
	"encoding/json"
	"fmt"
	"syscall/js"

	"github.com/consensys/gnark/logger"

	"github.com/Origami-Technologies/pnl-zk/internal/bundle"
)

func verify(raw string) string {
	var res *bundle.Result
	var b bundle.Bundle
	if err := json.Unmarshal([]byte(raw), &b); err != nil {
		res = &bundle.Result{Errors: []string{fmt.Sprintf("bundle: %v", err)}}
	} else {
		res, _ = bundle.Verify(&b)
	}
	out, _ := json.Marshal(res)
	return string(out)
}

func main() {
	logger.Disable()
	js.Global().Set("pnlVerifyBundle", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) != 1 || args[0].Type() != js.TypeString {
			return js.Global().Get("Promise").Call("reject", "pnlVerifyBundle(json string)")
		}
		raw := args[0].String()
		return js.Global().Get("Promise").New(js.FuncOf(func(_ js.Value, pa []js.Value) any {
			resolve := pa[0]
			// verification takes seconds; a goroutine lets the promise constructor return first
			go func() { resolve.Invoke(verify(raw)) }()
			return nil
		}))
	}))
	select {}
}
