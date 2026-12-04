package main

/*
#cgo CFLAGS: -I${SRCDIR}/../include
#include "ptlc_crypto_core.h"
*/
import "C"

import (
	"fmt"
	"os"
	"unsafe"
)

func main() {
	const inputBytes = 8448
	const recordBytes = 1 + inputBytes
	const cases = 58
	if len(os.Args) != 2 {
		panic("expected one NoM original fixture")
	}
	data, err := os.ReadFile(os.Args[1])
	var input C.ptlc_crypto_core_v1_nom_unlock_original_input
	if err != nil || len(data) != recordBytes*cases || unsafe.Sizeof(input) != inputBytes ||
		unsafe.Offsetof(input.original) != 256 || unsafe.Offsetof(input.original_length_be) != 254 {
		panic("invalid NoM original fixture or C layout")
	}
	accepted := 0
	for index := 0; index < cases; index++ {
		record := data[index*recordBytes : (index+1)*recordBytes]
		// The C layout contains only byte arrays, with no pointers or padding.
		copy(unsafe.Slice((*byte)(unsafe.Pointer(&input)), inputBytes), record[1:])
		if record[0] > 1 || byte(C.ptlc_crypto_core_v1_verify_nom_unlock_original(input)) != record[0] {
			panic(fmt.Sprintf("Go cgo NoM original case %d failed", index))
		}
		accepted += int(record[0])
	}
	if accepted != 12 {
		panic("unexpected NoM original accept count")
	}
	fmt.Printf("Passed %d Go cgo NoM original accepts and %d refusals\n", accepted, cases-accepted)
}
