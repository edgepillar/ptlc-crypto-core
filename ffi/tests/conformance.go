package main

/*
#cgo CFLAGS: -I${SRCDIR}/../include
#include "ptlc_crypto_core.h"
*/
import "C"

import (
	"fmt"
	"os"
)

func agrees(record []byte) bool {
	var input C.ptlc_crypto_core_v1_verify_input
	for i := range input.pre_signature {
		input.pre_signature[i] = C.uint8_t(record[2+i])
	}
	for i := range input.public_key {
		input.public_key[i] = C.uint8_t(record[67+i])
	}
	for i := range input.adaptor_point {
		input.adaptor_point[i] = C.uint8_t(record[99+i])
	}
	for i := range input.message {
		input.message[i] = C.uint8_t(record[132+i])
	}
	switch record[0] {
	case 1:
		return C.ptlc_crypto_core_v1_verify(input) == C.uint32_t(record[1])
	case 2:
		result := C.ptlc_crypto_core_v1_musig2_import(input)
		if result.status != C.uint8_t(record[1]) {
			return false
		}
		for i, value := range result.pre_signature {
			if byte(value) != record[164+i] {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func main() {
	const recordBytes = 229
	const cases = 18
	if len(os.Args) != 2 {
		panic("expected one conformance fixture")
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil || len(data) != recordBytes*cases {
		panic("invalid conformance fixture")
	}
	if C.sizeof_ptlc_crypto_core_v1_verify_input != 162 || C.sizeof_ptlc_crypto_core_v1_import_result != 66 {
		panic("C ABI layout mismatch")
	}
	for index := 0; index < cases; index++ {
		start := index * recordBytes
		if !agrees(data[start : start+recordBytes]) {
			panic(fmt.Sprintf("Go cgo ABI case %d failed", index))
		}
	}
	fmt.Println("Passed 18 Go cgo ABI cases")
}
