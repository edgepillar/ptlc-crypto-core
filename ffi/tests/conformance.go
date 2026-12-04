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
	case 3:
		var completion C.ptlc_crypto_core_v1_completion_input
		completion.verification = input
		for i := range completion.signature {
			completion.signature[i] = C.uint8_t(record[164+i])
		}
		return record[228] == 0 &&
			C.ptlc_crypto_core_v1_verify_completion(completion) == C.uint32_t(record[1])
	default:
		return false
	}
}

func main() {
	const recordBytes = 229
	const legacyCases = 18
	const extendedCases = 36
	if len(os.Args) != 2 {
		panic("expected one conformance fixture")
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil || (len(data) != recordBytes*legacyCases && len(data) != recordBytes*extendedCases) {
		panic("invalid conformance fixture")
	}
	if C.sizeof_ptlc_crypto_core_v1_verify_input != 162 || C.sizeof_ptlc_crypto_core_v1_import_result != 66 ||
		C.sizeof_ptlc_crypto_core_v1_completion_input != 226 {
		panic("C ABI layout mismatch")
	}
	cases := len(data) / recordBytes
	for index := 0; index < cases; index++ {
		start := index * recordBytes
		record := data[start : start+recordBytes]
		if (index >= legacyCases) != (record[0] == 3) || !agrees(record) {
			panic(fmt.Sprintf("Go cgo ABI case %d failed", index))
		}
	}
	fmt.Printf("Passed %d Go cgo ABI cases\n", cases)
}
