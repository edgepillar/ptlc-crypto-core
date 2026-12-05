//go:build ignore

package main

import (
	"fmt"
	"os"

	ptlc "github.com/edgepillar/ptlc-crypto-core/ffi/go"
)

func agrees(record []byte) bool {
	input := ptlc.Verification{
		PreSignature: [65]byte(record[2:67]),
		PublicKey:    [32]byte(record[67:99]),
		AdaptorPoint: [33]byte(record[99:132]),
		Message:      [32]byte(record[132:164]),
	}
	expected := ptlc.Status(record[1])
	switch record[0] {
	case 1:
		return ptlc.Verify(input) == expected
	case 2:
		wire, status := ptlc.ImportLegacy(input)
		return status == expected && wire == [65]byte(record[164:229])
	case 3:
		return record[228] == 0 &&
			ptlc.VerifyCompletion(input, [64]byte(record[164:228])) == expected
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
