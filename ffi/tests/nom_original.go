//go:build ignore

package main

import (
	"encoding/binary"
	"fmt"
	"os"

	ptlc "github.com/edgepillar/ptlc-crypto-core/ffi/go"
)

func verifyOriginal(frame []byte) bool {
	selection := ptlc.NoMUnlockSelection{
		OriginalDigest: [32]byte(frame[0:32]),
		BlockHash:      [32]byte(frame[32:64]),
		ChainID:        binary.BigEndian.Uint64(frame[64:72]),
		EntryID:        [32]byte(frame[72:104]),
		Recipient:      [20]byte(frame[104:124]),
		PreSignature:   [65]byte(frame[124:189]),
		EntryKey:       [32]byte(frame[189:221]),
		AdaptorPoint:   [33]byte(frame[221:254]),
	}
	length := int(binary.BigEndian.Uint16(frame[254:256]))
	if length > ptlc.MaxOriginalBytes {
		return ptlc.VerifyNoMUnlockOriginal(selection, make([]byte, ptlc.MaxOriginalBytes+1))
	}
	return ptlc.VerifyNoMUnlockOriginal(selection, frame[256:256+length])
}

func main() {
	const inputBytes = 8448
	const recordBytes = 1 + inputBytes
	const cases = 58
	if len(os.Args) != 2 {
		panic("expected one NoM original fixture")
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil || len(data) != recordBytes*cases {
		panic("invalid NoM original fixture")
	}
	accepted := 0
	for index := 0; index < cases; index++ {
		record := data[index*recordBytes : (index+1)*recordBytes]
		if record[0] > 1 || verifyOriginal(record[1:]) != (record[0] == 1) {
			panic(fmt.Sprintf("Go cgo NoM original case %d failed", index))
		}
		accepted += int(record[0])
	}
	if accepted != 12 {
		panic("unexpected NoM original accept count")
	}
	fmt.Printf("Passed %d Go cgo NoM original accepts and %d refusals\n", accepted, cases-accepted)
}
