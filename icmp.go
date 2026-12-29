package main

import "encoding/binary"

func putICMPChecksum(b []byte) {
	b[2], b[3] = 0, 0
	binary.BigEndian.PutUint16(b[2:4], ipChecksum(b))
}
