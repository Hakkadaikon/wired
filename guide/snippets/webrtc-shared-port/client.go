package main

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// Sends plain UDP datagrams to the port the HTTP/3 server listens on.
func main() {
	conn, err := net.Dial("udp", strings.TrimPrefix(os.Args[1], "https://"))
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	for _, dg := range []string{"\x05nobody", "\x01stun", "\x16dtls", "\x80rtp"} {
		if _, err := conn.Write([]byte(dg)); err != nil {
			panic(err)
		}
	}
	// The first one gets no answer.
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for range 3 {
		b := make([]byte, 64)
		n, err := conn.Read(b)
		if err != nil {
			panic(err)
		}
		fmt.Printf("answer %q\n", b[:n])
	}
}
