/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package conn

import (
	"net"
	"testing"
	"time"
)

func TestStdNetBindDisableGSO(t *testing.T) {
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	for _, disabled := range []bool{false, true} {
		bind := NewStdNetBind(nil).(*StdNetBind)
		bind.SetDisableGSO(disabled)
		// Close resets the offload state, so the policy must survive a reopen.
		for range 2 {
			_, _, err = bind.Open(0)
			if err != nil {
				t.Fatal(err)
			}
			probedTX, probedRX := supportsUDPOffload(bind.ipv4)
			if bind.ipv4TxOffload != (probedTX && !disabled) || bind.ipv4RxOffload != probedRX {
				t.Fatalf("offload state lost: disabled=%v tx=%v rx=%v", disabled, bind.ipv4TxOffload, bind.ipv4RxOffload)
			}
			endpoint, err := bind.ParseEndpoint(receiver.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			sizes := []int{100, 100, 50}
			bufs := make([][]byte, len(sizes))
			for i, size := range sizes {
				bufs[i] = make([]byte, size)
			}
			err = bind.Send(bufs, endpoint, 0)
			if err != nil {
				t.Fatal(err)
			}
			buffer := make([]byte, 1500)
			for _, size := range sizes {
				receiver.SetReadDeadline(time.Now().Add(time.Second))
				n, _, err := receiver.ReadFromUDP(buffer)
				if err != nil {
					t.Fatal(err)
				}
				if n != size {
					t.Fatalf("datagram boundary lost: disabled=%v want=%d got=%d", disabled, size, n)
				}
			}
			err = bind.Close()
			if err != nil {
				t.Fatal(err)
			}
		}
	}
}
