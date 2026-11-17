/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"net"
	"net/netip"

	"github.com/sagernet/wireguard-go/conn"
)

const (
	maxStagedPackets         = 128
	maxQueuedOutboundPackets = 1024
)

// InputPacketRef is a whole IP packet injected into the device as if it had
// been read from the TUN device. Destination is the packet's destination
// address (4 or 16 bytes) and PacketSlices its bytes, possibly scattered.
type InputPacketRef struct {
	Destination  []byte
	PacketSlices [][]byte
}

func (device *Device) inputPacketPeer(destination []byte, packetSlices [][]byte) *Peer {
	var src, dst netip.Addr
	switch len(destination) {
	case net.IPv4len:
		dst = netip.AddrFrom4([4]byte(destination))
		var srcBytes [net.IPv4len]byte
		if !gatherPacketBytes(packetSlices, IPv4offsetSrc, srcBytes[:]) {
			return nil
		}
		src = netip.AddrFrom4(srcBytes)
	case net.IPv6len:
		dst = netip.AddrFrom16([16]byte(destination))
		var srcBytes [net.IPv6len]byte
		if !gatherPacketBytes(packetSlices, IPv6offsetSrc, srcBytes[:]) {
			return nil
		}
		src = netip.AddrFrom16(srcBytes)
	default:
		return nil
	}
	var ipPkt []byte
	if len(packetSlices) == 1 {
		ipPkt = packetSlices[0]
	}
	return device.allowedips.LookupFromPacket(src, dst, ipPkt)
}

func gatherPacketBytes(packetSlices [][]byte, offset int, destination []byte) bool {
	for _, packetSlice := range packetSlices {
		if offset >= len(packetSlice) {
			offset -= len(packetSlice)
			continue
		}
		n := copy(destination, packetSlice[offset:])
		destination = destination[n:]
		offset = 0
		if len(destination) == 0 {
			return true
		}
	}
	return false
}

// newInputElement copies an injected packet into a packet buffer laid out the
// way RoutineReadFromTUN leaves TUN reads: the plaintext starts after
// outboundPlaintextHeadroom and is followed by outboundPlaintextTailroom, so
// encryption can grow it in place. Without wait it returns nil instead of
// waiting for a bounded pool, so a caller's shared read loop never blocks.
func (device *Device) newInputElement(wait bool, packetSlices ...[]byte) *QueueOutboundElement {
	var totalLength int
	for _, packetSlice := range packetSlices {
		totalLength += len(packetSlice)
	}
	if totalLength < 1 || totalLength > MaxContentSize {
		return nil
	}
	required := outboundPlaintextHeadroom + totalLength + outboundPlaintextTailroom
	small := required <= smallPacketBufSize
	var buf *packetBuf
	switch {
	case small && wait:
		buf = device.getSmallPacketBuf()
	case small:
		buf = device.tryGetSmallPacketBuf()
	case wait:
		buf = device.getPacketBuf()
	default:
		buf = device.tryGetPacketBuf()
	}
	if buf == nil {
		return nil
	}
	if required > len(buf.slab) {
		buf.decRef()
		return nil
	}
	var elem *QueueOutboundElement
	if wait {
		elem = device.GetOutboundElement()
	} else if elem = device.tryGetOutboundElement(); elem == nil {
		buf.decRef()
		return nil
	}
	packet := buf.slab[outboundPlaintextHeadroom:]
	var n int
	for _, packetSlice := range packetSlices {
		n += copy(packet[n:], packetSlice)
	}
	elem.buffer = buf
	elem.plaintextOffset = outboundPlaintextHeadroom
	elem.packet = packet[: n : n+outboundPlaintextTailroom]
	return elem
}

// InputPackets injects whole IP packets without waiting: packets for a peer
// whose pipeline is full, or arriving while the device's bounded pools are
// exhausted, are dropped. Packets matching no peer are returned.
func (device *Device) InputPackets(packets []*InputPacketRef) []*InputPacketRef {
	var unmatched []*InputPacketRef
	elemsByPeer := make(map[*Peer][]*QueueOutboundElementsContainer)
	for _, packetRef := range packets {
		peer := device.inputPacketPeer(packetRef.Destination, packetRef.PacketSlices)
		if peer == nil {
			unmatched = append(unmatched, packetRef)
			continue
		}
		if peer.stagedPackets.Load() >= maxStagedPackets || peer.queuedOutboundPackets.Load() >= maxQueuedOutboundPackets {
			continue
		}
		containers := elemsByPeer[peer]
		if len(containers) == 0 || len(containers[len(containers)-1].elems) >= device.BatchSize() {
			container := device.tryGetOutboundElementsContainer()
			if container == nil {
				continue
			}
			containers = append(containers, container)
			elemsByPeer[peer] = containers
		}
		elem := device.newInputElement(false, packetRef.PacketSlices...)
		if elem == nil {
			continue
		}
		elemsForPeer := containers[len(containers)-1]
		elemsForPeer.elems = append(elemsForPeer.elems, elem)
	}
	for peer, containers := range elemsByPeer {
		for _, elemsForPeer := range containers {
			if len(elemsForPeer.elems) == 0 {
				device.PutOutboundElementsContainer(elemsForPeer)
				continue
			}
			peer.StagePackets(elemsForPeer)
		}
		peer.SendStagedPackets()
	}
	return unmatched
}

// WritePackets injects whole IP packets routed to this peer, waiting while the
// peer's encryption and transmission pipeline is full. Packets are dropped if
// the peer stops or is still waiting for a handshake with a full staged queue.
func (peer *Peer) WritePackets(packets [][]byte) {
	device := peer.device
	batchSize := min(device.BatchSize(), conn.IdealBatchSize)
	for len(packets) > 0 {
		if !peer.waitOutboundSpace() {
			return
		}
		batch := packets[:min(len(packets), batchSize)]
		packets = packets[len(batch):]
		if peer.stagedPackets.Load() >= maxStagedPackets {
			continue
		}
		elemsForPeer := device.GetOutboundElementsContainer()
		for _, packet := range batch {
			if elem := device.newInputElement(true, packet); elem != nil {
				elemsForPeer.elems = append(elemsForPeer.elems, elem)
			}
		}
		if len(elemsForPeer.elems) == 0 {
			device.PutOutboundElementsContainer(elemsForPeer)
			continue
		}
		peer.StagePackets(elemsForPeer)
		peer.SendStagedPackets()
	}
}

func (peer *Peer) waitOutboundSpace() bool {
	for {
		if !peer.runningState.isRunning.Load() {
			return false
		}
		if peer.queuedOutboundPackets.Load() < maxQueuedOutboundPackets {
			return true
		}
		peer.outboundSpace.Lock()
		if peer.outboundSpace.ready == nil {
			peer.outboundSpace.ready = make(chan struct{})
		}
		ready := peer.outboundSpace.ready
		peer.outboundSpace.Unlock()
		if !peer.runningState.isRunning.Load() {
			return false
		}
		if peer.queuedOutboundPackets.Load() < maxQueuedOutboundPackets {
			return true
		}
		<-ready
	}
}

func (peer *Peer) releaseOutboundPackets(count int) {
	remaining := peer.queuedOutboundPackets.Add(-int32(count))
	if remaining < maxQueuedOutboundPackets && remaining+int32(count) >= maxQueuedOutboundPackets {
		peer.wakeOutboundWaiters()
	}
}

func (peer *Peer) wakeOutboundWaiters() {
	peer.outboundSpace.Lock()
	if peer.outboundSpace.ready != nil {
		close(peer.outboundSpace.ready)
		peer.outboundSpace.ready = nil
	}
	peer.outboundSpace.Unlock()
}
