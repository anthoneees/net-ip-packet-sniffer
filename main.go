package main

import (
	"encoding/binary"
	"fmt"
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
)

func main() {
	if handle, err := pcap.OpenLive("wlan0", 1600, true, pcap.BlockForever); err != nil {
		panic(err)
	} else {
		packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
		for packet := range packetSource.Packets() {
			handlePacketManualParse(packet)
		}
	}
}

type EthernetFrame struct {
	srcMac    net.HardwareAddr
	destMac   net.HardwareAddr
	etherType uint16
}

type IPv4 struct {
	srcIP    net.IP
	destIP   net.IP
	protocol uint8
}

type TCP struct {
	srcPort    uint16
	destPort   uint16
	flags      uint8
	payloadLen int
}

type UDP struct {
	srcPort    uint16
	destPort   uint16
	payloadLen int
}

// take all instances of structs so we can populate it from the packets given
func protocolConstructor(data []byte, etherStruct *EthernetFrame, ipStruct *IPv4, tcpStruct *TCP, udpStruct *UDP) error {
	// parse ethernet and fill values
	// if ethernet returns nil we return
	newData, err := etherParse(data, etherStruct)
	if err != nil {
		return err
	}
	// check that ethertype is ipv4 if its not return
	// if it is run ipParser
	newData, err = ipParse(newData, ipStruct)
	if err != nil {
		return err
	}

	switch ipStruct.protocol {
	case 6:
		_, err = tcpParse(newData, tcpStruct)
		if err != nil {
			return err
		}
		return nil
	case 17:
		_, err = udpParse(newData, udpStruct)
		if err != nil {
			return err
		}
		return nil
	default:
		return fmt.Errorf("unsupported Transmission Protocol: %#04x only handling tcp/udp", ipStruct.protocol)

	}
}

func etherParse(header []byte, etherStruct *EthernetFrame) ([]byte, error) {
	etherStruct.destMac = header[0:6]
	etherStruct.srcMac = header[6:12]
	etherStruct.etherType = binary.BigEndian.Uint16(header[12:14])

	if etherStruct.etherType != 0x0800 {
		return nil, fmt.Errorf("unsupported EtherType: %#04x only handling ethernet/ipv4", etherStruct.etherType)
	}

	return header[14:], nil
}

func ipParse(header []byte, ipStruct *IPv4) ([]byte, error) {
	versionBits := header[0] >> 4
	if versionBits != 4 {
		return nil, fmt.Errorf("unsupported ip protocol: %#04x only handling ipv4", versionBits)
	}

	headerLen := int(header[0]&0x0F) * 4
	srcAddr := header[12:16]
	destAddr := header[16:20]

	ipStruct.srcIP = net.IP(srcAddr)
	ipStruct.destIP = net.IP(destAddr)
	ipStruct.protocol = header[9]

	return header[headerLen:], nil
}

func tcpParse(header []byte, tcpStruct *TCP) ([]byte, error) {
	tcpStruct.srcPort = binary.BigEndian.Uint16(header[0:2])
	tcpStruct.destPort = binary.BigEndian.Uint16(header[2:4])
	tcpStruct.flags = header[13] & 0x3F

	dataOffset := (header[12] >> 4) * 4
	tcpStruct.payloadLen = len(header) - int(dataOffset)

	return header[dataOffset:], nil
}

func udpParse(header []byte, udpStruct *UDP) ([]byte, error) {
	udpStruct.srcPort = binary.BigEndian.Uint16(header[0:2])
	udpStruct.destPort = binary.BigEndian.Uint16(header[2:4])
	udpStruct.payloadLen = int(binary.BigEndian.Uint16(header[4:6]))

	return header[6:], nil
}

func handlePacketManualParse(packet gopacket.Packet) {
	ethernetInst := EthernetFrame{}
	ipInst := IPv4{}
	tcpInst := TCP{}
	udpInst := UDP{}

	err := protocolConstructor(packet.Data(), &ethernetInst, &ipInst, &tcpInst, &udpInst)
	if err != nil {
		return
	}

	fmt.Printf("Ethernet Frame:\n  Src MAC: %s\n  Dest MAC: %s\n  EtherType: %#04x\n",
		ethernetInst.srcMac, ethernetInst.destMac, ethernetInst.etherType)

	fmt.Printf("IPv4 Packet:\n  Src IP: %s\n  Dest IP: %s\n  Protocol: %d\n",
		ipInst.srcIP, ipInst.destIP, ipInst.protocol)

	switch ipInst.protocol {
	case 6: // TCP
		fmt.Printf("TCP Segment:\n  Src Port: %d\n  Dest Port: %d\n  Flags: %#02x\n  Payload Length: %d bytes\n",
			tcpInst.srcPort, tcpInst.destPort, tcpInst.flags, tcpInst.payloadLen)
	case 17: // UDP
		fmt.Printf("UDP Datagram:\n  Src Port: %d\n  Dest Port: %d\n  Payload Length: %d bytes\n",
			udpInst.srcPort, udpInst.destPort, udpInst.payloadLen)
	default:
		fmt.Println("Unsupported transport layer protocol.")
	}
}
